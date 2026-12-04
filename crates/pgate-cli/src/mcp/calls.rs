//! What each tool does. Every call reads the project file and the login
//! again: the user may have logged in, or changed the file, since the last.

use std::num::NonZeroU32;
use std::time::Duration;

use pgate_common::api::NewAccessRequest;
use pgate_common::{DatabaseName, RoleName};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::errors::{About, told};
use super::sessions::Sessions;
use super::tools::{self, DescribeSchema, Nothing, Query, RequestAccess};
use crate::admin::{self, requests};
use crate::commands;
use crate::error::{CliError, ErrorKind, Result, fail, fail_as};
use crate::output::Render;
use crate::query::{Described, Limits, Mode, Queried, TableFilter, Target};
use crate::resolve::Context;
use crate::tunnel::ApplicationName;

/// A failure, and the database it is about when there is one.
type Failure = Box<(CliError, Option<DatabaseName>)>;

pub struct Calls {
    /// `--profile`, as the server was started.
    profile: Option<String>,
    sessions: Sessions,
}

impl Calls {
    pub fn new(profile: Option<String>) -> Result<Self> {
        Ok(Self {
            profile,
            sessions: Sessions::new()?,
        })
    }

    /// Runs the tool `name`: its document, or the text of its failure. None
    /// when there is no such tool.
    pub fn call(
        &mut self,
        name: &str,
        arguments: Value,
        application: &ApplicationName,
    ) -> Option<std::result::Result<Value, String>> {
        let done = match name {
            "list_databases" => self.with(name, arguments, |calls, Nothing {}| calls.databases()),
            "describe_schema" => self.with(name, arguments, |calls, asked| {
                calls.describe(asked, application)
            }),
            "query" => self.with(name, arguments, |calls, asked| {
                calls.query(asked, application)
            }),
            "list_requests" => self.with(name, arguments, |calls, Nothing {}| calls.requests()),
            "request_access" => self.with(name, arguments, |calls, asked| calls.request(asked)),
            _ => return None,
        };
        Some(done.map_err(|failure| {
            let (error, database) = *failure;
            self.told(&error, database.as_ref())
        }))
    }

    /// Ends the sessions: the client is gone.
    pub fn close(&mut self) {
        self.sessions.close();
    }

    fn with<A: DeserializeOwned>(
        &mut self,
        name: &str,
        arguments: Value,
        run: impl FnOnce(&mut Self, A) -> std::result::Result<Value, Failure>,
    ) -> std::result::Result<Value, Failure> {
        let arguments = match arguments {
            Value::Null => json!({}),
            given => given,
        };
        let asked = serde_json::from_value(arguments).map_err(|error| {
            let message = format!("the arguments of `{name}` are not what it takes: {error}");
            alone(fail_as(ErrorKind::Usage, message))
        })?;
        run(self, asked)
    }

    /// The project and the profile, as they are now.
    fn context(&self) -> Result<(Context, Option<String>)> {
        let context = Context::load(self.profile.clone())?;
        let profile = context.profile_name()?;
        Ok((context, profile))
    }

    fn target(&self, database: Option<String>, role: Option<String>) -> Result<Target> {
        let (context, profile) = self.context()?;
        let target = context.target(database, role)?;
        Ok(Target {
            profile,
            database: target.database.value,
            role: target.role.map(|role| role.value),
        })
    }

    fn databases(&mut self) -> std::result::Result<Value, Failure> {
        let (context, profile) = self.context().map_err(alone)?;
        let databases = commands::databases(profile).map_err(alone)?;
        let mut document = commands::json::databases(&databases);
        document["project"] = match context.project() {
            Some(project) => {
                let entries: Vec<Value> = (project.databases().iter())
                    .map(|entry| {
                        json!({
                            "alias": entry.alias.as_str(),
                            "database": entry.database,
                            "role": entry.role,
                        })
                    })
                    .collect();
                json!({
                    "file": project.path().display().to_string(),
                    "default": project.default().alias.as_str(),
                    "databases": entries,
                })
            }
            None => Value::Null,
        };
        Ok(document)
    }

    fn describe(
        &mut self,
        asked: DescribeSchema,
        application: &ApplicationName,
    ) -> std::result::Result<Value, Failure> {
        let target = self.target(asked.database, asked.role).map_err(alone)?;
        let about = |error| on(error, &target.database);
        let table = asked.table.as_deref().map(TableFilter::new);
        let (schemas, role) = (self.sessions)
            .schema(&target, application, table.as_ref())
            .map_err(about)?;
        if let (Some(table), true) = (&table, schemas.is_empty()) {
            let database = &target.database;
            let message = format!("no table or view `{}` in database {database}", table.name);
            let hint = "call `describe_schema` without `table` to see the ones there are.";
            return Err(about(fail(message).with_hint(hint)));
        }
        let described = Described {
            database: target.database,
            role,
            schemas,
        };
        Ok(described.json())
    }

    fn query(
        &mut self,
        asked: Query,
        application: &ApplicationName,
    ) -> std::result::Result<Value, Failure> {
        let target = self.target(asked.database, asked.role).map_err(alone)?;
        let rows = asked.limit.map_or(tools::DEFAULT_ROWS, NonZeroU32::get);
        let seconds = (asked.timeout_secs).map_or(tools::DEFAULT_TIMEOUT_SECS, |secs| secs.get());
        let limits = Limits {
            mode: Mode::ReadOnly,
            timeout: Duration::from_secs(seconds.min(tools::MAX_TIMEOUT_SECS)),
            rows: NonZeroU32::new(rows.min(tools::MAX_ROWS)).unwrap_or(NonZeroU32::MIN),
        };
        let (answer, role) = (self.sessions)
            .query(&target, application, &asked.sql, &limits)
            .map_err(|error| on(error, &target.database))?;
        let queried = Queried {
            database: target.database,
            role,
            limits,
            answer,
        };
        Ok(queried.json())
    }

    fn requests(&mut self) -> std::result::Result<Value, Failure> {
        let (_, profile) = self.context().map_err(alone)?;
        let asked = requests::asked(profile).map_err(alone)?;
        Ok(admin::json::requests(&asked))
    }

    fn request(&mut self, asked: RequestAccess) -> std::result::Result<Value, Failure> {
        let usage = |message: String| alone(fail_as(ErrorKind::Usage, message));
        let (context, profile) = self.context().map_err(alone)?;
        let database = DatabaseName::new(asked.database.as_str())
            .map_err(|_| usage(format!("invalid database name `{}`", asked.database)))?;
        let database = context.database(database);
        let role = RoleName::new(asked.role.as_str())
            .map_err(|_| usage(format!("invalid role name `{}`", asked.role)))?;
        let ttl_secs =
            admin::parse_lock_ttl(&asked.ttl).map_err(|error| usage(format!("`ttl`: {error}")))?;
        let new = NewAccessRequest {
            database: database.clone(),
            role,
            reason: asked.reason,
            ttl_secs,
        };
        let recorded = requests::ask(profile, &new).map_err(|error| on(error, &database))?;
        Ok(json!({
            "request": admin::json::request(&recorded),
            "next": "an approver has to accept the request before the role can be used; \
                     `list_requests` shows where it stands.",
        }))
    }

    /// The failure as the agent reads it. What the policy gives on request
    /// is looked up for a refusal, to be proposed; not finding it changes
    /// nothing to the refusal.
    fn told(&self, error: &CliError, database: Option<&DatabaseName>) -> String {
        let Some(database) = database else {
            return told(error, None);
        };
        let requestable = match error.kind {
            ErrorKind::Denied => (self.context().ok())
                .and_then(|(_, profile)| commands::databases(profile).ok())
                .and_then(|databases| databases.into_iter().find(|open| open.name == *database))
                .map(|open| open.requestable)
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        let about = About {
            database,
            requestable: &requestable,
        };
        told(error, Some(&about))
    }
}

fn alone(error: CliError) -> Failure {
    Box::new((error, None))
}

fn on(error: CliError, database: &DatabaseName) -> Failure {
    Box::new((error, Some(database.clone())))
}

//! What each tool does. Every call reads the project file and the login
//! again: the user may have logged in, or changed the file, since the last.

use std::num::NonZeroU32;
use std::time::Duration;

use pyle_common::api::NewAccessRequest;
use pyle_common::{DatabaseName, RoleName};
use serde::Serialize;
use serde::de::DeserializeOwned;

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

    /// Runs the tool `name`: its document, or the text of its failure.
    pub fn call(
        &mut self,
        tool: tools::Tool,
        arguments: &str,
        application: &ApplicationName,
    ) -> std::result::Result<String, String> {
        use tools::Tool;
        let done = match tool {
            Tool::ListDatabases => {
                self.with(tool, arguments, |calls, Nothing {}| calls.databases())
            }
            Tool::DescribeSchema => self.with(tool, arguments, |calls, asked| {
                calls.describe(asked, application)
            }),
            Tool::Query => self.with(tool, arguments, |calls, asked| {
                calls.query(asked, application)
            }),
            Tool::ListRequests => self.with(tool, arguments, |calls, Nothing {}| calls.requests()),
            Tool::RequestAccess => self.with(tool, arguments, |calls, asked| calls.request(asked)),
        };
        done.map_err(|failure| {
            let (error, database) = *failure;
            self.told(&error, database.as_ref())
        })
    }

    /// Ends the sessions: the client is gone.
    pub fn close(&mut self) {
        self.sessions.close();
    }

    fn with<A: DeserializeOwned>(
        &mut self,
        tool: tools::Tool,
        arguments: &str,
        run: impl FnOnce(&mut Self, A) -> std::result::Result<String, Failure>,
    ) -> std::result::Result<String, Failure> {
        let asked = serde_json::from_str(arguments).map_err(|error| {
            let name = tool.name();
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

    fn target(&self, database: Option<DatabaseName>, role: Option<RoleName>) -> Result<Target> {
        let (context, profile) = self.context()?;
        let target = context.target(database, role)?;
        Ok(Target {
            profile,
            database: target.database.value,
            role: target.role.map(|role| role.value),
        })
    }

    fn databases(&mut self) -> std::result::Result<String, Failure> {
        let (context, profile) = self.context().map_err(alone)?;
        let databases = commands::databases(profile).map_err(alone)?;
        #[derive(Serialize)]
        struct Listed<'a> {
            #[serde(flatten)]
            access: commands::json::Databases<'a>,
            project: Option<Project<'a>>,
        }
        #[derive(Serialize)]
        struct Project<'a> {
            file: String,
            default: &'a str,
            databases: Vec<Entry<'a>>,
        }
        #[derive(Serialize)]
        struct Entry<'a> {
            alias: &'a str,
            database: &'a DatabaseName,
            role: Option<&'a RoleName>,
        }
        let project = context.project().map(|project| Project {
            file: project.path().display().to_string(),
            default: project.default().alias.as_str(),
            databases: project
                .databases()
                .iter()
                .map(|entry| Entry {
                    alias: entry.alias.as_str(),
                    database: &entry.database,
                    role: entry.role.as_ref(),
                })
                .collect(),
        });
        document(Listed {
            access: commands::json::databases(&databases),
            project,
        })
    }

    fn describe(
        &mut self,
        asked: DescribeSchema,
        application: &ApplicationName,
    ) -> std::result::Result<String, Failure> {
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
        document(described.json())
    }

    fn query(
        &mut self,
        asked: Query,
        application: &ApplicationName,
    ) -> std::result::Result<String, Failure> {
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
        document(queried.json())
    }

    fn requests(&mut self) -> std::result::Result<String, Failure> {
        let (_, profile) = self.context().map_err(alone)?;
        let asked = requests::asked(profile).map_err(alone)?;
        document(admin::json::requests(&asked))
    }

    fn request(&mut self, asked: RequestAccess) -> std::result::Result<String, Failure> {
        let usage = |message: String| alone(fail_as(ErrorKind::Usage, message));
        let (context, profile) = self.context().map_err(alone)?;
        let database = context.database(asked.database);
        let role = asked.role;
        let ttl_secs =
            admin::parse_lock_ttl(&asked.ttl).map_err(|error| usage(format!("`ttl`: {error}")))?;
        let new = NewAccessRequest {
            database: database.clone(),
            role,
            reason: asked.reason,
            ttl_secs,
        };
        let recorded = requests::ask(profile, &new).map_err(|error| on(error, &database))?;
        document(admin::json::Created {
            request: admin::json::request(&recorded),
            next: Some(
                "an approver has to accept the request before the role can be used; \
                     `list_requests` shows where it stands.",
            ),
        })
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

fn document(value: impl Serialize) -> std::result::Result<String, Failure> {
    serde_json::to_string(&value)
        .map_err(|e| alone(fail(format!("cannot encode tool result: {e}"))))
}

fn alone(error: CliError) -> Failure {
    Box::new((error, None))
}

fn on(error: CliError, database: &DatabaseName) -> Failure {
    Box::new((error, Some(database.clone())))
}

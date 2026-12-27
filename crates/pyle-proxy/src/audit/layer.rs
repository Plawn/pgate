//! The `tracing` layer that turns the events of the audit target into the
//! entries of the trail.

use std::time::SystemTime;

use r2e::r2e_tracing::tracing_subscriber::Layer;
use r2e::r2e_tracing::tracing_subscriber::layer::Context;
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};

use super::*;

/// Feeds the audit events to the trail. Installed once in the process, with
/// the rest of the `tracing` stack.
#[derive(Default)]
pub struct AuditLayer {
    /// A trail of its own instead of the process's: for tests.
    target: Option<Audit>,
}

impl AuditLayer {
    pub fn into(audit: Audit) -> Self {
        Self {
            target: Some(audit),
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for AuditLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != TARGET {
            return;
        }
        let current;
        let audit = match &self.target {
            Some(audit) => audit,
            None => {
                current = CURRENT.read().unwrap_or_else(|e| e.into_inner()).clone();
                match &current {
                    Some(audit) => audit,
                    None => return,
                }
            }
        };
        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut detail = fields.0;
        let mut take = |name: &str| match detail.remove(name) {
            Some(Value::String(value)) => Some(value),
            Some(other) => Some(other.to_string()),
            None => None,
        };
        let Some(name) = take("event") else { return };
        let at_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|at| at.as_millis() as u64)
            .unwrap_or_default();
        let (sub, username, session, database) = (
            take("sub"),
            take("username"),
            take("session"),
            take("database"),
        );
        audit.record(AuditEvent {
            at_ms,
            instance: audit.inner.instance.clone(),
            event: name,
            sub,
            username,
            session,
            database,
            detail,
        });
    }
}

/// The fields of one event, as JSON values.
#[derive(Default)]
struct Fields(Map<String, Value>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // `%value` fields come here too: their `Debug` is their `Display`.
        self.0
            .insert(field.name().to_owned(), format!("{value:?}").into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.into());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.0.insert(field.name().to_owned(), value.into());
    }
}

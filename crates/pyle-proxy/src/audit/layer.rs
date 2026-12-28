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
        let Some(name) = fields.event else { return };
        let at_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|at| at.as_millis() as u64)
            .unwrap_or_default();
        audit.record(AuditEvent {
            at_ms,
            instance: audit.inner.instance.clone(),
            event: name,
            sub: fields.sub,
            username: fields.username,
            session: fields.session,
            database: fields.database,
            detail: fields.detail,
        });
    }
}

/// Only event-specific details have an open schema. Keep the standard
/// attributes as text even for malformed identities reported by the proxy.
#[derive(Default)]
struct Fields {
    event: Option<String>,
    sub: Option<String>,
    username: Option<String>,
    session: Option<String>,
    database: Option<String>,
    detail: Map<String, Value>,
}

impl Fields {
    fn record(&mut self, field: &Field, value: Value) {
        let slot = match field.name() {
            "event" => &mut self.event,
            "sub" => &mut self.sub,
            "username" => &mut self.username,
            "session" => &mut self.session,
            "database" => &mut self.database,
            other => {
                self.detail.insert(other.to_owned(), value);
                return;
            }
        };
        *slot = Some(match value {
            Value::String(text) => text,
            other => other.to_string(),
        });
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // `%value` fields come here too: their `Debug` is their `Display`.
        self.record(field, format!("{value:?}").into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record(field, value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record(field, value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record(field, value.into());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record(field, value.into());
    }
}

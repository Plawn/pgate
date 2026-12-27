//! One value of a result, decoded from the binary format PostgreSQL sends
//! for a prepared statement, and shown both ways: as text in the table, as a
//! typed JSON value with `--json` (docs/usage/cli-json.md).

use std::error::Error;

use serde_json::Value;
use tokio_postgres::types::{FromSql, Kind, Type};

use super::decode;

type Failure = Box<dyn Error + Sync + Send>;

#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// `numeric` and `money`, as text: a JSON number would lose digits.
    Decimal(String),
    /// Text, and what reads as text: dates and times (ISO 8601), uuid,
    /// inet, interval, enums.
    Text(String),
    Json(Value),
    Bytes(Vec<u8>),
    Array(Vec<Cell>),
}

impl<'a> FromSql<'a> for Cell {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Failure> {
        decode::value(ty, raw)
    }

    fn from_sql_null(_: &Type) -> Result<Self, Failure> {
        Ok(Self::Null)
    }

    fn accepts(_: &Type) -> bool {
        true
    }
}

impl Cell {
    /// The value in a JSON document: numbers as numbers, `numeric` as a
    /// string, `json` as itself, `bytea` as `\x` and hex digits.
    pub fn json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(value) => Value::Bool(*value),
            Self::Int(value) => Value::from(*value),
            // NaN and the infinities have no JSON number.
            Self::Float(value) => serde_json::Number::from_f64(*value)
                .map_or_else(|| Value::String(float_text(*value)), Value::Number),
            Self::Decimal(text) | Self::Text(text) => Value::String(text.clone()),
            Self::Json(value) => value.clone(),
            Self::Bytes(bytes) => Value::String(hex(bytes)),
            Self::Array(cells) => Value::Array(cells.iter().map(Self::json).collect()),
        }
    }

    /// The value in the table: empty for NULL, as psql shows it.
    pub fn text(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(value) => value.to_string(),
            Self::Int(value) => value.to_string(),
            Self::Float(value) => float_text(*value),
            Self::Decimal(text) | Self::Text(text) => text.clone(),
            Self::Json(value) => value.to_string(),
            Self::Bytes(bytes) => hex(bytes),
            Self::Array(cells) => {
                let items: Vec<String> = cells
                    .iter()
                    .map(|cell| match cell {
                        Self::Null => "NULL".to_owned(),
                        cell => cell.text(),
                    })
                    .collect();
                format!("{{{}}}", items.join(","))
            }
        }
    }

    /// Numbers are aligned on the right, as psql does.
    pub fn is_number(&self) -> bool {
        matches!(self, Self::Int(_) | Self::Float(_) | Self::Decimal(_))
    }
}

/// The name of a type as SQL writes it: `text[]` rather than `_text`.
pub fn type_name(ty: &Type) -> String {
    match ty.kind() {
        Kind::Array(element) => format!("{}[]", element.name()),
        _ => ty.name().to_owned(),
    }
}

fn float_text(value: f64) -> String {
    match value {
        value if value.is_nan() => "NaN".to_owned(),
        value if value == f64::INFINITY => "Infinity".to_owned(),
        value if value == f64::NEG_INFINITY => "-Infinity".to_owned(),
        value => value.to_string(),
    }
}

/// `bytea` as PostgreSQL prints it.
fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("\\x{digits}")
}

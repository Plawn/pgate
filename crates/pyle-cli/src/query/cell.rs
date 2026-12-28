//! One value of a result, decoded from the binary format PostgreSQL sends
//! for a prepared statement, and shown both ways: as text in the table, as a
//! typed JSON value with `--json` (docs/usage/cli-json.md).

use std::error::Error;

use serde::Serialize;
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

impl Serialize for Cell {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_none(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Int(value) => serializer.serialize_i64(*value),
            Self::Float(value) if value.is_finite() => serializer.serialize_f64(*value),
            Self::Float(value) => serializer.serialize_str(&float_text(*value)),
            Self::Decimal(text) | Self::Text(text) => serializer.serialize_str(text),
            Self::Json(value) => value.serialize(serializer),
            Self::Bytes(bytes) => serializer.serialize_str(&hex(bytes)),
            Self::Array(cells) => cells.serialize(serializer),
        }
    }
}

impl Cell {
    #[cfg(test)]
    pub fn json(&self) -> Value {
        serde_json::to_value(self).unwrap()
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

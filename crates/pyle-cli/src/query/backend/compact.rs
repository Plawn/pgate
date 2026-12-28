//! ClickHouse JSONCompact has a fixed envelope and arbitrary cell values.
use super::{Answer, Cell, Column, Mode, Result, query_error};
use serde::Deserialize;
use serde_json::Value;
use std::num::NonZeroU32;

#[derive(Deserialize)]
struct Compact {
    meta: Vec<Metadata>,
    data: Vec<Vec<Value>>,
}

// Require a named object for each column. A positional array would allow
// swapping the column name and type without a decoding error.
#[derive(Deserialize)]
struct Metadata {
    #[serde(flatten)]
    column: Column,
}

pub(super) fn decode(bytes: &[u8], mode: Mode, limit: NonZeroU32) -> Result<Answer> {
    if bytes.is_empty() && mode == Mode::Write {
        return Ok(Answer {
            columns: vec![],
            rows: vec![],
            affected: None,
            truncated: false,
        });
    }
    let invalid = || query_error("expected JSONCompact, omit explicit FORMAT");
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(invalid());
    }
    let Compact { meta, data } = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if data.iter().any(|row| row.len() != meta.len()) {
        return Err(query_error("unexpected row format"));
    }
    let limit = limit.get() as usize;
    Ok(Answer {
        columns: meta.into_iter().map(|m| m.column).collect(),
        truncated: data.len() > limit,
        rows: data
            .into_iter()
            .take(limit)
            .map(|row| {
                row.into_iter()
                    .map(|v| match v {
                        Value::Null => Cell::Null,
                        Value::Bool(b) => Cell::Bool(b),
                        Value::String(s) => Cell::Text(s),
                        v => Cell::Json(v),
                    })
                    .collect()
            })
            .collect(),
        affected: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_cells_are_dynamic_even_on_truncated_results() {
        let read = |s: &str| decode(s.as_bytes(), Mode::ReadOnly, NonZeroU32::MIN);
        let result =
            read(r#"{"meta":[{"name":"x","type":"String"}],"data":[["a"],["b"]],"rows":2}"#)
                .unwrap();
        assert_eq!(result.rows, [vec![Cell::Text("a".into())]]);
        assert!(result.truncated);
        for bad in [
            r#"{"meta":[{"name":"x"}],"data":[]}"#,
            r#"{"meta":[{"name":0,"type":"String"}],"data":[]}"#,
            r#"{"meta":[["x","String"]],"data":[]}"#,
            r#"{"meta":[{"name":"x","type":"String"}],"data":[["ok"],[]]}"#,
            r#"[[],[]]"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }
}

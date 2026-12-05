//! What `pgate db query` and `pgate db schema` print: a table and lines for
//! a person, one document with `--json` (docs/usage/cli-json.md).

use pgate_common::{DatabaseName, RoleName};
use serde_json::{Value, json};

use super::schema::{Relation, Schema};
use super::session::{Answer, Limits, Mode};
use crate::output::Render;

/// The answer to `pgate db query`, and where it comes from.
pub struct Queried {
    pub database: DatabaseName,
    pub role: Option<RoleName>,
    pub limits: Limits,
    pub answer: Answer,
}

impl Render for Queried {
    fn human(&self) -> String {
        let answer = &self.answer;
        if let Some(affected) = answer.affected.filter(|_| answer.columns.is_empty()) {
            let s = if affected == 1 { "" } else { "s" };
            return format!("{affected} row{s} affected\n");
        }
        let mut text = table(answer);
        let count = answer.rows.len();
        let s = if count == 1 { "" } else { "s" };
        if answer.truncated {
            text.push_str(&format!(
                "({count} row{s} shown, the first ones: there are more. Raise --limit, \
                 or narrow the query)\n"
            ));
        } else {
            text.push_str(&format!("({count} row{s})\n"));
        }
        text
    }

    fn json(&self) -> Value {
        let answer = &self.answer;
        let columns: Vec<Value> = answer
            .columns
            .iter()
            .map(|column| json!({ "name": column.name, "type": column.type_name }))
            .collect();
        let rows: Vec<Value> = answer
            .rows
            .iter()
            .map(|row| row.iter().map(|cell| cell.json()).collect())
            .collect();
        json!({
            "database": self.database.as_str(),
            "role": self.role.as_ref().map(RoleName::as_str),
            "read_only": self.limits.mode == Mode::ReadOnly,
            "columns": columns,
            "rows": rows,
            "row_count": answer.rows.len(),
            "truncated": answer.truncated,
            "limit": self.limits.rows.get(),
            "rows_affected": answer.affected,
        })
    }
}

/// Columns separated by `|`, numbers on the right, as psql prints them.
fn table(answer: &Answer) -> String {
    let headers: Vec<String> = answer.columns.iter().map(|c| c.name.clone()).collect();
    let cells: Vec<Vec<String>> = answer
        .rows
        .iter()
        .map(|row| row.iter().map(|cell| one_line(&cell.text())).collect())
        .collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &cells {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let line = |values: &[String], right: &dyn Fn(usize) -> bool| {
        let padded: Vec<String> = values
            .iter()
            .zip(&widths)
            .enumerate()
            .map(|(at, (value, &width))| {
                if right(at) {
                    format!(" {value:>width$} ")
                } else {
                    format!(" {value:<width$} ")
                }
            })
            .collect();
        format!("{}\n", padded.join("|").trim_end())
    };
    let mut text = line(&headers, &|_| false);
    let rule: Vec<String> = widths.iter().map(|&width| "-".repeat(width + 2)).collect();
    text.push_str(&format!("{}\n", rule.join("+")));
    for (row, cells) in answer.rows.iter().zip(&cells) {
        text.push_str(&line(cells, &|at| row[at].is_number()));
    }
    text
}

/// A value on one line of the table.
fn one_line(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

/// The answer to `pgate db schema`.
pub struct Described {
    pub database: DatabaseName,
    pub role: Option<RoleName>,
    pub schemas: Vec<Schema>,
}

impl Render for Described {
    fn human(&self) -> String {
        if self.schemas.is_empty() {
            return "No table or view.\n".to_owned();
        }
        let mut text = String::new();
        for schema in &self.schemas {
            text.push_str(&format!("Schema {}\n", schema.name));
            for relation in &schema.relations {
                text.push('\n');
                text.push_str(&describe(relation));
            }
            text.push('\n');
        }
        text
    }

    fn json(&self) -> Value {
        let schemas: Vec<Value> = self
            .schemas
            .iter()
            .map(|schema| {
                let relations: Vec<Value> = schema.relations.iter().map(relation_json).collect();
                json!({ "name": schema.name, "tables": relations })
            })
            .collect();
        json!({
            "database": self.database.as_str(),
            "role": self.role.as_ref().map(RoleName::as_str),
            "schemas": schemas,
        })
    }
}

fn describe(relation: &Relation) -> String {
    let kind = relation.kind.code().replace('_', " ").to_uppercase();
    let mut text = format!("  {kind} {}\n", relation.name);
    let width = relation
        .columns
        .iter()
        .map(|c| c.name.chars().count())
        .max();
    let types = relation
        .columns
        .iter()
        .map(|c| c.type_name.chars().count())
        .max();
    let (width, types) = (width.unwrap_or(0), types.unwrap_or(0));
    for column in &relation.columns {
        let mut line = format!("    {:<width$}  {:<types$}", column.name, column.type_name);
        if !column.nullable {
            line.push_str("  not null");
        }
        if let Some(default) = &column.default {
            line.push_str(&format!("  default {default}"));
        }
        text.push_str(line.trim_end());
        text.push('\n');
    }
    if let Some(key) = &relation.primary_key {
        text.push_str(&format!("    PRIMARY KEY ({})\n", key.join(", ")));
    }
    for key in &relation.foreign_keys {
        text.push_str(&format!(
            "    FOREIGN KEY {} ({}) REFERENCES {}.{} ({})\n",
            key.name,
            key.columns.join(", "),
            key.schema,
            key.table,
            key.references.join(", ")
        ));
    }
    for index in &relation.indexes {
        text.push_str(&format!("    INDEX {}\n", index.definition));
    }
    text
}

fn relation_json(relation: &Relation) -> Value {
    let columns: Vec<Value> = relation
        .columns
        .iter()
        .map(|column| {
            json!({
                "name": column.name,
                "type": column.type_name,
                "nullable": column.nullable,
                "default": column.default,
            })
        })
        .collect();
    let indexes: Vec<Value> = relation
        .indexes
        .iter()
        .map(|index| {
            json!({
                "name": index.name,
                "unique": index.unique,
                "primary": index.primary,
                "definition": index.definition,
            })
        })
        .collect();
    let foreign_keys: Vec<Value> = relation
        .foreign_keys
        .iter()
        .map(|key| {
            json!({
                "name": key.name,
                "columns": key.columns,
                "references": {
                    "schema": key.schema,
                    "table": key.table,
                    "columns": key.references,
                },
            })
        })
        .collect();
    json!({
        "name": relation.name,
        "kind": relation.kind.code(),
        "columns": columns,
        "primary_key": relation.primary_key,
        "indexes": indexes,
        "foreign_keys": foreign_keys,
    })
}

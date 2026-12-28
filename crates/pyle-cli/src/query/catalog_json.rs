//! CLI v1 names and nesting for db-catalog's PostgreSQL metadata.
use pyle_common::{DatabaseName, RoleName};
use serde::Serialize;

use super::{Described, schema::Relation};

#[derive(Serialize)]
struct Catalog<'a> {
    database: &'a DatabaseName,
    role: Option<&'a RoleName>,
    schemas: Vec<Schema<'a>>,
}

#[derive(Serialize)]
struct Schema<'a> {
    name: &'a str,
    tables: Vec<Table<'a>>,
}

#[derive(Serialize)]
struct Table<'a> {
    name: &'a str,
    kind: &'static str,
    columns: Vec<Column<'a>>,
    primary_key: Option<&'a [String]>,
    indexes: Vec<Index<'a>>,
    foreign_keys: Vec<Key<'a>>,
}

#[derive(Serialize)]
struct Column<'a> {
    name: &'a str,
    r#type: &'a str,
    nullable: bool,
    default: Option<&'a str>,
}

#[derive(Serialize)]
struct Index<'a> {
    name: &'a str,
    unique: bool,
    primary: bool,
    definition: &'a str,
}

#[derive(Serialize)]
struct Key<'a> {
    name: &'a str,
    columns: &'a [String],
    references: References<'a>,
}

#[derive(Serialize)]
struct References<'a> {
    schema: &'a str,
    table: &'a str,
    columns: &'a [String],
}

pub(super) fn describe(result: &Described) -> impl Serialize {
    Catalog {
        database: &result.database,
        role: result.role.as_ref(),
        schemas: result
            .schemas
            .iter()
            .map(|schema| Schema {
                name: &schema.name,
                tables: schema.relations.iter().map(table).collect(),
            })
            .collect(),
    }
}

fn table(r: &Relation) -> Table<'_> {
    Table {
        name: &r.name,
        kind: r.kind.code(),
        columns: r
            .columns
            .iter()
            .map(|c| Column {
                name: &c.name,
                r#type: &c.type_name,
                nullable: c.nullable,
                default: c.default.as_deref(),
            })
            .collect(),
        primary_key: r.primary_key.as_deref(),
        indexes: r
            .indexes
            .iter()
            .map(|i| Index {
                name: &i.name,
                unique: i.unique,
                primary: i.primary,
                definition: &i.definition,
            })
            .collect(),
        foreign_keys: r
            .foreign_keys
            .iter()
            .map(|k| Key {
                name: &k.name,
                columns: &k.columns,
                references: References {
                    schema: &k.schema,
                    table: &k.table,
                    columns: &k.references,
                },
            })
            .collect(),
    }
}

//! `pgate db schema`: what the catalog of the database says of its tables
//! and views, read in a `READ ONLY` transaction. Every role may read
//! `pg_catalog`; the system schemas are left out.

use tokio_postgres::Row;

use super::session::{Session, failure};
use crate::error::Result;

#[derive(Clone, Debug, PartialEq)]
pub struct Schema {
    pub name: String,
    pub relations: Vec<Relation>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Relation {
    pub name: String,
    pub kind: RelationKind,
    pub columns: Vec<Column>,
    pub primary_key: Option<Vec<String>>,
    pub indexes: Vec<Index>,
    pub foreign_keys: Vec<ForeignKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationKind {
    Table,
    PartitionedTable,
    View,
    MaterializedView,
    ForeignTable,
}

impl RelationKind {
    fn of(relkind: &str) -> Option<Self> {
        Some(match relkind {
            "r" => Self::Table,
            "p" => Self::PartitionedTable,
            "v" => Self::View,
            "m" => Self::MaterializedView,
            "f" => Self::ForeignTable,
            _ => return None,
        })
    }

    /// In the JSON document.
    pub fn code(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::PartitionedTable => "partitioned_table",
            Self::View => "view",
            Self::MaterializedView => "materialized_view",
            Self::ForeignTable => "foreign_table",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Column {
    pub name: String,
    /// As `format_type` writes it: `character varying(80)`.
    pub type_name: String,
    pub nullable: bool,
    pub default: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Index {
    pub name: String,
    pub unique: bool,
    pub primary: bool,
    /// `CREATE INDEX …`, as `pg_get_indexdef` writes it.
    pub definition: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ForeignKey {
    pub name: String,
    pub columns: Vec<String>,
    pub schema: String,
    pub table: String,
    pub references: Vec<String>,
}

/// One table or view: `name`, or `schema.name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableFilter {
    pub schema: Option<String>,
    pub name: String,
}

impl TableFilter {
    pub fn new(text: &str) -> Self {
        match text.split_once('.') {
            Some((schema, name)) => Self {
                schema: Some(schema.to_owned()),
                name: name.to_owned(),
            },
            None => Self {
                schema: None,
                name: text.to_owned(),
            },
        }
    }
}

const RELATIONS: &str = "\
SELECT c.oid::int8, n.nspname::text, c.relname::text, c.relkind::text
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND n.nspname NOT LIKE 'pg\\_toast%' AND n.nspname NOT LIKE 'pg\\_temp\\_%'
  AND ($1::text IS NULL OR n.nspname = $1) AND ($2::text IS NULL OR c.relname = $2)
ORDER BY 2, 3";

const COLUMNS: &str = "\
SELECT a.attrelid::int8, a.attname::text, format_type(a.atttypid, a.atttypmod),
       NOT a.attnotnull, pg_get_expr(d.adbin, d.adrelid)
FROM pg_attribute a
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attrelid::int8 = ANY($1) AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY 1, a.attnum";

const INDEXES: &str = "\
SELECT i.indrelid::int8, c.relname::text, i.indisunique, i.indisprimary,
       pg_get_indexdef(i.indexrelid)
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE i.indrelid::int8 = ANY($1)
ORDER BY 1, 2";

const KEYS: &str = "\
SELECT k.conrelid::int8, k.conname::text, k.contype::text,
       ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY AS u(n, o)
             JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n ORDER BY u.o),
       fn.nspname::text, fc.relname::text,
       ARRAY(SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY AS u(n, o)
             JOIN pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = u.n ORDER BY u.o)
FROM pg_constraint k
LEFT JOIN pg_class fc ON fc.oid = k.confrelid
LEFT JOIN pg_namespace fn ON fn.oid = fc.relnamespace
WHERE k.contype IN ('p', 'f') AND k.conrelid::int8 = ANY($1)
ORDER BY 1, 2";

impl Session {
    /// The tables and views, by schema; only `table` when it is given.
    pub async fn schema(&mut self, table: Option<&TableFilter>) -> Result<Vec<Schema>> {
        self.catalog(table)
            .await
            .map_err(|error| failure(&error, false))
    }

    async fn catalog(
        &mut self,
        table: Option<&TableFilter>,
    ) -> std::result::Result<Vec<Schema>, tokio_postgres::Error> {
        let transaction = self
            .client
            .build_transaction()
            .read_only(true)
            .start()
            .await?;
        let (schema, name) = match table {
            Some(table) => (table.schema.as_deref(), Some(table.name.as_str())),
            None => (None, None),
        };
        let found = transaction.query(RELATIONS, &[&schema, &name]).await?;
        let oids: Vec<i64> = found.iter().map(|row| row.get(0)).collect();
        let columns = transaction.query(COLUMNS, &[&oids]).await?;
        let indexes = transaction.query(INDEXES, &[&oids]).await?;
        let keys = transaction.query(KEYS, &[&oids]).await?;
        transaction.rollback().await?;

        let mut schemas: Vec<Schema> = Vec::new();
        for row in &found {
            let oid: i64 = row.get(0);
            let Some(kind) = RelationKind::of(row.get(3)) else {
                continue;
            };
            let of = |rows: &[Row]| -> Vec<Row> {
                let mine = rows.iter().filter(|row| row.get::<_, i64>(0) == oid);
                mine.cloned().collect()
            };
            let mut relation = Relation {
                name: row.get(2),
                kind,
                columns: of(&columns).iter().map(column).collect(),
                primary_key: None,
                indexes: of(&indexes).iter().map(index).collect(),
                foreign_keys: Vec::new(),
            };
            for key in of(&keys) {
                match key.get::<_, &str>(2) {
                    "p" => relation.primary_key = Some(key.get(3)),
                    _ => relation.foreign_keys.push(foreign_key(&key)),
                }
            }
            let schema_name: String = row.get(1);
            match schemas.last_mut() {
                Some(last) if last.name == schema_name => last.relations.push(relation),
                _ => schemas.push(Schema {
                    name: schema_name,
                    relations: vec![relation],
                }),
            }
        }
        Ok(schemas)
    }
}

fn column(row: &Row) -> Column {
    Column {
        name: row.get(1),
        type_name: row.get(2),
        nullable: row.get(3),
        default: row.get(4),
    }
}

fn index(row: &Row) -> Index {
    Index {
        name: row.get(1),
        unique: row.get(2),
        primary: row.get(3),
        definition: row.get(4),
    }
}

fn foreign_key(row: &Row) -> ForeignKey {
    ForeignKey {
        name: row.get(1),
        columns: row.get(3),
        schema: row.get::<_, Option<String>>(4).unwrap_or_default(),
        table: row.get::<_, Option<String>>(5).unwrap_or_default(),
        references: row.get(6),
    }
}

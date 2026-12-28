use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use clap::Parser;
use pyle_common::access::TemporaryRole;
use serde_json::json;
use tokio_postgres::types::{Kind, Type};

use super::cell::{Cell, type_name};
use super::decode::value;
use super::render::Queried;
use super::session::{Answer, Column};
use super::*;
use crate::cli::{Cli, Command, DbCommand, database_and_sql};
use crate::output::Render;

fn decoded(ty: &Type, raw: &[u8]) -> Cell {
    value(ty, raw).unwrap()
}

fn text(ty: &Type, raw: &[u8]) -> String {
    decoded(ty, raw).text()
}

/// The binary `numeric`: groups of four digits.
fn numeric(weight: i16, sign: u16, scale: u16, groups: &[i16]) -> Vec<u8> {
    let mut raw = (groups.len() as i16).to_be_bytes().to_vec();
    raw.extend(weight.to_be_bytes());
    raw.extend(sign.to_be_bytes());
    raw.extend(scale.to_be_bytes());
    for group in groups {
        raw.extend(group.to_be_bytes());
    }
    raw
}

#[test]
fn numbers_keep_their_type_and_numeric_its_digits() {
    assert_eq!(decoded(&Type::INT4, &42i32.to_be_bytes()), Cell::Int(42));
    assert_eq!(decoded(&Type::INT8, &(-7i64).to_be_bytes()), Cell::Int(-7));
    assert_eq!(decoded(&Type::BOOL, &[1]), Cell::Bool(true));
    assert_eq!(
        decoded(&Type::FLOAT8, &1.5f64.to_be_bytes()),
        Cell::Float(1.5)
    );
    let numeric_text = |weight, sign, scale, groups: &[i16]| {
        text(&Type::NUMERIC, &numeric(weight, sign, scale, groups))
    };
    assert_eq!(numeric_text(0, 0, 2, &[12, 5000]), "12.50");
    assert_eq!(numeric_text(-1, 0, 7, &[1, 2340]), "0.0001234");
    assert_eq!(numeric_text(1, 0, 0, &[1]), "10000");
    assert_eq!(numeric_text(0, 0x4000, 0, &[3]), "-3");
    assert_eq!(numeric_text(0, 0xC000, 0, &[]), "NaN");
    assert_eq!(numeric_text(0, 0, 3, &[]), "0.000");
    // A JSON number would round it.
    let exact = decoded(&Type::NUMERIC, &numeric(0, 0, 2, &[12, 5000]));
    assert_eq!(exact.json(), json!("12.50"));
    assert_eq!(Cell::Float(f64::NAN).json(), json!("NaN"));
    assert_eq!(text(&Type::MONEY, &(-1234i64).to_be_bytes()), "-12.34");
}

#[test]
fn dates_and_times_are_iso_8601() {
    assert_eq!(text(&Type::DATE, &0i32.to_be_bytes()), "2000-01-01");
    assert_eq!(text(&Type::DATE, &9834i32.to_be_bytes()), "2026-12-04");
    assert_eq!(text(&Type::DATE, &(-1i32).to_be_bytes()), "1999-12-31");
    assert_eq!(text(&Type::DATE, &8825i32.to_be_bytes()), "2024-02-29");
    assert_eq!(text(&Type::DATE, &i32::MAX.to_be_bytes()), "infinity");
    let at = 849_695_415_250_000i64.to_be_bytes();
    assert_eq!(text(&Type::TIMESTAMP, &at), "2026-12-04T10:30:15.25");
    assert_eq!(text(&Type::TIMESTAMPTZ, &at), "2026-12-04T10:30:15.25Z");
    let noon = 12 * 3_600_000_000i64;
    assert_eq!(text(&Type::TIME, &noon.to_be_bytes()), "12:00:00");
    let mut paris = noon.to_be_bytes().to_vec();
    paris.extend((-3600i32).to_be_bytes());
    assert_eq!(text(&Type::TIMETZ, &paris), "12:00:00+01:00");

    let interval = |micros: i64, days: i32, months: i32| {
        let mut raw = micros.to_be_bytes().to_vec();
        raw.extend(days.to_be_bytes());
        raw.extend(months.to_be_bytes());
        text(&Type::INTERVAL, &raw)
    };
    assert_eq!(
        interval(4 * 3_600_000_000 + 5_500_000, 3, 14),
        "1 year 2 mons 3 days 04:00:05.5"
    );
    assert_eq!(interval(0, 1, 0), "1 day");
    assert_eq!(interval(-90_000_000, 0, 0), "-00:01:30");
    assert_eq!(interval(0, 0, 0), "00:00:00");
}

#[test]
fn text_json_uuid_addresses_and_bytes() {
    assert_eq!(decoded(&Type::TEXT, b"hello"), Cell::Text("hello".into()));
    let mut jsonb = vec![1u8];
    jsonb.extend(br#"{"a":[1,2]}"#);
    assert_eq!(decoded(&Type::JSONB, &jsonb).json(), json!({ "a": [1, 2] }));
    let uuid: Vec<u8> = (0u8..16).collect();
    assert_eq!(
        text(&Type::UUID, &uuid),
        "00010203-0405-0607-0809-0a0b0c0d0e0f"
    );
    assert_eq!(text(&Type::INET, &[2, 32, 0, 4, 10, 0, 0, 7]), "10.0.0.7");
    assert_eq!(text(&Type::CIDR, &[2, 8, 1, 4, 10, 0, 0, 0]), "10.0.0.0/8");
    assert_eq!(
        decoded(&Type::BYTEA, &[0xde, 0xad]).json(),
        json!("\\xdead")
    );
    let mood = Type::new("mood".into(), 90_000, Kind::Enum(vec![]), "public".into());
    assert_eq!(text(&mood, b"happy"), "happy");
    assert!(value(&Type::INT4, &[0, 1]).is_err());
}

#[test]
fn arrays_nest_and_keep_their_nulls() {
    // int4[] of {1,NULL,3}: one dimension of three.
    let mut raw = Vec::new();
    for word in [1i32, 1, 23, 3, 1] {
        raw.extend(word.to_be_bytes());
    }
    raw.extend(4i32.to_be_bytes());
    raw.extend(1i32.to_be_bytes());
    raw.extend((-1i32).to_be_bytes());
    raw.extend(4i32.to_be_bytes());
    raw.extend(3i32.to_be_bytes());
    let array = decoded(&Type::INT4_ARRAY, &raw);
    assert_eq!(array.json(), json!([1, null, 3]));
    assert_eq!(array.text(), "{1,NULL,3}");
    assert_eq!(type_name(&Type::INT4_ARRAY), "int4[]");
    let empty = [0i32, 0, 23].map(i32::to_be_bytes).concat();
    assert_eq!(decoded(&Type::INT4_ARRAY, &empty).json(), json!([]));
}

fn queried(rows: Vec<Vec<Cell>>, truncated: bool) -> Queried {
    let column = |name: &str, type_name: &str| Column {
        name: name.into(),
        type_name: type_name.into(),
    };
    Queried {
        database: DatabaseName::of("demo"),
        role: Some(RoleName::of("demo_ro")),
        limits: Limits {
            mode: Mode::ReadOnly,
            timeout: Duration::from_secs(30),
            rows: NonZeroU32::new(2).unwrap(),
        },
        answer: Answer {
            columns: vec![column("id", "int4"), column("name", "text")],
            rows,
            truncated,
            affected: None,
        },
    }
}

#[test]
fn rows_are_a_table_or_a_document() {
    let rows = vec![
        vec![Cell::Int(1), Cell::Text("a\nb".into())],
        vec![Cell::Int(22), Cell::Null],
    ];
    assert_eq!(
        queried(rows.clone(), false).human(),
        " id | name\n----+------\n  1 | a\\nb\n 22 |\n(2 rows)\n"
    );
    let cut = queried(rows, true);
    assert!(cut.human().ends_with(
        "(2 rows shown, the first ones: there are more. Raise --limit, or narrow the query)\n"
    ));
    assert_eq!(
        serde_json::to_value(cut.json()).unwrap(),
        json!({
            "database": "demo",
            "role": "demo_ro",
            "read_only": true,
            "columns": [{ "name": "id", "type": "int4" }, { "name": "name", "type": "text" }],
            "rows": [[1, "a\nb"], [22, null]],
            "row_count": 2,
            "truncated": true,
            "limit": 2,
            "rows_affected": null,
        })
    );
    let mut written = queried(Vec::new(), false);
    written.answer.columns.clear();
    written.answer.affected = Some(3);
    assert_eq!(written.human(), "3 rows affected\n");
}

fn parsed(arguments: &[&str]) -> DbCommand {
    let line = ["pyle", "db"].iter().chain(arguments);
    match Cli::try_parse_from(line).unwrap().command {
        Command::Db(command) => command,
        _ => unreachable!(),
    }
}

#[test]
fn the_database_of_a_query_may_be_left_out() {
    let DbCommand::Query {
        arguments,
        write,
        timeout,
        limit,
        ..
    } = parsed(&["query", "select 1"])
    else {
        panic!("not a query");
    };
    assert_eq!(
        database_and_sql(arguments).unwrap(),
        (None, "select 1".to_owned())
    );
    assert!(!write);
    assert_eq!((timeout, limit.get()), (NonZeroU64::new(30).unwrap(), 500));

    let line = [
        "query",
        "demo",
        "select 1",
        "--write",
        "--timeout",
        "2m",
        "--limit",
        "10",
    ];
    let DbCommand::Query {
        arguments,
        write,
        timeout,
        limit,
        ..
    } = parsed(&line)
    else {
        panic!("not a query");
    };
    let expected = (Some(DatabaseName::of("demo")), "select 1".to_owned());
    assert_eq!(database_and_sql(arguments).unwrap(), expected);
    assert!(write);
    assert_eq!((timeout.get(), limit.get()), (120, 10));

    let refused = |line: &[&str]| {
        let line = ["pyle", "db"].iter().chain(line);
        Cli::try_parse_from(line).is_err()
    };
    assert!(refused(&["query"]));
    assert!(refused(&["query", "demo", "select 1", "select 2"]));
    assert!(refused(&["query", "select 1", "--limit", "0"]));
    assert!(refused(&["query", "select 1", "--timeout", "0"]));

    let DbCommand::Schema {
        database, table, ..
    } = parsed(&["schema", "demo", "app.users"])
    else {
        panic!("not schema");
    };
    assert_eq!(
        (database.as_deref(), table.as_deref()),
        (Some("demo"), Some("app.users"))
    );
    let filter = TableFilter::new("app.users");
    assert_eq!(
        (filter.schema.as_deref(), filter.name.as_str()),
        (Some("app"), "users")
    );
    assert_eq!(TableFilter::new("users").schema, None);
}

fn access(roles: &[&str], temporary: &[&str]) -> Vec<DatabaseAccess> {
    let access = json!({ "name": "demo", "roles": roles });
    let mut access: DatabaseAccess = serde_json::from_value(access).unwrap();
    access.temporary = temporary
        .iter()
        .map(|role| TemporaryRole {
            role: RoleName::of(role),
            expires_at: 1,
        })
        .collect();
    vec![access]
}

#[test]
fn without_a_role_the_one_that_reads_is_taken() {
    let demo = DatabaseName::of("demo");
    let pick = |roles: &[&str], temporary: &[&str]| {
        pick_role(&access(roles, temporary), &demo).map(|role| role.map(RoleName::into_string))
    };
    assert_eq!(pick(&["demo_rw"], &[]).unwrap().as_deref(), Some("demo_rw"));
    assert_eq!(
        pick(&["demo_rw", "demo_ro"], &[]).unwrap().as_deref(),
        Some("demo_ro")
    );
    assert_eq!(
        pick(&["app-read", "app-write"], &[]).unwrap().as_deref(),
        Some("app-read")
    );
    // One held for good before one held for a time.
    let both = pick(&["ops_ro", "demo_ro", "demo_rw"], &["ops_ro"]);
    assert_eq!(both.unwrap().as_deref(), Some("demo_ro"));
    assert_eq!(pick(&[], &[]).unwrap(), None);
    let unclear = pick(&["alpha", "beta"], &[]).unwrap_err();
    assert_eq!(unclear.kind, ErrorKind::Usage);
    assert!(
        unclear.message.contains("alpha, beta"),
        "{}",
        unclear.message
    );
    assert!(pick(&["a_ro", "b_ro"], &[]).is_err());
    let elsewhere = pick_role(&access(&["x"], &[]), &DatabaseName::of("other"));
    assert_eq!(elsewhere.unwrap(), None);
}

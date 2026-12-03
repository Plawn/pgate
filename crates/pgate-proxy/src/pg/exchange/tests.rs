use pgate_common::recording::{RecordedStatement, StatementKind, StatementOutcome};

use super::Exchange;

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut message = vec![tag];
    message.extend((body.len() as u32 + 4).to_be_bytes());
    message.extend(body);
    message
}

fn query(sql: &str) -> Vec<u8> {
    message(b'Q', format!("{sql}\0").as_bytes())
}

fn parse(name: &str, sql: &str) -> Vec<u8> {
    let mut body = format!("{name}\0{sql}\0").into_bytes();
    body.extend([0, 1, 0, 0, 0, 23]);
    message(b'P', &body)
}

/// A `Bind` of `statement` to `portal`, carrying `value` as its parameter.
fn bind(portal: &str, statement: &str, value: &[u8]) -> Vec<u8> {
    let mut body = format!("{portal}\0{statement}\0").into_bytes();
    body.extend([0, 0, 0, 1]);
    body.extend((value.len() as u32).to_be_bytes());
    body.extend(value);
    body.extend([0, 0]);
    message(b'B', &body)
}

fn execute(portal: &str) -> Vec<u8> {
    let mut body = format!("{portal}\0").into_bytes();
    body.extend([0, 0, 0, 0]);
    message(b'E', &body)
}

fn sync() -> Vec<u8> {
    message(b'S', b"")
}

fn complete(tag: &str) -> Vec<u8> {
    message(b'C', format!("{tag}\0").as_bytes())
}

fn row(value: &[u8]) -> Vec<u8> {
    let mut body = vec![0, 1];
    body.extend((value.len() as u32).to_be_bytes());
    body.extend(value);
    message(b'D', &body)
}

fn error(code: &str, text: &str) -> Vec<u8> {
    message(b'E', format!("SERROR\0C{code}\0M{text}\0\0").as_bytes())
}

fn ready() -> Vec<u8> {
    message(b'Z', b"I")
}

fn ok(tag: &str, rows: Option<u64>) -> StatementOutcome {
    StatementOutcome::Ok {
        tag: Some(tag.to_owned()),
        rows,
    }
}

/// Plays a session: `(true, bytes)` from the client, `(false, bytes)` from
/// the target, one millisecond apart.
fn play(max: usize, steps: &[(bool, Vec<u8>)]) -> (Exchange, Vec<RecordedStatement>) {
    let mut exchange = Exchange::new(max);
    let mut found = Vec::new();
    for (at, (from_client, bytes)) in steps.iter().enumerate() {
        if *from_client {
            exchange.client(bytes, at as u64);
        } else {
            exchange.server(bytes, at as u64, &mut |statement| found.push(statement));
        }
    }
    (exchange, found)
}

const CLIENT: bool = true;
const TARGET: bool = false;

#[test]
fn a_simple_query_is_reported_with_its_tag_rows_and_duration() {
    let mut answer = row(b"secret-row");
    answer.extend(row(b"other"));
    answer.extend(complete("SELECT 2"));
    let (_, found) = play(
        100,
        &[
            (CLIENT, query("select * from t")),
            (TARGET, answer),
            (TARGET, ready()),
        ],
    );
    assert_eq!(
        found,
        vec![RecordedStatement {
            seq: 1,
            at_ms: 0,
            duration_ms: 2,
            kind: StatementKind::Query,
            statement: "select * from t".into(),
            truncated: false,
            outcome: ok("SELECT 2", Some(2)),
        }]
    );
    let json = serde_json::to_string(&found).unwrap();
    assert!(!json.contains("secret-row"), "{json}");
}

#[test]
fn several_commands_in_one_query_add_their_rows() {
    let mut answer = complete("INSERT 0 3");
    answer.extend(complete("UPDATE 4"));
    answer.extend(ready());
    let (_, found) = play(100, &[(CLIENT, query("insert …; update …")), (TARGET, answer)]);
    assert_eq!(found[0].outcome, ok("UPDATE 4", Some(7)));
}

#[test]
fn an_error_is_reported_with_its_code_and_message() {
    let mut answer = error("42P01", "relation \"nope\" does not exist");
    answer.extend(ready());
    let (_, found) = play(100, &[(CLIENT, query("select * from nope")), (TARGET, answer)]);
    assert_eq!(
        found[0].outcome,
        StatementOutcome::Error {
            code: "42P01".into(),
            message: "relation \"nope\" does not exist".into(),
        }
    );
}

#[test]
fn a_prepared_statement_is_reported_when_executed_without_its_values() {
    let mut sent = parse("s1", "select * from t where id = $1");
    sent.extend(bind("", "s1", b"secret-value"));
    sent.extend(execute(""));
    sent.extend(sync());
    let mut answer = message(b'1', b"");
    answer.extend(message(b'2', b""));
    answer.extend(row(b"x"));
    answer.extend(complete("SELECT 1"));
    answer.extend(ready());
    // The statement is run again, bound to other values.
    let mut again = bind("p", "s1", b"another");
    again.extend(execute("p"));
    again.extend(sync());
    let mut second = message(b'2', b"");
    second.extend(complete("SELECT 0"));
    second.extend(ready());
    let (_, found) = play(
        100,
        &[
            (CLIENT, sent),
            (TARGET, answer),
            (CLIENT, again),
            (TARGET, second),
        ],
    );
    assert_eq!(found.len(), 2);
    for statement in &found {
        assert_eq!(statement.kind, StatementKind::Execute);
        assert_eq!(statement.statement, "select * from t where id = $1");
    }
    assert_eq!(found[0].outcome, ok("SELECT 1", Some(1)));
    assert_eq!(found[1].outcome, ok("SELECT 0", Some(0)));
    let json = serde_json::to_string(&found).unwrap();
    assert!(!json.contains("secret-value") && !json.contains("another"));
}

#[test]
fn a_failed_parse_is_reported_and_what_follows_it_is_not() {
    let mut sent = parse("", "selec 1");
    sent.extend(bind("", "", b"v"));
    sent.extend(execute(""));
    sent.extend(sync());
    let mut answer = error("42601", "syntax error");
    answer.extend(ready());
    let (_, found) = play(
        100,
        &[
            (CLIENT, sent),
            (TARGET, answer),
            (CLIENT, query("select 1")),
            (TARGET, complete("SELECT 1")),
            (TARGET, ready()),
        ],
    );
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].kind, StatementKind::Parse);
    assert_eq!(found[0].statement, "selec 1");
    assert!(matches!(found[0].outcome, StatementOutcome::Error { .. }));
    assert_eq!(found[1].kind, StatementKind::Query);
    assert_eq!(found[1].seq, 2);
}

#[test]
fn a_suspended_portal_counts_the_rows_it_gave() {
    let mut sent = parse("", "select generate_series(1, 10)");
    sent.extend(bind("", "", b""));
    sent.extend(execute(""));
    sent.extend(sync());
    let mut answer = message(b'1', b"");
    answer.extend(message(b'2', b""));
    answer.extend(row(b"1"));
    answer.extend(row(b"2"));
    answer.extend(message(b's', b""));
    answer.extend(ready());
    let (_, found) = play(100, &[(CLIENT, sent), (TARGET, answer)]);
    assert_eq!(
        found[0].outcome,
        StatementOutcome::Ok {
            tag: None,
            rows: Some(2)
        }
    );
}

#[test]
fn a_commit_that_fails_at_the_sync_is_reported() {
    let mut sent = parse("", "insert into t values ($1)");
    sent.extend(bind("", "", b"v"));
    sent.extend(execute(""));
    sent.extend(sync());
    let mut answer = message(b'1', b"");
    answer.extend(message(b'2', b""));
    answer.extend(complete("INSERT 0 1"));
    answer.extend(error("23503", "deferred constraint"));
    answer.extend(ready());
    let (exchange, found) = play(100, &[(CLIENT, sent), (TARGET, answer)]);
    assert_eq!(found.len(), 2);
    assert_eq!(found[1].kind, StatementKind::Sync);
    assert!(exchange.pending.is_empty());
}

#[test]
fn a_long_statement_is_cut_and_says_so() {
    let (_, found) = play(
        6,
        &[
            (CLIENT, query("select 'a very long text'")),
            (TARGET, complete("SELECT 1")),
            (TARGET, ready()),
        ],
    );
    assert_eq!(found[0].statement, "select");
    assert!(found[0].truncated);
}

#[test]
fn a_closed_statement_is_forgotten() {
    let mut sent = parse("s1", "select 1");
    sent.extend(message(b'C', b"Ss1\0"));
    sent.extend(sync());
    let mut answer = message(b'1', b"");
    answer.extend(message(b'3', b""));
    answer.extend(ready());
    let (exchange, found) = play(100, &[(CLIENT, sent), (TARGET, answer)]);
    assert!(found.is_empty());
    assert!(exchange.prepared.is_empty());
    assert_eq!(exchange.prepared_bytes, 0);
    assert!(exchange.pending.is_empty());
}

#[test]
fn what_was_running_when_the_session_ended_is_reported_unfinished() {
    let (mut exchange, mut found) = play(100, &[(CLIENT, query("select pg_sleep(3600)"))]);
    exchange.finish(40, &mut |statement| found.push(statement));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].outcome, StatementOutcome::Unfinished);
    assert_eq!(found[0].duration_ms, 40);
    assert_eq!(exchange.statements(), 1);
}

#[test]
fn messages_split_anywhere_are_read_the_same() {
    let mut sent = query("select 1");
    sent.extend(query("select 2"));
    let mut answer = complete("SELECT 1");
    answer.extend(ready());
    answer.extend(complete("SELECT 1"));
    answer.extend(ready());
    let mut exchange = Exchange::new(100);
    let mut found = Vec::new();
    for byte in &sent {
        exchange.client(&[*byte], 0);
    }
    for byte in &answer {
        exchange.server(&[*byte], 1, &mut |statement| found.push(statement));
    }
    let texts: Vec<&str> = found.iter().map(|s| s.statement.as_str()).collect();
    assert_eq!(texts, ["select 1", "select 2"]);
}

#[test]
fn a_stream_that_makes_no_sense_stops_the_reading() {
    let mut exchange = Exchange::new(100);
    exchange.client(&[b'Q', 0, 0, 0, 1], 0);
    assert!(exchange.lost());
}

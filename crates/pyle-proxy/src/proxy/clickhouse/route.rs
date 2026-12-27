use base64::{Engine, engine::general_purpose::STANDARD};
use db_protocol::clickhouse::*;
use hyper::Request;
pub struct Route {
    pub db: String,
    pub user: String,
    pub query: Vec<(String, String)>,
    pub sql: Option<String>,
    pub session: Option<String>,
    pub decompress: bool,
}
fn set(field: &mut Option<String>, s: &str) -> Option<()> {
    if field.as_ref().is_some_and(|v| v != s) {
        return None;
    }
    *field = Some(s.to_string());
    Some(())
}
pub fn parse<B>(req: &mut Request<B>) -> Option<Route> {
    if !matches!(
        *req.method(),
        http::Method::GET | http::Method::POST | http::Method::HEAD
    ) {
        return None;
    }
    let mut db = None;
    let mut user = None;
    let mut query = vec![];
    let mut sql = None;
    let mut session = None;
    let mut decompress = false;
    for name in [DATABASE, USER, "authorization"] {
        for v in req.headers().get_all(name) {
            let v = v.to_str().ok()?;
            match name {
                DATABASE => set(&mut db, v)?,
                USER => set(&mut user, v)?,
                _ => {
                    let decoded =
                        String::from_utf8(STANDARD.decode(v.strip_prefix("Basic ")?).ok()?).ok()?;
                    set(&mut user, decoded.split_once(':')?.0)?
                }
            }
        }
    }
    for (k, v) in url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes()) {
        match k.as_ref() {
            "database" => set(&mut db, &v)?,
            "user" => set(&mut user, &v)?,
            "password" | "query_id" | "log_comment" | "log_queries" => continue,
            "decompress" => {
                if v != "0" && !v.eq_ignore_ascii_case("false") {
                    decompress = true;
                }
                query.push((k.into_owned(), v.into_owned()));
            }
            "session_id" => {
                if session.is_some() || v.is_empty() || v.len() > 512 {
                    return None;
                }
                session = Some(v.into_owned());
            }
            "role" | "replace_running_query" | "profile" => return None,
            _ => {
                if k == "query" {
                    if sql.is_some() {
                        return None;
                    }
                    sql = Some(v.to_string());
                }
                query.push((k.into_owned(), v.into_owned()))
            }
        }
    }
    match req.uri().path() {
        "/" | "/ping" => {}
        path => {
            let value = path.strip_prefix("/db/")?.trim_end_matches('/');
            if value.contains('/') {
                return None;
            }
            set(&mut db, value)?;
            *req.uri_mut() = http::Uri::from_static("/")
        }
    }
    Some(Route {
        db: db.filter(|v| !v.is_empty())?,
        user: user.unwrap_or_default(),
        query,
        session,
        sql,
        decompress,
    })
}

/// Strips leading whitespace, `-- ...` line comments, and `/* ... */` block
/// comments so statement classification cannot be bypassed by prefixing a
/// comment.
fn strip_leading_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(i) => s = &rest[i + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(i) => s = &rest[i + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

// Do not try to find the data boundary in an arbitrary binary INSERT.
pub fn sql(data: &[u8], limit: usize) -> (String, bool) {
    let Ok(text) = std::str::from_utf8(data) else {
        return (String::new(), true);
    };
    let trimmed = strip_leading_comments(text);
    let first_word_len = trimmed
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(trimmed.len());
    if trimmed[..first_word_len].eq_ignore_ascii_case("INSERT") {
        return ("INSERT".to_string(), true);
    }
    (
        text[..text.floor_char_boundary(limit.min(data.len()))].into(),
        text.len() > limit,
    )
}
#[test]
fn routing() {
    let mut req = Request::builder()
        .uri("/db/sales/?database=other")
        .body(())
        .unwrap();
    assert!(parse(&mut req).is_none());
    let mut req = Request::builder()
        .uri("/?database=sales&user=ro&password=s&query_id=abc")
        .body(())
        .unwrap();
    assert!(parse(&mut req).unwrap().query.is_empty());
    assert_eq!(
        sql(b"INSERT INTO x FORMAT CSV\nsecret", 300),
        ("INSERT".into(), true)
    );
}

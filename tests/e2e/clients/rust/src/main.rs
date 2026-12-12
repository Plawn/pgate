//! tokio-postgres and sqlx against pgated: `pgate-e2e-rust tokio-postgres|sqlx`.
//! Connection: the PG* environment. One `RESULT <scenario> <status> <detail>`
//! line per scenario, like the other clients of tests/e2e/clients.

use std::env;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{pin_mut, SinkExt, StreamExt};

type Outcome = Result<String, Box<dyn std::error::Error + Send + Sync>>;

const PAD: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn prefix() -> String {
    var("E2E_PREFIX")
}

fn rows() -> usize {
    env::var("E2E_COPY_ROWS")
        .ok()
        .and_then(|rows| rows.parse().ok())
        .unwrap_or(200_000)
}

fn tls_disabled() -> bool {
    env::var("PGSSLMODE").as_deref() == Ok("disable")
}

/// The rows of the COPY, a thousand lines at a time.
fn copy_chunks() -> impl Iterator<Item = Bytes> {
    let rows = rows();
    (0..rows).step_by(1000).map(move |start| {
        let mut chunk = String::new();
        for row in start..(start + 1000).min(rows) {
            chunk.push_str(&format!("{row}\t{PAD}\n"));
        }
        Bytes::from(chunk)
    })
}

fn newlines(chunk: &[u8]) -> usize {
    chunk.iter().filter(|byte| **byte == b'\n').count()
}

fn report(scenario: &str, outcome: Outcome) {
    let (status, detail) = match outcome {
        Ok(detail) => ("ok", detail),
        Err(error) => ("fail", error.to_string()),
    };
    let detail = detail.split_whitespace().collect::<Vec<_>>().join(" ");
    println!("RESULT {scenario} {status} {detail}");
}

mod with_tokio_postgres {
    use super::*;
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
    use tokio_postgres::config::SslMode;
    use tokio_postgres::error::SqlState;
    use tokio_postgres::{AsyncMessage, Client, Config, SimpleQueryMessage};
    use tokio_postgres_rustls::MakeRustlsConnect;

    /// verify-full: the CA of the port, the name asked for, our certificate.
    fn tls() -> MakeRustlsConnect {
        let mut roots = rustls::RootCertStore::empty();
        let builder = rustls::ClientConfig::builder();
        if tls_disabled() {
            return MakeRustlsConnect::new(
                builder.with_root_certificates(roots).with_no_client_auth(),
            );
        }
        let pem = |name: &str| std::io::BufReader::new(std::fs::File::open(var(name)).unwrap());
        for cert in rustls_pemfile::certs(&mut pem("PGSSLROOTCERT")) {
            roots.add(cert.unwrap()).unwrap();
        }
        let chain = rustls_pemfile::certs(&mut pem("PGSSLCERT"))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut pem("PGSSLKEY"))
            .unwrap()
            .unwrap();
        MakeRustlsConnect::new(
            builder
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, key)
                .unwrap(),
        )
    }

    async fn connect() -> Result<(Client, UnboundedReceiver<String>), tokio_postgres::Error> {
        let mut config = Config::new();
        if let Ok(password) = std::env::var("PGPASSWORD") {
            config.password(password);
        }
        config
            .host(var("PGHOST"))
            .port(var("PGPORT").parse().unwrap())
            .user(var("PGUSER"))
            .dbname(var("PGDATABASE"))
            .ssl_mode(if tls_disabled() {
                SslMode::Disable
            } else {
                SslMode::Require
            });
        let (client, mut connection) = config.connect(tls()).await?;
        let (notifications, received) = unbounded_channel();
        tokio::spawn(async move {
            let mut messages = futures_util::stream::poll_fn(move |cx| connection.poll_message(cx));
            while let Some(Ok(message)) = messages.next().await {
                if let AsyncMessage::Notification(notification) = message {
                    let _ = notifications.send(notification.payload().to_owned());
                }
            }
        });
        Ok((client, received))
    }

    async fn simple() -> Outcome {
        let (client, _) = connect().await?;
        let messages = client.simple_query("select 1+1").await?;
        let value = messages.iter().find_map(|message| match message {
            SimpleQueryMessage::Row(row) => row.get(0).map(str::to_owned),
            _ => None,
        });
        if value.as_deref() != Some("2") {
            return Err(format!("got {value:?}").into());
        }
        Ok(String::new())
    }

    async fn prepared() -> Outcome {
        let (client, _) = connect().await?;
        let add = client.prepare("select $1::int4 + $2::int4").await?;
        for a in 0..3i32 {
            let sum: i32 = client.query_one(&add, &[&a, &40i32]).await?.get(0);
            if sum != a + 40 {
                return Err(format!("got {sum}").into());
            }
        }
        Ok(String::new())
    }

    async fn transaction() -> Outcome {
        let (mut client, _) = connect().await?;
        let table = format!("{}_tx", prefix());
        client
            .batch_execute(&format!(
                "drop table if exists {table}; create table {table} (id int primary key, v text)"
            ))
            .await?;
        let lost = client.transaction().await?;
        lost.execute(&format!("insert into {table} values (1, 'lost')"), &[])
            .await?;
        lost.rollback().await?;
        let kept = client.transaction().await?;
        kept.execute(
            &format!("insert into {table} values ($1, $2)"),
            &[&2i32, &"kept"],
        )
        .await?;
        kept.commit().await?;
        let rows = client.query(&format!("select v from {table}"), &[]).await?;
        if rows.len() != 1 || rows[0].get::<_, &str>(0) != "kept" {
            return Err(format!("{} rows", rows.len()).into());
        }
        Ok(String::new())
    }

    async fn copy() -> Outcome {
        let (client, _) = connect().await?;
        let table = format!("{}_copy", prefix());
        client
            .batch_execute(&format!(
                "drop table if exists {table}; create table {table} (id int, payload text)"
            ))
            .await?;
        let sink = client
            .copy_in::<_, Bytes>(&format!("copy {table} from stdin"))
            .await?;
        pin_mut!(sink);
        for chunk in copy_chunks() {
            sink.send(chunk).await?;
        }
        let sent = sink.finish().await?;
        let stream = client.copy_out(&format!("copy {table} to stdout")).await?;
        pin_mut!(stream);
        let mut back = 0;
        while let Some(chunk) = stream.next().await {
            back += newlines(&chunk?);
        }
        if sent as usize != rows() || back != rows() {
            return Err(format!("{sent} rows sent, {back} back").into());
        }
        Ok(format!("{back} rows each way"))
    }

    async fn notify() -> Outcome {
        let (listener, mut received) = connect().await?;
        let (sender, _) = connect().await?;
        let channel = format!("{}_ch", prefix());
        listener.batch_execute(&format!("listen {channel}")).await?;
        sender
            .batch_execute(&format!("notify {channel}, 'hello'"))
            .await?;
        match tokio::time::timeout(Duration::from_secs(10), received.recv()).await {
            Ok(Some(payload)) if payload == "hello" => Ok(String::new()),
            other => Err(format!("got {other:?}").into()),
        }
    }

    async fn cancel() -> Outcome {
        let (client, _) = connect().await?;
        let token = client.cancel_token();
        let cancelling = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            token.cancel_query(tls()).await
        });
        let started = Instant::now();
        let outcome = client.batch_execute("select pg_sleep(30)").await;
        cancelling.await??;
        match outcome {
            Err(error) if error.code() == Some(&SqlState::QUERY_CANCELED) => {
                if started.elapsed() > Duration::from_secs(15) {
                    return Err("cancelled too late".into());
                }
                Ok(String::new())
            }
            other => Err(format!("not cancelled: {other:?}").into()),
        }
    }

    pub async fn run() {
        report("simple", simple().await);
        report("prepared", prepared().await);
        report("transaction", transaction().await);
        report("copy", copy().await);
        report("notify", notify().await);
        report("cancel", cancel().await);
    }
}

mod with_sqlx {
    use super::*;
    use sqlx::postgres::{PgConnectOptions, PgListener, PgPool, PgPoolOptions};
    use sqlx::Row;

    /// sqlx reads PGHOST, PGPORT, PGUSER, PGDATABASE and the PGSSL* variables.
    async fn pool() -> Result<PgPool, sqlx::Error> {
        PgPoolOptions::new()
            .max_connections(4)
            .connect_with(PgConnectOptions::new())
            .await
    }

    async fn simple(pool: &PgPool) -> Outcome {
        let row = sqlx::raw_sql("select 1+1").fetch_one(pool).await?;
        let value: i32 = row.try_get(0)?;
        if value != 2 {
            return Err(format!("got {value}").into());
        }
        Ok(String::new())
    }

    async fn prepared(pool: &PgPool) -> Outcome {
        // Prepared on first use, then found in the cache of the connection.
        let mut conn = pool.acquire().await?;
        for a in 0..3i32 {
            let sum: i32 = sqlx::query_scalar("select $1::int4 + $2::int4")
                .bind(a)
                .bind(40i32)
                .fetch_one(&mut *conn)
                .await?;
            if sum != a + 40 {
                return Err(format!("got {sum}").into());
            }
        }
        Ok(String::new())
    }

    async fn transaction(pool: &PgPool) -> Outcome {
        let table = format!("{}_tx", prefix());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "drop table if exists {table}; create table {table} (id int primary key, v text)"
        )))
        .execute(pool)
        .await?;
        let mut lost = pool.begin().await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "insert into {table} values (1, 'lost')"
        )))
        .execute(&mut *lost)
        .await?;
        lost.rollback().await?;
        let mut kept = pool.begin().await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "insert into {table} values ($1, $2)"
        )))
        .bind(2i32)
        .bind("kept")
        .execute(&mut *kept)
        .await?;
        kept.commit().await?;
        let values: Vec<String> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("select v from {table}")))
                .fetch_all(pool)
                .await?;
        if values != ["kept"] {
            return Err(format!("got {values:?}").into());
        }
        Ok(String::new())
    }

    async fn copy(pool: &PgPool) -> Outcome {
        let table = format!("{}_copy", prefix());
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "drop table if exists {table}; create table {table} (id int, payload text)"
        )))
        .execute(pool)
        .await?;
        let mut conn = pool.acquire().await?;
        let mut sink = conn
            .copy_in_raw(&format!("copy {table} from stdin"))
            .await?;
        for chunk in copy_chunks() {
            sink.send(chunk).await?;
        }
        let sent = sink.finish().await?;
        let mut stream = conn
            .copy_out_raw(&format!("copy {table} to stdout"))
            .await?;
        let mut back = 0;
        while let Some(chunk) = stream.next().await {
            back += newlines(&chunk?);
        }
        if sent as usize != rows() || back != rows() {
            return Err(format!("{sent} rows sent, {back} back").into());
        }
        Ok(format!("{back} rows each way"))
    }

    async fn notify(pool: &PgPool) -> Outcome {
        let channel = format!("{}_ch", prefix());
        let mut listener = PgListener::connect_with(pool).await?;
        listener.listen(&channel).await?;
        sqlx::query("select pg_notify($1, 'hello')")
            .bind(&channel)
            .execute(pool)
            .await?;
        let got = tokio::time::timeout(Duration::from_secs(10), listener.recv()).await??;
        if got.payload() != "hello" {
            return Err(format!("got {:?}", got.payload()).into());
        }
        Ok(String::new())
    }

    pub async fn run() {
        let pool = match pool().await {
            Ok(pool) => pool,
            Err(error) => return report("start", Err(error.into())),
        };
        report("simple", simple(&pool).await);
        report("prepared", prepared(&pool).await);
        report("transaction", transaction(&pool).await);
        report("copy", copy(&pool).await);
        report("notify", notify(&pool).await);
        println!("RESULT cancel skip sqlx has no call to cancel a running query");
    }
}

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    match env::args().nth(1).as_deref() {
        Some("tokio-postgres") => with_tokio_postgres::run().await,
        Some("sqlx") => with_sqlx::run().await,
        _ => {
            eprintln!("usage: pgate-e2e-rust tokio-postgres|sqlx");
            std::process::exit(2);
        }
    }
}

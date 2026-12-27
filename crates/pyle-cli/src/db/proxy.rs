//! `pyle db proxy`.

use std::net::{IpAddr, SocketAddr};

use pyle_common::{DatabaseName, RoleName};

use super::access::access;
use crate::commands::human_duration;
use crate::error::{Result, fail};
use crate::tunnel::{self, Tunnel};

pub struct ProxyOptions {
    pub native: bool,
    pub profile: Option<String>,
    pub database: DatabaseName,
    pub role: Option<RoleName>,
    pub bind: IpAddr,
    pub port: Option<u16>,
    pub allow_remote: bool,
    pub password_stdout: bool,
}

/// Open an authenticated tunnel until interrupted.
pub fn proxy(options: ProxyOptions) -> Result<()> {
    if !options.bind.is_loopback() && !options.allow_remote {
        return Err(fail(format!(
            "refusing to listen on {} without --allow-remote: the local protocol is not encrypted",
            options.bind
        )));
    }
    let access = access(options.profile, options.database, options.role)?;
    let protocol = if options.native {
        let wire = pyle_common::Protocol::ClickhouseNative;
        if !access
            .profile
            .databases
            .iter()
            .any(|d| d.name == access.database && d.protocols.contains(&wire))
        {
            return Err(fail("ClickHouse Native not enabled on this target"));
        }
        wire
    } else {
        access.engine.default_protocol()
    };
    let endpoint = access.profile.endpoint(protocol)?;
    let (database, user, remaining) = (
        access.database.to_string(),
        access.user.clone(),
        access.remaining,
    );
    let exposed = !options.bind.is_loopback();
    let engine = access.engine;
    let port = options.port.unwrap_or(match engine {
        pyle_common::Engine::Clickhouse if options.native => 9000,
        pyle_common::Engine::Clickhouse => 8123,
        pyle_common::Engine::Doris | pyle_common::Engine::Mysql => 3306,
        _ => 5433,
    });
    let tunnel = Tunnel {
        protocol,
        engine: access.engine,
        profile_server: access.profile.server.clone(),
        subject: access.profile.identity.sub.clone(),
        local_password: None,
        source: access.dir.into(),
        host: endpoint.host.clone(),
        port: endpoint.port,
        database: access.database.into_string(),
        user: access.user,
        application: tunnel::ApplicationName::cli("proxy"),
    };
    tunnel::run(
        tunnel,
        SocketAddr::new(options.bind, port),
        move |local, password| {
            use std::io::IsTerminal;
            if !options.password_stdout && !std::io::stdout().is_terminal() {
                return Err(fail(
                    "refusing to print a tunnel password to redirected stdout. Use --password-stdout only with a private pipe, or pyle run",
                ));
            }
            // Clients on this machine are told the loopback address even when
            // the tunnel listens more widely.
            let shown = if local.ip().is_unspecified() || local.ip().is_loopback() {
                SocketAddr::new(
                    if local.is_ipv4() {
                        IpAddr::from([127, 0, 0, 1])
                    } else {
                        local.ip()
                    },
                    local.port(),
                )
            } else {
                local
            };
            println!(
                "Tunnel open on {local}: database {database} as {user}, through {}:{}.",
                endpoint.host, endpoint.port
            );
            println!(
                "Certificate valid for {}; after a `pyle login` the tunnel uses the new one.",
                human_duration(remaining)
            );
            println!();
            match engine {
                pyle_common::Engine::Clickhouse if options.native => {
                    println!("  Native   {shown}")
                }
                pyle_common::Engine::Clickhouse => println!("  URL   http://{shown}/"),
                pyle_common::Engine::Doris | pyle_common::Engine::Mysql => println!(
                    "  URL   mysql://{}@{shown}/{}",
                    percent_encode(&user),
                    percent_encode(&database)
                ),
                _ => println!("{}", connection_urls(shown, &database, &user)),
            }
            println!();
            println!("Local password: {password}");
            if exposed {
                eprintln!(
                    "WARNING: the client-to-tunnel link is unencrypted. Use only a trusted network."
                );
            }
            println!("Ctrl-C closes it.");
            // Scripts wait for these lines on a pipe.
            std::io::Write::flush(&mut std::io::stdout()).map_err(|e| fail(e.to_string()))
        },
    )
}

/// What to paste in an application, in DBeaver or in DataGrip.
fn connection_urls(local: SocketAddr, database: &str, user: &str) -> String {
    let (database, user) = (percent_encode(database), percent_encode(user));
    format!(
        "  URL   postgresql://{user}@{local}/{database}?sslmode=disable\n  \
           JDBC  jdbc:postgresql://{local}/{database}?user={user}&sslmode=disable"
    )
}

pub(crate) fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_urls_escape_names() {
        let local: SocketAddr = "127.0.0.1:5433".parse().unwrap();
        assert_eq!(
            connection_urls(local, "demo", "alice"),
            "  URL   postgresql://alice@127.0.0.1:5433/demo?sslmode=disable\n  \
               JDBC  jdbc:postgresql://127.0.0.1:5433/demo?user=alice&sslmode=disable"
        );
        let odd = connection_urls(local, "my db", "a@b");
        assert!(odd.contains("postgresql://a%40b@127.0.0.1:5433/my%20db?"));
        assert!(odd.contains("/my%20db?user=a%40b&"));
    }
}

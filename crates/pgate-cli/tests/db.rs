//! `pgate db connect`, `db env` and `db proxy`: the real binary, the stub
//! control API of the login tests, and a stand-in for the PostgreSQL port of
//! pgated that demands a certificate of the user CA.

mod common;

use std::io::Write;
use std::net::{TcpListener, TcpStream};

use serde_json::json;

use common::closed::ClosedPort;
use common::tunnel::*;
use common::*;

#[test]
fn the_tunnel_relays_plain_clients_with_the_login_certificate() {
    let stub = Stub::start();
    let pgated = FakePgated::start(&stub.ca_pem);
    stub.state().proxy = pgated.advertised();
    let home = Home::new("db-proxy");
    assert_success(&home.login(&stub, &[]));

    let tunnel = Tunnel::open(&home, &["demo", "--role", "demo_ro"]);
    let local = format!("127.0.0.1:{}", tunnel.port);
    assert!(
        tunnel.banner.contains(&format!(
            "  URL   postgresql://demo_ro@{local}/demo?sslmode=disable\n"
        )),
        "{}",
        tunnel.banner
    );
    assert!(tunnel.banner.contains(&format!(
        "  JDBC  jdbc:postgresql://{local}/demo?user=demo_ro&sslmode=disable\n"
    )));

    // No database handshake is forwarded on an incorrect local password.
    let mut wrong = tunnel.authenticate(&[("user", "alice")], "wrong");
    let mut byte = [0];
    assert!(!matches!(std::io::Read::read(&mut wrong, &mut byte), Ok(1)));
    assert!(pgated.seen.lock().unwrap().is_empty());

    // A driver that first offers TLS is told no, and carries on in clear.
    let mut probe = TcpStream::connect(&local).unwrap();
    probe.write_all(&SSL_REQUEST).unwrap();
    assert_eq!(read(&mut probe, 1), b"N");
    drop(probe);

    // Whatever the client asks for, it gets the database and the role of the
    // command line; the rest of its startup goes through.
    let mut client = tunnel.startup(&[
        ("user", "postgres"),
        ("database", "secrets"),
        ("application_name", "DBeaver"),
    ]);
    assert_eq!(read(&mut client, WELCOME.len()), WELCOME);
    client.write_all(b"Q-select-1").unwrap();
    assert_eq!(read(&mut client, 10), b"Q-select-1");
    let expected = [
        ("user", "demo_ro"),
        ("database", "demo"),
        ("application_name", "pgate-cli/proxy DBeaver"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .to_vec();
    assert_eq!(pgated.seen(1), [Seen::Startup(expected)]);
    // The tunnel offers the hybrid post-quantum key exchange, and gets it.
    assert_eq!(
        *pgated.key_exchanges.lock().unwrap(),
        [rustls::NamedGroup::X25519MLKEM768]
    );

    // A cancel request travels to pgated too, on a connection of its own.
    let mut cancel = TcpStream::connect(&local).unwrap();
    cancel.write_all(&CANCEL_REQUEST).unwrap();
    assert_eq!(pgated.seen(1), [Seen::Cancel(CANCEL_REQUEST.to_vec())]);
    // The session it was sent beside is still there.
    client.write_all(b"still-here").unwrap();
    assert_eq!(read(&mut client, 10), b"still-here");

    // The certificate expires while the tunnel runs: new connections are
    // told what to do, in words, by a PostgreSQL error.
    expire_certificate(&home, &stub);
    let mut refused = tunnel.startup(&[("user", "alice")]);
    let error = error_response(&mut refused);
    assert!(error.starts_with("SFATAL|VFATAL|C28000|M"), "{error}");
    assert!(
        error.contains("your pgate certificate has expired: run `pgate login`"),
        "{error}"
    );

    // `pgate login` in another terminal is enough: same tunnel, new certificate.
    assert_success(&home.run(&["login"]));
    let mut again = tunnel.startup(&[("user", "alice")]);
    assert_eq!(read(&mut again, WELCOME.len()), WELCOME);

    // After a logout the tunnel has nothing to authenticate with.
    assert_success(&home.run(&["logout"]));
    let mut closed = tunnel.startup(&[("user", "alice")]);
    assert!(error_response(&mut closed).contains("run `pgate login`"));
}

#[test]
fn the_tunnel_says_when_pgated_cannot_be_reached_or_trusted() {
    let stub = Stub::start();
    let home = Home::new("db-proxy-errors");

    // Nothing listens on the advertised port.
    let closed_port = ClosedPort::new();
    let closed = closed_port.addr.port();
    stub.state().proxy = json!({ "host": null, "port": closed, "ca": null });
    assert_success(&home.login(&stub, &[]));
    let tunnel = Tunnel::open(&home, &["demo"]);
    // No role given: the user name, for which pgated picks the role.
    assert!(tunnel.banner.contains("database demo as alice"));
    let error = error_response(&mut tunnel.startup(&[("user", "x")]));
    assert!(error.starts_with("SFATAL|VFATAL|C08006|M"), "{error}");
    assert!(
        error.contains(&format!("cannot reach pgated: 127.0.0.1:{closed}")),
        "{error}"
    );
    drop(tunnel);

    // A port that presents a certificate the server never announced.
    let pgated = FakePgated::start(&stub.ca_pem);
    let other = FakePgated::start(&stub.ca_pem);
    stub.state().proxy = json!({ "host": null, "port": pgated.port, "ca": other.cert_pem });
    assert_success(&home.run(&["login"]));
    let tunnel = Tunnel::open(&home, &["demo"]);
    let error = error_response(&mut tunnel.startup(&[("user", "x")]));
    assert!(error.contains("C08006"), "{error}");
    assert!(error.contains("TLS with 127.0.0.1"), "{error}");
    assert!(pgated.seen.lock().unwrap().is_empty());
}

#[test]
fn the_tunnel_stays_on_the_loopback_unless_told_otherwise() {
    let stub = Stub::start();
    let home = Home::new("db-proxy-bind");
    assert_fails_as(&home.run(&["db", "proxy", "demo"]), 3, "not logged in");
    assert_success(&home.login(&stub, &[]));

    assert_fails_with(
        &home.run(&["db", "proxy", "demo", "--bind", "0.0.0.0"]),
        "refusing to listen on 0.0.0.0",
    );
    let redirected = home.run(&["db", "proxy", "demo", "--port", "0"]);
    assert_fails_with(&redirected, "refusing to print a tunnel password");
    assert!(redirected.stdout.is_empty());
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    assert_fails_with(
        &home.run(&["db", "proxy", "demo", "--port", &port]),
        "already in use: pick another port with --port",
    );

    expire_certificate(&home, &stub);
    assert_fails_as(
        &home.run(&["db", "proxy", "demo"]),
        3,
        "your certificate has expired: run `pgate login`",
    );
}

//! `pgated health` on the real binary: the health check of the container.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

/// A control API that answers one request with `status_line`.
fn answering(status_line: &'static str) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        // In one write: `pgated health` leaves once it has the status line,
        // and a second write would then be reset.
        let answer = format!("{status_line}\r\ncontent-length: 2\r\n\r\nOK");
        stream.write_all(answer.as_bytes()).unwrap();
        request
    });
    (port, served)
}

fn health(port: u16) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_pgated"))
        .args(["health", "--port", &port.to_string()])
        .output()
        .unwrap()
}

#[test]
fn health_succeeds_when_the_api_answers_200() {
    let (port, served) = answering("HTTP/1.1 200 OK");
    let output = health(port);
    assert!(output.status.success(), "{output:?}");
    let request = served.join().unwrap();
    assert!(request.starts_with(b"GET /health HTTP/1.0\r\n"));
}

#[test]
fn health_fails_on_any_other_answer_and_when_nothing_listens() {
    let (port, served) = answering("HTTP/1.1 503 Service Unavailable");
    let output = health(port);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("503"));
    served.join().unwrap();

    // The port was just freed: nobody answers on it.
    assert_eq!(health(port).status.code(), Some(1));
}

#[test]
fn health_reads_the_port_of_the_api_from_its_variable() {
    let (port, served) = answering("HTTP/1.1 200 OK");
    let output = Command::new(env!("CARGO_BIN_EXE_pgated"))
        .arg("health")
        .env("R2E_SERVER_PORT", port.to_string())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    served.join().unwrap();
}

//! Repeatable loopback-only mTLS relay exercise. No external accounts or targets.
mod common;

use common::{
    fake_pg::{Event, FakePostgres, Script},
    pg::{Server, connect_as},
    relay::{alice, open, policy, wait_until},
};
use pgate_proxy::{config::ListenerSettings, pg::upstream::Targets};
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
    time::timeout,
};

// Includes the client generator, proxy and scripted SQL target.
#[cfg(target_os = "linux")]
fn resident_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[cfg(target_os = "macos")]
fn resident_kib() -> Option<u64> {
    let out = std::process::Command::new("/bin/ps")
        .args(["-p", &std::process::id().to_string(), "-o", "rss="])
        .output()
        .ok()?;
    std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn resident_kib() -> Option<u64> {
    None
}

fn latency(samples: &mut [u128]) -> serde_json::Value {
    samples.sort_unstable();
    let pct = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
    json!({"p50":pct(50),"p95":pct(95),"p99":pct(99),"max":pct(100)})
}

async fn exercise(n: usize, batch: usize, hold: Duration, blocks: usize, waves: usize) {
    let mut target = FakePostgres::start(Script::Echo).await;
    // The test listener binds IPv4 only. Avoid resolver work and failed
    // IPv6 connection attempts when measuring thousands of sessions.
    let targets = Targets::new([target.target_with("demo", |db| db.host = "127.0.0.1".into())]);
    let rules = policy(&targets);
    let server = Arc::new(
        Server::start_full(
            ListenerSettings {
                max_sessions: n as u64,
                ..Default::default()
            },
            targets,
            rules,
        )
        .await,
    );
    for wave in 1..=waves {
        let cert = Arc::new(server.login(&alice()));
        let mut clients = Vec::with_capacity(n);
        let mut connects = Vec::with_capacity(n);
        let mut round_trips = Vec::with_capacity(n);
        let started = Instant::now();
        // Limit simultaneous handshakes independently from sessions held open.
        while clients.len() < n {
            let mut opening = JoinSet::new();
            for _ in 0..batch.min(n - clients.len()) {
                let (s, c) = (server.clone(), cert.clone());
                opening.spawn(async move {
                    let before = Instant::now();
                    let mut stream = s.tls(Some(&c)).await;
                    open(&mut stream, "demo_ro", "demo").await;
                    (stream, before.elapsed().as_micros())
                });
            }
            timeout(Duration::from_secs(30), async {
                while let Some(done) = opening.join_next().await {
                    let (stream, elapsed) = done.unwrap();
                    connects.push(elapsed);
                    clients.push(stream);
                    assert!(matches!(target.next_event().await, Event::Startup(_)));
                }
            })
            .await
            .expect("opening sessions stalled");
        }
        let ramp = started.elapsed();
        assert_eq!(server.context.relayed_sessions(), n);
        // Verify a clean refusal at capacity, then recheck all established streams.
        timeout(Duration::from_secs(10), async {
            let mut extra = server.tls(Some(&cert)).await;
            assert_eq!(
                connect_as(&mut extra, "demo_ro", "demo").await.code,
                "53300"
            );
        })
        .await
        .expect("overload refusal stalled");
        tokio::time::sleep(hold).await;
        let full_kib = resident_kib();
        let transferring = Instant::now();
        let mut transfers = JoinSet::new();
        for (index, mut stream) in clients.into_iter().enumerate() {
            transfers.spawn(async move {
                let mut block = vec![0u8; 8192];
                block[..8].copy_from_slice(&(index as u64).to_be_bytes());
                let mut echo = vec![0u8; block.len()];
                let mut first = 0;
                for seq in 0..blocks {
                    block[8..16].copy_from_slice(&(seq as u64).to_be_bytes());
                    let before = Instant::now();
                    timeout(Duration::from_secs(30), async {
                        stream.write_all(&block).await.unwrap();
                        stream.flush().await.unwrap();
                        stream.read_exact(&mut echo).await.unwrap();
                    })
                    .await
                    .expect("relay stopped making progress");
                    if seq == 0 {
                        first = before.elapsed().as_micros()
                    }
                    assert!(echo == block, "relay payload mismatch");
                }
                stream.shutdown().await.unwrap();
                first
            });
        }
        while let Some(done) = transfers.join_next().await {
            round_trips.push(done.unwrap())
        }
        let transfer = transferring.elapsed();
        for _ in 0..n {
            assert!(matches!(target.next_event().await, Event::Closed))
        }
        wait_until("sessions not reclaimed", || {
            server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
        })
        .await;
        // Reconnecting after saturation is required even on the last wave.
        timeout(Duration::from_secs(10), async {
            let mut fresh = server.tls(Some(&cert)).await;
            open(&mut fresh, "demo_ro", "demo").await;
            fresh.shutdown().await.unwrap();
            assert!(matches!(target.next_event().await, Event::Startup(_)));
            assert_eq!(target.next_event().await, Event::Closed);
        })
        .await
        .expect("reconnection stalled");
        wait_until("reconnected session not reclaimed", || {
            server.context.active_sessions() == 0 && server.context.relayed_sessions() == 0
        })
        .await;
        let bytes = n as u64 * blocks as u64 * 8192;
        println!(
            "{}",
            json!({
                "scenario":"loopback_relay",
                "wave":wave,
                "sessions":n,
                "batch":batch,
                "hold_s":hold.as_secs(),
                "ramp_ms":ramp.as_millis(),
                "connect_us":latency(&mut connects),
                "first_echo_us":latency(&mut round_trips),
                "bytes_each_way":bytes,
                "transfer_ms":transfer.as_millis(),
                "rss_full_kib":full_kib,
                "rss_after_kib":resident_kib(),
                "reclaimed":true,
                "reconnected":true,
                "overflow_sqlstate":"53300"
            })
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saturated_relay_recovers_without_losing_existing_sessions() {
    exercise(12, 6, Duration::ZERO, 2, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit local capacity test, see docs/deploy/resilience.md"]
async fn measure_local_relay() {
    fn setting(key: &str, default: usize, max: usize) -> usize {
        let n = std::env::var(key)
            .map(|s| s.parse().expect("expected an unsigned integer"))
            .unwrap_or(default);
        assert!((1..=max).contains(&n), "{key} must be in 1..={max}");
        n
    }
    exercise(
        setting("PGATE_LOAD_SESSIONS", 1000, 10000),
        setting("PGATE_LOAD_BATCH", 32, 256),
        Duration::from_secs(setting("PGATE_LOAD_HOLD", 2, 1800) as u64),
        setting("PGATE_LOAD_BLOCKS", 1, 1048576),
        setting("PGATE_LOAD_WAVES", 1, 10000),
    )
    .await;
}

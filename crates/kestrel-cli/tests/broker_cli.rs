//! `kestrel broker`, `kestrel health` and `kestrel completions` as a user
//! runs them: the real binary, real processes, real signals.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use kestrel_codec::{Connect, Packet, ReasonCode, decode, encode};

const KESTREL: &str = env!("CARGO_BIN_EXE_kestrel");

/// A `kestrel` command with no inherited `KESTREL_*` settings and no chance
/// of picking up a real /etc/kestrel/kestrel.toml (an empty config file).
fn kestrel(args: &[&str]) -> Command {
    let mut command = Command::new(KESTREL);
    command.args(args);
    for (name, _) in std::env::vars() {
        if name.starts_with("KESTREL_") {
            command.env_remove(name);
        }
    }
    command.env("KESTREL_CONFIG", empty_config());
    command
}

fn empty_config() -> PathBuf {
    write_config("empty", "")
}

fn write_config(name: &str, text: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kestrel-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.toml"));
    std::fs::write(&path, text).unwrap();
    path
}

/// Runs to completion; takes `Command` or `&mut Command` (after `.env(..)`).
fn run(mut command: impl std::borrow::BorrowMut<Command>) -> Output {
    command.borrow_mut().output().expect("run kestrel")
}

/// A port nothing listens on right now (bind :0, read it, release it).
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Runs `kestrel broker` on a free port; waits until `kestrel health` passes.
struct Broker {
    child: Child,
    address: String,
}

impl Broker {
    fn start() -> Self {
        let address = format!("127.0.0.1:{}", free_port());
        let child = kestrel(&["broker", "--bind", &address])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn broker");
        let broker = Self { child, address };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let health = run(kestrel(&["health", "-q", "--address", &broker.address]));
            if health.status.success() {
                return broker;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("broker did not become healthy");
    }

    fn wait(&mut self, within: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "broker still running");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_packet(stream: &mut TcpStream) -> Option<Packet> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = BytesMut::new();
    let mut chunk = [0u8; 256];
    loop {
        if let Some(packet) = decode(&mut buf, 1 << 20).unwrap() {
            return Some(packet);
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn mqtt_connect(address: &str) -> TcpStream {
    let mut stream = TcpStream::connect(address).unwrap();
    let mut out = BytesMut::new();
    encode(
        &Packet::Connect(Box::new(Connect::new("signal-test", 60))),
        &mut out,
    )
    .unwrap();
    stream.write_all(&out).unwrap();
    assert!(matches!(read_packet(&mut stream), Some(Packet::ConnAck(_))));
    stream
}

#[test]
fn check_config_prints_the_effective_config() {
    let path = write_config("good", "[limits]\nmax_connections = 64\n");
    let out = run(kestrel(&[
        "broker",
        "check-config",
        "--config",
        path.to_str().unwrap(),
    ]));
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("max_connections = 64"), "{stdout}");
    assert!(stdout.contains("memory budgets add up to"), "{stdout}");
    assert!(stdout.contains("KESTREL_BIND"), "{stdout}");
}

#[test]
fn bad_config_exits_2_with_line_and_column() {
    let path = write_config("bad", "[limits]\n\nmax_packet_size = \"1GiB\"\n");
    let out = run(kestrel(&[
        "broker",
        "check-config",
        "-c",
        path.to_str().unwrap(),
    ]));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("bad.toml:3:19"), "{stderr}");
    assert!(stderr.contains("max_packet_size"), "{stderr}");

    // `run` refuses it the same way, before binding anything.
    let out = run(kestrel(&["broker", "-c", path.to_str().unwrap()]));
    assert_eq!(out.status.code(), Some(2), "{out:?}");

    // A config file that doesn't exist, when named explicitly, is an error.
    let out = run(kestrel(&[
        "broker",
        "check-config",
        "-c",
        "/nonexistent/k.toml",
    ]));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn env_overrides_reach_the_config() {
    let out = run(kestrel(&["broker", "check-config"]).env("KESTREL_BIND", "0.0.0.0:19999"));
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("bind = \"0.0.0.0:19999\""), "{stdout}");

    let out = run(kestrel(&["broker", "check-config"]).env("KESTREL_LOG", "loud"));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn version_shows_the_build() {
    let out = run(kestrel(&["broker", "version"]));
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with(&format!("kestrel {}", env!("CARGO_PKG_VERSION"))));
    assert!(stdout.contains("commit:"), "{stdout}");
}

#[test]
fn health_fails_when_nothing_listens() {
    let address = format!("127.0.0.1:{}", free_port());
    let started = Instant::now();
    let out = run(kestrel(&[
        "health",
        "--address",
        &address,
        "--timeout",
        "1s",
    ]));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(started.elapsed() < Duration::from_secs(5), "quick failure");
}

#[test]
fn completions_for_bash() {
    let out = run(kestrel(&["completions", "bash"]));
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("kestrel"));
}

/// The full path: a real `kill -TERM`, a connected client gets DISCONNECT
/// 0x8B Server shutting down, the process exits 0.
#[cfg(unix)]
#[test]
fn sigterm_shuts_down_gracefully() {
    let mut broker = Broker::start();
    let mut client = mqtt_connect(&broker.address);

    let pid = broker.child.id().to_string();
    let kill = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(kill.success());

    match read_packet(&mut client) {
        Some(Packet::Disconnect(d)) => assert_eq!(d.reason_code, ReasonCode::ServerShuttingDown),
        other => panic!("expected DISCONNECT 0x8B, got {other:?}"),
    }
    let status = broker.wait(Duration::from_secs(10));
    assert_eq!(status.code(), Some(0), "graceful shutdown exits 0");

    let mut stderr = String::new();
    broker
        .child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.contains("SIGTERM"), "{stderr}");
    assert!(stderr.contains("all connections closed"), "{stderr}");
}

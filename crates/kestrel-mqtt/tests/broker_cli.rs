//! `kestrel broker`, `kestrel admin`, `kestrel health` and `kestrel
//! completions` as a user runs them: the real binary, real processes, real
//! signals.
//!
//! Brokers here get a `[listener.plain]` (with `allow_insecure_plain`) next
//! to their TLS listener, so the tests can speak MQTT with a few lines of
//! blocking code; authentication and authorisation are the same on both
//! listeners. Each test has its own state directory, so development
//! credentials never land in the real `~/.local/state`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use kestrel_codec::{
    Connect, Packet, PacketId, Password, Publish, QoS, ReasonCode, decode, encode,
};
use kestrel_topic::TopicName;

const KESTREL: &str = env!("CARGO_BIN_EXE_kestrel");

/// A directory of its own for one test.
fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kestrel-mqtt-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A `kestrel` command with no inherited `KESTREL_*` settings, an empty
/// config file (never the real /etc/kestrel/kestrel.toml) and the test's
/// own state directory.
fn kestrel(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(KESTREL);
    command.args(args);
    for (name, _) in std::env::vars() {
        if name.starts_with("KESTREL_") {
            command.env_remove(name);
        }
    }
    command.env("KESTREL_CONFIG", write_file(dir, "empty.toml", ""));
    command.env("KESTREL_STATE_DIR", dir.join("state"));
    command
}

fn write_file(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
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

/// `kestrel broker` with a TLS listener and a plain one, both on free ports.
struct Broker {
    child: Child,
    plain: String,
}

impl Broker {
    /// `extra` is appended to the config (e.g. `[auth]` settings).
    fn start(dir: &Path, extra: &str) -> Self {
        let tls = format!("127.0.0.1:{}", free_port());
        let plain = format!("127.0.0.1:{}", free_port());
        let config = write_file(
            dir,
            "broker.toml",
            &format!(
                "[listener]\nbind = \"{tls}\"\n\
                 [listener.plain]\nbind = \"{plain}\"\nallow_insecure_plain = true\n\
                 [limits]\nmax_connection_rate_per_ip = \"1000/1s\"\n{extra}"
            ),
        );
        let child = kestrel(dir, &["broker", "-c", config.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn broker");
        let _ = tls; // the TLS listener exists too; these tests use the plain one
        let mut broker = Self { child, plain };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if TcpStream::connect(&broker.plain).is_ok() {
                return broker;
            }
            if let Some(status) = broker.child.try_wait().unwrap() {
                panic!("broker exited early: {status}: {}", broker.stderr());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("broker did not start listening");
    }

    fn signal(&self, signal: &str) {
        let pid = self.child.id().to_string();
        let kill = Command::new("kill").args([signal, &pid]).status().unwrap();
        assert!(kill.success());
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

    /// Everything it logged (stops the broker first if needed).
    fn stderr(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let mut text = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            stderr.read_to_string(&mut text).unwrap();
        }
        text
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

fn send(stream: &mut TcpStream, packet: &Packet) {
    let mut out = BytesMut::new();
    encode(packet, &mut out).unwrap();
    stream.write_all(&out).unwrap();
}

/// Plain-TCP CONNECT; the stream and the CONNACK reason.
fn mqtt_connect(address: &str, id: &str, login: Option<(&str, &str)>) -> (TcpStream, ReasonCode) {
    let mut stream = TcpStream::connect(address).unwrap();
    let mut connect = Connect::new(id, 60);
    if let Some((user, password)) = login {
        connect.username = Some(user.to_owned());
        connect.password = Some(Password::new(password.as_bytes().to_vec()));
    }
    send(&mut stream, &Packet::Connect(Box::new(connect)));
    let reason = match read_packet(&mut stream) {
        Some(Packet::ConnAck(c)) => c.reason_code,
        other => panic!("expected CONNACK, got {other:?}"),
    };
    (stream, reason)
}

/// `kestrel admin passwd add USER --password-stdin --file FILE` (cheap
/// Argon2 parameters: tests only).
fn add_user(dir: &Path, file: &Path, user: &str, password: &str) {
    let mut child = kestrel(
        dir,
        &[
            "admin",
            "passwd",
            "add",
            user,
            "--password-stdin",
            "--memory-kib",
            "64",
            "--iterations",
            "1",
            "--file",
            file.to_str().unwrap(),
        ],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{password}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn check_config_prints_the_effective_config() {
    let dir = test_dir("check");
    let path = write_file(&dir, "good.toml", "[limits]\nmax_connections = 64\n");
    let out = run(kestrel(
        &dir,
        &["broker", "check-config", "--config", path.to_str().unwrap()],
    ));
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("max_connections = 64"), "{stdout}");
    assert!(stdout.contains("memory budgets add up to"), "{stdout}");
    assert!(stdout.contains("password checks"), "{stdout}");
    assert!(stdout.contains("KESTREL_BIND"), "{stdout}");
    assert!(
        stdout.contains("development credentials will be generated"),
        "{stdout}"
    );
    assert!(
        !dir.join("state").exists(),
        "check-config changes nothing on disk"
    );
}

#[test]
fn bad_config_exits_2_with_line_and_column() {
    let dir = test_dir("bad");
    let path = write_file(&dir, "bad.toml", "[limits]\n\nmax_packet_size = \"1GiB\"\n");
    let out = run(kestrel(
        &dir,
        &["broker", "check-config", "-c", path.to_str().unwrap()],
    ));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("bad.toml:3:19"), "{stderr}");
    assert!(stderr.contains("max_packet_size"), "{stderr}");

    // `run` refuses it the same way, before binding anything.
    let out = run(kestrel(&dir, &["broker", "-c", path.to_str().unwrap()]));
    assert_eq!(out.status.code(), Some(2), "{out:?}");

    // A config file that doesn't exist, when named explicitly, is an error.
    let out = run(kestrel(
        &dir,
        &["broker", "check-config", "-c", "/nonexistent/k.toml"],
    ));
    assert_eq!(out.status.code(), Some(2), "{out:?}");

    // An [acl] that names an unknown role is caught by check-config too
    // (once the ACL engine validates role references).
    let insecure = write_file(
        &dir,
        "plain.toml",
        "[listener.plain]\nbind = \"127.0.0.1:1\"\n",
    );
    let out = run(kestrel(
        &dir,
        &["broker", "check-config", "-c", insecure.to_str().unwrap()],
    ));
    assert_eq!(
        out.status.code(),
        Some(2),
        "plain listener without the flag: {out:?}"
    );
}

#[test]
fn env_overrides_reach_the_config() {
    let dir = test_dir("env");
    let out =
        run(kestrel(&dir, &["broker", "check-config"]).env("KESTREL_BIND", "127.0.0.1:19999"));
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("bind = \"127.0.0.1:19999\""), "{stdout}");

    // F5: the connection rate has an env override too.
    let out = run(kestrel(&dir, &["broker", "check-config"])
        .env("KESTREL_MAX_CONNECTION_RATE_PER_IP", "7/1m"));
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains(r#"max_connection_rate_per_ip = "7/1m""#),
        "{stdout}"
    );
    let out = run(kestrel(&dir, &["broker", "check-config"])
        .env("KESTREL_MAX_CONNECTION_RATE_PER_IP", "lots"));
    assert_eq!(out.status.code(), Some(2), "{out:?}");

    let out = run(kestrel(&dir, &["broker", "check-config"]).env("KESTREL_LOG", "loud"));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

/// ADR-058: development credentials stay on loopback.
#[test]
fn dev_credentials_refused_on_a_public_address() {
    let dir = test_dir("public");
    let out = run(kestrel(
        &dir,
        &["broker", "check-config", "--bind", "0.0.0.0:18883"],
    ));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("allow_insecure_dev_credentials"),
        "{stderr}"
    );
    let ok = write_file(
        &dir,
        "ok.toml",
        "[tls]\nallow_insecure_dev_credentials = true\n",
    );
    let out = run(kestrel(
        &dir,
        &[
            "broker",
            "check-config",
            "-c",
            ok.to_str().unwrap(),
            "--bind",
            "0.0.0.0:18883",
        ],
    ));
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn version_shows_the_build() {
    let dir = test_dir("version");
    let out = run(kestrel(&dir, &["broker", "version"]));
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with(&format!("kestrel {}", env!("CARGO_PKG_VERSION"))));
    assert!(stdout.contains("commit:"), "{stdout}");
}

#[test]
fn health_fails_when_nothing_listens() {
    let dir = test_dir("health");
    let address = format!("127.0.0.1:{}", free_port());
    let started = Instant::now();
    let out = run(kestrel(
        &dir,
        &["health", "--address", &address, "--timeout", "1s"],
    ));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(started.elapsed() < Duration::from_secs(5), "quick failure");
}

#[test]
fn completions_for_bash() {
    let dir = test_dir("completions");
    let out = run(kestrel(&dir, &["completions", "bash"]));
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("kestrel"));
}

/// The full path: a real `kill -TERM`, a connected client gets DISCONNECT
/// 0x8B Server shutting down (with a Reason String), the process exits 0.
#[cfg(unix)]
#[test]
fn sigterm_shuts_down_gracefully() {
    let dir = test_dir("sigterm");
    let mut broker = Broker::start(&dir, "[auth]\nallow_insecure_anonymous = true\n");
    let (mut client, reason) = mqtt_connect(&broker.plain, "signal-test", None);
    assert_eq!(reason, ReasonCode::Success);

    broker.signal("-TERM");
    match read_packet(&mut client) {
        Some(Packet::Disconnect(d)) => {
            assert_eq!(d.reason_code, ReasonCode::ServerShuttingDown);
            assert_eq!(
                d.properties.reason_string.as_deref(),
                Some("server shutting down")
            );
        }
        other => panic!("expected DISCONNECT 0x8B, got {other:?}"),
    }
    let status = broker.wait(Duration::from_secs(10));
    assert_eq!(status.code(), Some(0), "graceful shutdown exits 0");

    let stderr = broker.stderr();
    assert!(stderr.contains("SIGTERM"), "{stderr}");
    assert!(stderr.contains("all connections closed"), "{stderr}");
    assert!(
        stderr.contains("allow_insecure_anonymous"),
        "WARN at startup: {stderr}"
    );
    assert!(
        stderr.contains("listener.plain"),
        "WARN at startup: {stderr}"
    );
}

/// ADR-058: the first start creates the development credentials with
/// private modes; the next start reuses them; the password is never logged.
#[cfg(unix)]
#[test]
fn first_run_creates_development_credentials() {
    use std::os::unix::fs::PermissionsExt;
    let dir = test_dir("dev");
    let mut broker = Broker::start(&dir, "");
    let state = dir.join("state");
    let mode = |name: &str| {
        std::fs::metadata(state.join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("."), 0o700);
    for private in [
        "dev-ca-key.pem",
        "dev-server-key.pem",
        "passwd",
        "admin-password",
    ] {
        assert_eq!(mode(private), 0o600, "{private}");
    }
    for public in ["dev-ca.pem", "dev-server.pem"] {
        assert_eq!(mode(public), 0o644, "{public}");
    }
    let password = std::fs::read_to_string(state.join("admin-password")).unwrap();
    assert_eq!(password.len(), 24);
    assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));

    // The generated admin can log in (over the plain listener here).
    let (_c, reason) = mqtt_connect(&broker.plain, "adm", Some(("admin", &password)));
    assert_eq!(reason, ReasonCode::Success);
    // Anonymous can't.
    let (_c, reason) = mqtt_connect(&broker.plain, "anon", None);
    assert_eq!(reason, ReasonCode::NotAuthorized);

    let stderr = broker.stderr();
    assert!(stderr.contains("DEVELOPMENT credentials"), "{stderr}");
    assert!(
        !stderr.contains(&password),
        "the password must never be logged"
    );

    // Second start: reused, not regenerated.
    let mut again = Broker::start(&dir, "");
    let (_c, reason) = mqtt_connect(&again.plain, "adm2", Some(("admin", &password)));
    assert_eq!(reason, ReasonCode::Success);
    assert_eq!(
        std::fs::read_to_string(state.join("admin-password")).unwrap(),
        password
    );
    assert!(again.stderr().contains("created=[]"));
}

/// S5 through the real `kestrel broker`: a user with a valid password but no
/// ACL entry is denied (no fail-open wiring: the broker never runs `AllowAll`).
#[cfg(unix)]
#[test]
fn unlisted_user_is_denied() {
    let dir = test_dir("s5");
    let passwd = dir.join("passwd");
    add_user(&dir, &passwd, "bob", "bob-password-123");
    let mut broker = Broker::start(
        &dir,
        &format!("[auth]\npassword_file = \"{}\"\n", passwd.display()),
    );
    let (mut bob, reason) = mqtt_connect(&broker.plain, "bob-1", Some(("bob", "bob-password-123")));
    assert_eq!(reason, ReasonCode::Success, "authenticated");
    let mut publish = Publish::new(
        TopicName::parse("anything").unwrap(),
        Bytes::from_static(b"x"),
    );
    publish.qos = QoS::AtLeastOnce;
    publish.packet_id = PacketId::new(1);
    send(&mut bob, &Packet::Publish(publish));
    match read_packet(&mut bob) {
        Some(Packet::PubAck(ack)) => assert_eq!(ack.reason_code, ReasonCode::NotAuthorized),
        other => panic!("expected PUBACK 0x87, got {other:?}"),
    }
    let stderr = broker.stderr();
    assert!(stderr.contains("acl (deny by default)"), "{stderr}");
    // F4: the refusal is logged (INFO, with principal and topic).
    assert!(stderr.contains("PUBLISH not authorized"), "{stderr}");
    assert!(stderr.contains(r#"topic="anything""#), "{stderr}");
}

/// M2: attacker-controlled fields (client id, username) can't start a log
/// line of their own: newlines are escaped.
#[cfg(unix)]
#[test]
fn log_fields_from_clients_are_escaped() {
    let dir = test_dir("inject");
    let mut broker = Broker::start(&dir, "[auth]\nallow_insecure_anonymous = true\n");
    let (_c, reason) = mqtt_connect(&broker.plain, "evil\nFORGED client line", None);
    assert_eq!(reason, ReasonCode::Success);
    let (_c, reason) = mqtt_connect(
        &broker.plain,
        "c2",
        Some(("mallory\nFORGED user line", "x")),
    );
    assert_eq!(reason, ReasonCode::BadUserNameOrPassword);
    std::thread::sleep(Duration::from_millis(200));
    let stderr = broker.stderr();
    assert!(
        !stderr.lines().any(|l| l.starts_with("FORGED")),
        "a client forged a log line:\n{stderr}"
    );
    assert!(stderr.contains(r"evil\nFORGED client line"), "{stderr}");
    assert!(stderr.contains(r"mallory\nFORGED user line"), "{stderr}");
}

/// S7 with a real `kill -HUP`: a user added to the password file can log in
/// after the reload; a broken file afterwards keeps the previous one.
#[cfg(unix)]
#[test]
fn sighup_reloads_the_password_file() {
    let dir = test_dir("hup");
    let passwd = dir.join("passwd");
    add_user(&dir, &passwd, "bob", "bob-password-123");
    let mut broker = Broker::start(
        &dir,
        &format!(
            "[auth]\npassword_file = \"{}\"\nfailure_backoff = \"10ms\"\nfailure_backoff_max = \"10ms\"\n",
            passwd.display()
        ),
    );
    let login = |user, password| {
        std::thread::sleep(Duration::from_millis(30)); // past any backoff
        mqtt_connect(&broker.plain, "c", Some((user, password))).1
    };
    assert_eq!(
        login("carol", "carol-password-1"),
        ReasonCode::BadUserNameOrPassword
    );

    add_user(&dir, &passwd, "carol", "carol-password-1");
    broker.signal("-HUP");
    let deadline = Instant::now() + Duration::from_secs(10);
    while login("carol", "carol-password-1") != ReasonCode::Success {
        assert!(
            Instant::now() < deadline,
            "carol never accepted after SIGHUP"
        );
    }

    // A broken file: the reload fails, the previous users stay.
    std::fs::write(&passwd, "this is not a password file\n").unwrap();
    broker.signal("-HUP");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(login("carol", "carol-password-1"), ReasonCode::Success);
    assert_eq!(login("bob", "bob-password-123"), ReasonCode::Success);
    let stderr = broker.stderr();
    assert!(stderr.contains("reload done"), "{stderr}");
    assert!(stderr.contains("reload failed"), "{stderr}");
}

#[test]
fn admin_passwd_add_list_delete() {
    let dir = test_dir("admin");
    let passwd = dir.join("passwd");
    add_user(&dir, &passwd, "alice", "alice-password-1");
    add_user(&dir, &passwd, "bob", "bob-password-123");
    add_user(&dir, &passwd, "alice", "new-password-for-alice");
    let list = |dir: &Path| {
        let out = run(kestrel(
            dir,
            &[
                "admin",
                "passwd",
                "list",
                "--file",
                passwd.to_str().unwrap(),
            ],
        ));
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(list(&dir), "alice\nbob\n");
    let text = std::fs::read_to_string(&passwd).unwrap();
    assert!(
        !text.contains("bob-password-123") && !text.contains("new-password-for-alice"),
        "only hashes in the file"
    );
    assert!(text.contains("alice:$argon2id$"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&passwd).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let out = run(kestrel(
        &dir,
        &[
            "admin",
            "passwd",
            "delete",
            "bob",
            "--file",
            passwd.to_str().unwrap(),
        ],
    ));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(list(&dir), "alice\n");
    let out = run(kestrel(
        &dir,
        &[
            "admin",
            "passwd",
            "delete",
            "bob",
            "--file",
            passwd.to_str().unwrap(),
        ],
    ));
    assert_eq!(out.status.code(), Some(1), "already gone");
    // Bad usernames are refused.
    let out = run(kestrel(
        &dir,
        &[
            "admin",
            "passwd",
            "add",
            "a/b",
            "--password-stdin",
            "--file",
            passwd.to_str().unwrap(),
        ],
    ));
    assert_eq!(out.status.code(), Some(1));
}

/// M3: `kestrel admin passwd` keeps an existing file's mode (and owner and
/// group: the same `fchown`, a no-op here without root).
#[cfg(unix)]
#[test]
fn admin_passwd_keeps_the_file_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = test_dir("admin-mode");
    let passwd = dir.join("passwd");
    add_user(&dir, &passwd, "alice", "alice-password-1");
    std::fs::set_permissions(&passwd, std::fs::Permissions::from_mode(0o640)).unwrap();
    add_user(&dir, &passwd, "bob", "bob-password-123");
    let mode = std::fs::metadata(&passwd).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
}

/// Release polish 1 (ADR-070): another program already listening on the
/// port (here on `[::1]`, like a Mosquitto on `*:8883`) is reported, and
/// the broker still serves IPv4 loopback.
#[cfg(unix)]
#[test]
fn another_listener_on_the_port_is_reported() {
    let dir = test_dir("port-taken");
    let Ok(other) = TcpListener::bind("[::1]:0") else {
        return; // no IPv6 loopback on this machine: nothing to test
    };
    let port = other.local_addr().unwrap().port();
    let plain = format!("127.0.0.1:{}", free_port());
    let config = write_file(
        &dir,
        "broker.toml",
        &format!(
            "[listener]\nbind = \"127.0.0.1:{port}\"\n\
             [listener.plain]\nbind = \"{plain}\"\nallow_insecure_plain = true\n"
        ),
    );
    let mut child = kestrel(&dir, &["broker", "-c", config.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(&plain).is_err() {
        assert!(Instant::now() < deadline, "broker did not start");
        assert!(child.try_wait().unwrap().is_none(), "broker exited");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_ok(),
        "IPv4 loopback still served"
    );
    let _ = child.kill();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("another process is also listening on port"),
        "{stderr}"
    );
    assert!(
        stderr.contains("could not also listen on [::1]"),
        "{stderr}"
    );
    drop(other);
}

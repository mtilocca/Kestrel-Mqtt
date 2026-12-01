//! Binding the listeners: both loopback families, and a warning when
//! another program already serves the port (ADR-070, release polish 1).
//!
//! The problem, found in a manual test: a Homebrew Mosquitto listened on
//! `*:8883` (IPv4 and IPv6) while Kestrel bound `127.0.0.1:8883`. macOS let
//! both bind (a specific address wins over the wildcard for IPv4), but
//! `localhost` resolves to `::1` first, so `kestrel pub` reached Mosquitto.
//!
//! ```text
//!   probe 127.0.0.1:PORT and [::1]:PORT ──answers?──► WARN "another process…"
//!   bind 127.0.0.1:PORT ──► also bind [::1]:PORT (same port)
//!                                └─ fails (no IPv6, or taken)? WARN, IPv4 only
//! ```
//!
//! Only a `127.0.0.1` bind gets the `::1` twin: an explicit `0.0.0.0`,
//! `[::]` or a real interface address is taken as the operator wrote it.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};

/// How long a probe connection may take. Loopback answers (or refuses) in
/// microseconds; this only bounds a firewall that silently drops.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(300);

/// The listeners for one configured address.
#[derive(Debug)]
pub struct Bound {
    /// The bound sockets: the address itself, plus `[::1]` for `127.0.0.1`.
    pub listeners: Vec<TcpListener>,
    /// The `[::1]` twin was wanted but couldn't be bound (IPv6 disabled, or
    /// the address is taken): the error, for a WARN. Not fatal.
    pub ipv6_loopback_failed: Option<io::Error>,
}

/// Binds `addr`; for `127.0.0.1:PORT` also `[::1]:PORT` (best effort).
/// The first bind's error is returned: the configured address must work.
pub async fn bind(addr: SocketAddr) -> io::Result<Bound> {
    let first = TcpListener::bind(addr).await?;
    let mut bound = Bound {
        listeners: Vec::new(),
        ipv6_loopback_failed: None,
    };
    if addr.ip() == Ipv4Addr::LOCALHOST {
        // Port 0 = "any free port": the twin uses the port the OS picked.
        let port = first.local_addr()?.port();
        match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
            Ok(twin) => bound.listeners.push(twin),
            Err(err) => bound.ipv6_loopback_failed = Some(err),
        }
    }
    bound.listeners.insert(0, first);
    Ok(bound)
}

/// Which loopback addresses already accept connections on `port`: call it
/// *before* binding, so whoever answers is another process. Best effort:
/// a probe that times out or is refused counts as "nobody".
pub async fn probe_loopback(port: u16) -> Vec<SocketAddr> {
    let mut answered = Vec::new();
    for ip in [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()] {
        let addr = SocketAddr::new(ip, port);
        if let Ok(Ok(stream)) = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await
        {
            drop(stream); // the other program sees a connection open and close
            answered.push(addr);
        }
    }
    answered
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether this machine can bind IPv6 loopback at all (CI containers
    /// sometimes can't): the twin checks are skipped then.
    async fn ipv6_available() -> bool {
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.is_ok()
    }

    #[tokio::test]
    async fn loopback_bind_gets_an_ipv6_twin_on_the_same_port() {
        let bound = bind((Ipv4Addr::LOCALHOST, 0).into()).await.unwrap();
        let v4 = bound.listeners[0].local_addr().unwrap();
        if ipv6_available().await {
            assert_eq!(bound.listeners.len(), 2, "{:?}", bound.ipv6_loopback_failed);
            let v6 = bound.listeners[1].local_addr().unwrap();
            assert_eq!(v6.ip(), Ipv6Addr::LOCALHOST);
            assert_eq!(v6.port(), v4.port());
        } else {
            assert!(bound.ipv6_loopback_failed.is_some());
        }
    }

    #[tokio::test]
    async fn other_addresses_are_bound_as_written() {
        let bound = bind((Ipv4Addr::UNSPECIFIED, 0).into()).await.unwrap();
        assert_eq!(bound.listeners.len(), 1);
        assert!(bound.ipv6_loopback_failed.is_none());
    }

    #[tokio::test]
    async fn a_taken_ipv6_twin_is_not_fatal() {
        if !ipv6_available().await {
            return;
        }
        // Someone else holds [::1]:PORT; we still get 127.0.0.1:PORT.
        let other = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let port = other.local_addr().unwrap().port();
        let Ok(bound) = bind((Ipv4Addr::LOCALHOST, port).into()).await else {
            return; // 127.0.0.1:PORT happened to be taken too: nothing to test
        };
        assert_eq!(bound.listeners.len(), 1);
        assert!(bound.ipv6_loopback_failed.is_some());
    }

    #[tokio::test]
    async fn probe_finds_another_listener_and_nothing_on_a_free_port() {
        let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = other.local_addr().unwrap().port();
        let found = probe_loopback(port).await;
        assert!(
            found.contains(&(Ipv4Addr::LOCALHOST, port).into()),
            "{found:?}"
        );
        drop(other);
        assert_eq!(probe_loopback(port).await, Vec::<SocketAddr>::new());
    }
}

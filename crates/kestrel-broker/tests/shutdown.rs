//! Graceful shutdown (ADR-052) and the per-IP connection limit, over real
//! TCP sockets on 127.0.0.1.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use kestrel_broker::{BrokerConfig, serve_until};
use kestrel_codec::{Connect, Packet, ReasonCode};
use kestrel_session::MqttCodec;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::codec::Framed;
use tokio_util::sync::CancellationToken;

type Client = Framed<TcpStream, MqttCodec>;

/// Starts a broker that stops when `token` is cancelled; the handle yields
/// `serve_until`'s result.
async fn start(config: BrokerConfig, token: &CancellationToken) -> (SocketAddr, JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let handle = tokio::spawn(serve_until(listener, config, token.clone()));
    (addr, handle)
}

async fn connect(addr: SocketAddr, client_id: &str) -> Client {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut client = Framed::new(stream, MqttCodec::new(u32::MAX));
    client
        .send(Packet::Connect(Box::new(Connect::new(client_id, 60))))
        .await
        .expect("send CONNECT");
    match client.next().await {
        Some(Ok(Packet::ConnAck(connack))) => assert_eq!(connack.reason_code, ReasonCode::Success),
        other => panic!("expected CONNACK, got {other:?}"),
    }
    client
}

async fn next(client: &mut Client) -> Option<Packet> {
    tokio::time::timeout(Duration::from_secs(5), client.next())
        .await
        .expect("no reply within 5 s")
        .and_then(Result::ok)
}

#[tokio::test]
async fn shutdown_disconnects_every_client_with_0x8b() {
    let token = CancellationToken::new();
    let (addr, broker) = start(BrokerConfig::default(), &token).await;
    let mut a = connect(addr, "a").await;
    let mut b = connect(addr, "b").await;

    token.cancel();

    for client in [&mut a, &mut b] {
        match next(client).await {
            Some(Packet::Disconnect(d)) => {
                assert_eq!(d.reason_code, ReasonCode::ServerShuttingDown);
            }
            other => panic!("expected DISCONNECT 0x8B, got {other:?}"),
        }
        assert!(
            next(client).await.is_none(),
            "socket closed after DISCONNECT"
        );
    }
    let all_closed = tokio::time::timeout(Duration::from_secs(5), broker)
        .await
        .expect("serve_until returns after shutdown")
        .expect("broker task");
    assert!(
        all_closed,
        "every connection finished within the grace period"
    );
    // The listener is gone: new connections are refused.
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "port no longer accepting"
    );
}

#[tokio::test]
async fn shutdown_closes_sockets_that_never_sent_connect() {
    let token = CancellationToken::new();
    let (addr, broker) = start(BrokerConfig::default(), &token).await;
    let mut silent = TcpStream::connect(addr).await.expect("tcp connect");
    // Give the accept loop a moment to hand the socket to its task.
    tokio::time::sleep(Duration::from_millis(50)).await;

    token.cancel();

    // No CONNACK yet, so no DISCONNECT either (spec: DISCONNECT only after
    // CONNACK): just a close, well before the 10 s connect timeout.
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut buf))
        .await
        .expect("closed promptly, not at the connect timeout");
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "closed without data: {read:?}"
    );
    assert!(broker.await.expect("broker task"));
}

#[tokio::test]
async fn shutdown_with_no_clients_returns_at_once() {
    let token = CancellationToken::new();
    let (_addr, broker) = start(BrokerConfig::default(), &token).await;
    token.cancel();
    let done = tokio::time::timeout(Duration::from_millis(500), broker)
        .await
        .expect("no grace-period wait with no clients");
    assert!(done.expect("broker task"));
}

#[tokio::test]
async fn per_ip_limit_refuses_extra_connections_from_one_address() {
    let token = CancellationToken::new();
    let config = BrokerConfig {
        max_connections_per_ip: 2,
        ..BrokerConfig::default()
    };
    let (addr, _broker) = start(config, &token).await;
    let a = connect(addr, "a").await;
    let _b = connect(addr, "b").await;

    // Third from 127.0.0.1: closed by the broker without a CONNACK.
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut third = Framed::new(stream, MqttCodec::new(u32::MAX));
    let _ = third
        .send(Packet::Connect(Box::new(Connect::new("c", 60))))
        .await; // may fail if the close already arrived
    assert!(
        !matches!(next(&mut third).await, Some(Packet::ConnAck(_))),
        "third connection from the same IP must not be accepted"
    );

    // Closing one frees its slot for the same address.
    drop(a);
    let mut accepted = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let stream = TcpStream::connect(addr).await.expect("tcp connect");
        let mut retry = Framed::new(stream, MqttCodec::new(u32::MAX));
        let _ = retry
            .send(Packet::Connect(Box::new(Connect::new("d", 60))))
            .await;
        if matches!(next(&mut retry).await, Some(Packet::ConnAck(_))) {
            accepted = true;
            break;
        }
    }
    assert!(accepted, "a freed per-IP slot can be reused");
    token.cancel();
}

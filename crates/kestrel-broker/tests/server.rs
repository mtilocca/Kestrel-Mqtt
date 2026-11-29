//! The broker over real TCP sockets on 127.0.0.1, port chosen by the OS.
//! (Protocol details are tested faster in kestrel-mqtt/tests/connection.rs.)

// Whole file is test code: helpers panic on failure, which fails the test.
// (The workspace exemption only covers `#[test]` functions themselves.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use kestrel_broker::{BrokerConfig, serve};
use kestrel_codec::{Connect, Disconnect, Packet, ReasonCode};
use kestrel_mqtt::MqttCodec;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_util::codec::Framed;

type Client = Framed<TcpStream, MqttCodec>;

/// Starts a broker on a free port; returns its address. The broker task is
/// detached and ends with the test's runtime.
async fn start(config: BrokerConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(serve(listener, config));
    addr
}

/// TCP connect + MQTT CONNECT; returns the client after a successful CONNACK.
async fn connect(addr: SocketAddr, client_id: &str) -> Client {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut client = Framed::new(stream, MqttCodec::new(u32::MAX));
    client
        .send(Packet::Connect(Box::new(Connect::new(client_id, 60))))
        .await
        .expect("send CONNECT");
    match client.next().await {
        Some(Ok(Packet::ConnAck(connack))) => {
            assert_eq!(connack.reason_code, ReasonCode::Success);
        }
        other => panic!("expected CONNACK, got {other:?}"),
    }
    client
}

async fn ping(client: &mut Client) {
    client.send(Packet::PingReq).await.expect("send PINGREQ");
    assert!(matches!(client.next().await, Some(Ok(Packet::PingResp))));
}

#[tokio::test]
async fn connect_ping_disconnect_over_tcp() {
    let addr = start(BrokerConfig::default()).await;
    let mut client = connect(addr, "tcp-client").await;
    ping(&mut client).await;
    client
        .send(Packet::Disconnect(Disconnect::new(ReasonCode::Success)))
        .await
        .expect("send DISCONNECT");
    assert!(
        client.next().await.is_none(),
        "server closes after DISCONNECT"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hundred_concurrent_clients() {
    let addr = start(BrokerConfig::default()).await;
    // `JoinSet` runs many tasks concurrently and collects their results,
    // like Go's `errgroup`.
    let mut clients = JoinSet::new();
    for i in 0..100 {
        clients.spawn(async move {
            let mut client = connect(addr, &format!("client-{i}")).await;
            for _ in 0..5 {
                ping(&mut client).await;
            }
        });
    }
    let mut done = 0;
    while let Some(result) = clients.join_next().await {
        result.expect("client task panicked");
        done += 1;
    }
    assert_eq!(done, 100);
}

#[tokio::test]
async fn connection_limit_is_enforced() {
    let config = BrokerConfig {
        max_connections: 2,
        ..BrokerConfig::default()
    };
    let addr = start(config).await;
    let a = connect(addr, "a").await;
    let _b = connect(addr, "b").await;

    // Third TCP connection: accepted by the OS, closed by the broker at once.
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut third = Framed::new(stream, MqttCodec::new(u32::MAX));
    let _ = third
        .send(Packet::Connect(Box::new(Connect::new("c", 60))))
        .await; // may fail if the close already arrived
    let reply = tokio::time::timeout(Duration::from_secs(5), third.next())
        .await
        .expect("broker answers quickly");
    assert!(
        matches!(reply, None | Some(Err(_))),
        "third client must be closed, got {reply:?}"
    );

    // Freeing a slot lets a new client in. The slot is released when the
    // server task notices the close, which takes a moment: retry until it
    // works, under an overall deadline (no fixed sleep to tune).
    drop(a);
    let mut d = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(client) = try_connect(addr, "d").await {
                break client;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a slot frees up within 5 s");
    ping(&mut d).await;
}

/// Like `connect`, but `None` if the broker closed the connection instead.
async fn try_connect(addr: SocketAddr, client_id: &str) -> Option<Client> {
    let stream = TcpStream::connect(addr).await.ok()?;
    let mut client = Framed::new(stream, MqttCodec::new(u32::MAX));
    client
        .send(Packet::Connect(Box::new(Connect::new(client_id, 60))))
        .await
        .ok()?;
    match client.next().await {
        Some(Ok(Packet::ConnAck(_))) => Some(client),
        _ => None,
    }
}

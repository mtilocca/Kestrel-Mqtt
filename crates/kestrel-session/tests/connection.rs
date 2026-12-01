//! Connection lifecycle tests over an in-memory pipe with a paused clock.
//!
//! `tokio::io::duplex` gives two connected in-memory streams: the server task
//! gets one end, the test plays the client on the other. With
//! `start_paused = true`, tokio's clock only moves when every task is waiting,
//! and then jumps straight to the next timer. A 45-second keep-alive test
//! therefore takes microseconds and never flakes.

// Whole file is test code: helpers panic on failure, which fails the test.
// (The workspace exemption only covers `#[test]` functions themselves.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::collections::HashSet;
use std::num::{NonZeroU16, NonZeroU32};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use kestrel_codec::{
    Auth, AuthProperties, ConnAck, Connect, Disconnect, Packet, PacketId, Publish, PublishAck, QoS,
    ReasonCode, Subscribe, SubscribeAck, SubscribeProperties, Subscription, SubscriptionOptions,
};
use kestrel_core::{RouterConfig, RouterHandle, spawn_router};
use kestrel_session::{Closed, ConnectionConfig, MqttCodec, ReadBudget, handle_connection};
use kestrel_topic::{TopicFilter, TopicName};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::codec::Framed;

type Client = Framed<DuplexStream, MqttCodec>;

/// Starts a server task on one end of a pipe; returns the client end.
fn start_raw(config: ConnectionConfig, pipe_capacity: usize) -> (DuplexStream, JoinHandle<Closed>) {
    start_with_budget(config, pipe_capacity, ReadBudget::new(BUDGET))
}

/// Default large-packet budget for tests that don't look at it.
const BUDGET: usize = 32 * 1024 * 1024;

fn start_with_budget(
    config: ConnectionConfig,
    pipe_capacity: usize,
    budget: ReadBudget,
) -> (DuplexStream, JoinHandle<Closed>) {
    // Each connection gets its own router unless a test shares one
    // (`start_with_router`). The router task ends once the connection, the
    // last holder of its handle, is gone.
    let (router, _task) = spawn_router(RouterConfig::default());
    start_on(config, pipe_capacity, budget, router)
}

fn start_on(
    config: ConnectionConfig,
    pipe_capacity: usize,
    budget: ReadBudget,
    router: RouterHandle,
) -> (DuplexStream, JoinHandle<Closed>) {
    let (client, server) = tokio::io::duplex(pipe_capacity);
    let task = tokio::spawn(handle_connection(server, Arc::new(config), budget, router));
    (client, task)
}

/// A connection served by a router the test controls (shared by several
/// connections, or stopped on purpose).
fn start_with_router(router: RouterHandle) -> (Client, JoinHandle<Closed>) {
    let (client, task) = start_on(
        ConnectionConfig::default(),
        64 * 1024,
        ReadBudget::new(BUDGET),
        router,
    );
    (Framed::new(client, MqttCodec::new(u32::MAX)), task)
}

fn start(config: ConnectionConfig) -> (Client, JoinHandle<Closed>) {
    let (client, task) = start_raw(config, 64 * 1024);
    (Framed::new(client, MqttCodec::new(u32::MAX)), task)
}

async fn send(client: &mut Client, packet: Packet) {
    client.send(packet).await.expect("client send");
}

async fn recv(client: &mut Client) -> Packet {
    client
        .next()
        .await
        .expect("server closed the connection")
        .expect("server sent an invalid packet")
}

async fn connect(client: &mut Client, connect: Connect) -> ConnAck {
    send(client, Packet::Connect(Box::new(connect))).await;
    match recv(client).await {
        Packet::ConnAck(connack) => *connack,
        other => panic!("expected CONNACK, got {other:?}"),
    }
}

async fn expect_disconnect(client: &mut Client, reason: ReasonCode) {
    match recv(client).await {
        Packet::Disconnect(d) => assert_eq!(d.reason_code, reason),
        other => panic!("expected DISCONNECT {reason:?}, got {other:?}"),
    }
    assert!(
        client.next().await.is_none(),
        "connection closed after DISCONNECT"
    );
}

/// Waits (on the test clock) until the budget shows `expected` free bytes.
/// Sleeping, not just yielding, lets a paused clock advance, so the overall
/// timeout really fires if the value never comes.
async fn wait_for_budget(budget: &ReadBudget, expected: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while budget.available() != expected {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "budget stayed at {}, expected {expected}",
            budget.available()
        )
    });
}

fn pid(n: u16) -> PacketId {
    PacketId::new(n).unwrap()
}

#[tokio::test(start_paused = true)]
async fn connect_ping_disconnect() {
    let (mut client, task) = start(ConnectionConfig::default());
    let connack = connect(&mut client, Connect::new("sensor-1", 60)).await;

    assert_eq!(connack.reason_code, ReasonCode::Success);
    assert!(!connack.session_present);
    let p = &connack.properties;
    assert_eq!(p.receive_maximum, Some(32));
    assert_eq!(p.maximum_packet_size, Some(256 * 1024));
    // Retain, wildcards, subscription identifiers and (Phase 4) shared
    // subscriptions are supported, which is what an *absent* property means
    // (spec defaults). Maximum QoS absent = 2. Topic aliases: 16 (Phase 4).
    assert_eq!(p.retain_available, None);
    assert_eq!(p.subscription_identifiers_available, None);
    assert_eq!(p.wildcard_subscription_available, None);
    assert_eq!(p.shared_subscription_available, None);
    assert_eq!(p.maximum_qos, None);
    assert_eq!(p.topic_alias_maximum, Some(16));
    assert_eq!(
        p.assigned_client_identifier, None,
        "client chose its own id"
    );
    assert_eq!(p.server_keep_alive, None);

    send(&mut client, Packet::PingReq).await;
    assert_eq!(recv(&mut client).await, Packet::PingResp);

    send(
        &mut client,
        Packet::Disconnect(Disconnect::new(ReasonCode::Success)),
    )
    .await;
    assert!(matches!(
        task.await.unwrap(),
        Closed::ClientDisconnect(ReasonCode::Success)
    ));
}

#[tokio::test(start_paused = true)]
async fn empty_client_id_gets_a_unique_one() {
    let mut ids = HashSet::new(); // a set: duplicates collapse wherever they are
    for _ in 0..3 {
        let (mut client, _task) = start(ConnectionConfig::default());
        let connack = connect(&mut client, Connect::new("", 60)).await;
        let id = connack
            .properties
            .assigned_client_identifier
            .expect("assigned id");
        assert!(id.starts_with("kestrel-"));
        ids.insert(id);
    }
    assert_eq!(ids.len(), 3, "all distinct: {ids:?}");
}

#[tokio::test(start_paused = true)]
async fn silent_client_is_dropped_after_connect_timeout() {
    let started = Instant::now();
    let (mut client, task) = start(ConnectionConfig::default());
    assert!(matches!(task.await.unwrap(), Closed::ConnectTimeout));
    assert!(
        started.elapsed() >= Duration::from_secs(10),
        "waited the full timeout"
    );
    assert!(client.next().await.is_none(), "closed without a word");
}

#[tokio::test(start_paused = true)]
async fn first_packet_must_be_connect() {
    let (mut client, task) = start(ConnectionConfig::default());
    send(&mut client, Packet::PingReq).await;
    assert!(matches!(task.await.unwrap(), Closed::NoConnect));
    assert!(client.next().await.is_none(), "no reply before CONNECT");
}

#[tokio::test(start_paused = true)]
async fn garbage_first_bytes_are_dropped() {
    let (mut raw, task) = start_raw(ConnectionConfig::default(), 1024);
    raw.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(matches!(task.await.unwrap(), Closed::NoConnect));
    let mut rest = Vec::new();
    raw.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "an HTTP client gets nothing back");
}

#[tokio::test(start_paused = true)]
async fn mqtt3_clients_get_a_v3_refusal() {
    let cases: [(&[u8], u8); 2] = [
        // MQTT 3.1.1: name "MQTT", level 4, clean session, keep alive 60, id "x".
        (b"\x10\x0d\x00\x04MQTT\x04\x02\x00\x3c\x00\x01x", 4),
        // MQTT 3.1: name "MQIsdp", level 3.
        (b"\x10\x0f\x00\x06MQIsdp\x03\x02\x00\x3c\x00\x01x", 3),
    ];
    for (connect, version) in cases {
        let (mut raw, task) = start_raw(ConnectionConfig::default(), 1024);
        raw.write_all(connect).await.unwrap();
        let mut reply = Vec::new();
        raw.read_to_end(&mut reply).await.unwrap();
        assert_eq!(
            reply,
            [0x20, 0x02, 0x00, 0x01],
            "3.1.1 CONNACK: unacceptable version"
        );
        assert!(
            matches!(task.await.unwrap(), Closed::UnsupportedProtocol { version: v } if v == version)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn bad_connects_are_refused_with_a_reason() {
    // Reserved flag bit set: malformed.
    let (mut raw, task) = start_raw(ConnectionConfig::default(), 1024);
    raw.write_all(b"\x10\x10\x00\x04MQTT\x05\x03\x00\x3c\x00\x00\x03abc")
        .await
        .unwrap();
    let mut client = Framed::new(raw, MqttCodec::new(u32::MAX));
    let Packet::ConnAck(connack) = recv(&mut client).await else {
        panic!("not CONNACK")
    };
    assert_eq!(connack.reason_code, ReasonCode::MalformedPacket);
    assert!(client.next().await.is_none());
    assert!(matches!(
        task.await.unwrap(),
        Closed::Refused(ReasonCode::MalformedPacket)
    ));

    // Extended authentication requested: not supported.
    let (mut client, task) = start(ConnectionConfig::default());
    let mut scram = Connect::new("c", 60);
    scram.properties.authentication_method = Some("SCRAM-SHA-256".into());
    let connack = connect(&mut client, scram).await;
    assert_eq!(connack.reason_code, ReasonCode::BadAuthenticationMethod);
    assert!(client.next().await.is_none());
    assert!(matches!(
        task.await.unwrap(),
        Closed::Refused(ReasonCode::BadAuthenticationMethod)
    ));
}

#[tokio::test(start_paused = true)]
async fn keep_alive_expires_after_one_and_a_half_times() {
    let (mut client, task) = start(ConnectionConfig::default());
    connect(&mut client, Connect::new("c", 10)).await;

    // 14 s of silence is fine (limit is 15 s); a ping resets the timer.
    tokio::time::sleep(Duration::from_secs(14)).await;
    send(&mut client, Packet::PingReq).await;
    assert_eq!(recv(&mut client).await, Packet::PingResp);

    let silent_since = Instant::now();
    expect_disconnect(&mut client, ReasonCode::KeepAliveTimeout).await;
    assert_eq!(silent_since.elapsed(), Duration::from_secs(15));
    assert!(matches!(
        task.await.unwrap(),
        Closed::ServerDisconnect(ReasonCode::KeepAliveTimeout)
    ));
}

#[tokio::test(start_paused = true)]
async fn keep_alive_zero_means_never_without_a_server_cap() {
    let config = ConnectionConfig {
        max_keep_alive: None,
        ..ConnectionConfig::default()
    };
    let (mut client, _task) = start(config);
    connect(&mut client, Connect::new("c", 0)).await;
    tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
    send(&mut client, Packet::PingReq).await;
    assert_eq!(
        recv(&mut client).await,
        Packet::PingResp,
        "still connected a day later"
    );
}

#[tokio::test(start_paused = true)]
async fn server_keep_alive_caps_the_client() {
    let config = ConnectionConfig {
        max_keep_alive: NonZeroU16::new(30),
        ..ConnectionConfig::default()
    };
    let (mut client, _task) = start(config);
    let connack = connect(&mut client, Connect::new("c", 0)).await;
    assert_eq!(connack.properties.server_keep_alive, Some(30));

    let since = Instant::now();
    expect_disconnect(&mut client, ReasonCode::KeepAliveTimeout).await;
    assert_eq!(since.elapsed(), Duration::from_secs(45), "1.5 × 30 s");
}

#[tokio::test(start_paused = true)]
async fn packets_from_the_wrong_side_are_protocol_errors() {
    let packets = [
        Packet::Connect(Box::new(Connect::new("again", 60))),
        Packet::ConnAck(Box::new(ConnAck::new(ReasonCode::Success))),
        Packet::SubAck(SubscribeAck::new(pid(1), vec![ReasonCode::Success])),
        Packet::UnsubAck(SubscribeAck::new(pid(1), vec![ReasonCode::Success])),
        Packet::PingResp,
        Packet::Auth(Auth {
            reason_code: ReasonCode::Success,
            properties: AuthProperties::default(),
        }),
    ];
    for packet in packets {
        let (mut client, task) = start(ConnectionConfig::default());
        connect(&mut client, Connect::new("c", 60)).await;
        send(&mut client, packet).await;
        expect_disconnect(&mut client, ReasonCode::ProtocolError).await;
        assert!(matches!(
            task.await.unwrap(),
            Closed::ServerDisconnect(ReasonCode::ProtocolError)
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn oversize_and_malformed_packets_disconnect() {
    let config = ConnectionConfig {
        max_packet_size: NonZeroU32::new(1024).unwrap(),
        ..ConnectionConfig::default()
    };
    let (mut client, _task) = start(config.clone());
    let connack = connect(&mut client, Connect::new("c", 60)).await;
    assert_eq!(connack.properties.maximum_packet_size, Some(1024));
    let big = Publish::new(TopicName::parse("t").unwrap(), Bytes::from(vec![0u8; 2000]));
    send(&mut client, Packet::Publish(big)).await;
    expect_disconnect(&mut client, ReasonCode::PacketTooLarge).await;

    let (mut client, _task) = start(config);
    connect(&mut client, Connect::new("c", 60)).await;
    client.get_mut().write_all(&[0xC1, 0x00]).await.unwrap(); // PINGREQ with bad flags
    expect_disconnect(&mut client, ReasonCode::MalformedPacket).await;
}

/// Real client flows, answered from the router's replies: the router grants
/// QoS 0 and refuses `$share/` (Phase 3). Delivery between clients is tested
/// in kestrel-broker's TCP tests.
#[tokio::test(start_paused = true)]
async fn client_flows_go_through_the_router() {
    let (mut client, _task) = start(ConnectionConfig::default());
    connect(&mut client, Connect::new("c", 60)).await;

    // SUBSCRIBE with a Subscription Identifier (accepted since Phase 3).
    send(
        &mut client,
        Packet::Subscribe(Subscribe {
            packet_id: pid(1),
            properties: SubscribeProperties {
                subscription_identifier: Some(7),
                user_properties: vec![],
            },
            subscriptions: vec![
                Subscription {
                    filter: TopicFilter::parse("sensors/#").unwrap(),
                    // No Local: this client publishes to sensors/... below and
                    // must not get its own messages back, or a delivery would
                    // arrive where this test expects PUBACK / PUBREC.
                    options: SubscriptionOptions {
                        no_local: true,
                        ..SubscriptionOptions::default()
                    },
                },
                Subscription {
                    filter: TopicFilter::parse("$share/g/jobs").unwrap(),
                    options: SubscriptionOptions::default(),
                },
            ],
        }),
    )
    .await;
    // Phase 4: the router grants shared subscriptions too (QoS 0 asked).
    assert_eq!(
        recv(&mut client).await,
        Packet::SubAck(SubscribeAck::new(
            pid(1),
            vec![ReasonCode::Success, ReasonCode::Success]
        ))
    );

    // A retained QoS 0 PUBLISH is accepted now (no reply, no disconnect).
    let mut retained = Publish::new(
        TopicName::parse("sensors/r").unwrap(),
        Bytes::from_static(b"r"),
    );
    retained.retain = true;
    send(&mut client, Packet::Publish(retained)).await;

    let mut qos1 = Publish::new(
        TopicName::parse("sensors/a").unwrap(),
        Bytes::from_static(b"1"),
    );
    qos1.qos = QoS::AtLeastOnce;
    qos1.packet_id = Some(pid(2));
    send(&mut client, Packet::Publish(qos1)).await;
    let Packet::PubAck(puback) = recv(&mut client).await else {
        panic!("not PUBACK")
    };
    assert_eq!(puback.packet_id, pid(2));
    assert_eq!(puback.reason_code, ReasonCode::Success);

    let mut qos2 = Publish::new(
        TopicName::parse("sensors/b").unwrap(),
        Bytes::from_static(b"2"),
    );
    qos2.qos = QoS::ExactlyOnce;
    qos2.packet_id = Some(pid(3));
    send(&mut client, Packet::Publish(qos2)).await;
    let Packet::PubRec(pubrec) = recv(&mut client).await else {
        panic!("not PUBREC")
    };
    assert_eq!(pubrec.packet_id, pid(3));
    assert_eq!(pubrec.reason_code, ReasonCode::Success);
    send(&mut client, Packet::PubRel(PublishAck::new(pid(3)))).await;
    assert_eq!(
        recv(&mut client).await,
        Packet::PubComp(PublishAck::new(pid(3)))
    );

    // UNSUBSCRIBE of the filter subscribed above: it existed, so Success.
    send(
        &mut client,
        Packet::Unsubscribe(kestrel_codec::Unsubscribe {
            packet_id: pid(4),
            user_properties: vec![],
            filters: vec![TopicFilter::parse("sensors/#").unwrap()],
        }),
    )
    .await;
    let Packet::UnsubAck(unsuback) = recv(&mut client).await else {
        panic!("not UNSUBACK")
    };
    assert_eq!(unsuback.packet_id, pid(4));
    assert_eq!(unsuback.reason_codes, [ReasonCode::Success]);
}

/// E5: a second CONNECT with the same client id takes the session over; the
/// first connection gets DISCONNECT 0x8E (spec 3.1.4).
#[tokio::test(start_paused = true)]
async fn same_client_id_takes_over_the_old_connection() {
    let (router, _router_task) = spawn_router(RouterConfig::default());
    let (mut first, first_task) = start_with_router(router.clone());
    connect(&mut first, Connect::new("dup", 60)).await;
    // Make sure the first one is registered before the second connects.
    send(&mut first, Packet::PingReq).await;
    assert_eq!(recv(&mut first).await, Packet::PingResp);

    let (mut second, _second_task) = start_with_router(router);
    connect(&mut second, Connect::new("dup", 60)).await;

    expect_disconnect(&mut first, ReasonCode::SessionTakenOver).await;
    assert!(matches!(
        first_task.await.unwrap(),
        Closed::ServerDisconnect(ReasonCode::SessionTakenOver)
    ));
    // The new connection is unaffected.
    send(&mut second, Packet::PingReq).await;
    assert_eq!(recv(&mut second).await, Packet::PingResp);
}

/// If the router stops (broker shutting down), connections are told with
/// DISCONNECT 0x8B rather than left hanging.
#[tokio::test(start_paused = true)]
async fn router_stopping_disconnects_clients() {
    let (router, router_task) = spawn_router(RouterConfig::default());
    let (mut client, task) = start_with_router(router);
    connect(&mut client, Connect::new("c", 60)).await;
    send(&mut client, Packet::PingReq).await;
    assert_eq!(recv(&mut client).await, Packet::PingResp);

    router_task.abort(); // drops the router's state, including our outbox
    expect_disconnect(&mut client, ReasonCode::ServerShuttingDown).await;
    assert!(matches!(
        task.await.unwrap(),
        Closed::ServerDisconnect(ReasonCode::ServerShuttingDown)
    ));
}

#[tokio::test(start_paused = true)]
async fn vanished_client_is_noticed() {
    let (mut client, task) = start(ConnectionConfig::default());
    connect(&mut client, Connect::new("c", 60)).await;
    drop(client); // TCP gone, no DISCONNECT
    assert!(matches!(task.await.unwrap(), Closed::ConnectionLost));
}

/// A client that sends but never reads must not pin its task forever.
#[tokio::test(start_paused = true)]
async fn client_that_never_reads_hits_the_write_timeout() {
    // A 64-byte pipe: the server can only write ~32 PINGRESPs before it fills.
    let (mut raw, task) = start_raw(ConnectionConfig::default(), 64);
    let mut client = Framed::new(&mut raw, MqttCodec::new(u32::MAX));
    client
        .send(Packet::Connect(Box::new(Connect::new("c", 0))))
        .await
        .unwrap();
    assert!(matches!(client.next().await, Some(Ok(Packet::ConnAck(_)))));
    drop(client);

    // 60 PINGREQs = 120 bytes, and we never read a single PINGRESP back.
    raw.write_all(&[0xC0, 0x00].repeat(60)).await.unwrap();
    let started = Instant::now();
    assert!(matches!(task.await.unwrap(), Closed::WriteTimeout));
    assert!(started.elapsed() >= Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn client_gone_before_connect() {
    let (client, task) = start(ConnectionConfig::default());
    drop(client);
    assert!(matches!(task.await.unwrap(), Closed::ConnectionLost));
}

#[tokio::test(start_paused = true)]
async fn client_closes_in_the_middle_of_a_packet() {
    let (mut client, task) = start(ConnectionConfig::default());
    connect(&mut client, Connect::new("c", 60)).await;
    // First half of a PUBLISH, then the connection drops.
    client
        .get_mut()
        .write_all(&[0x30, 0x0A, 0x00])
        .await
        .unwrap();
    drop(client);
    assert!(
        matches!(task.await.unwrap(), Closed::Read(_)),
        "a half-received packet is an I/O error, not a clean close"
    );
}

#[tokio::test(start_paused = true)]
async fn client_gone_before_reading_connack() {
    let (mut raw, task) = start_raw(ConnectionConfig::default(), 1024);
    raw.write_all(b"\x10\x10\x00\x04MQTT\x05\x02\x00\x3c\x00\x00\x03abc")
        .await
        .unwrap();
    drop(raw); // the CONNACK has nowhere to go
    assert!(matches!(task.await.unwrap(), Closed::Write(_)));
}

#[tokio::test(start_paused = true)]
async fn qos0_publish_gets_no_reply() {
    let (mut client, _task) = start(ConnectionConfig::default());
    connect(&mut client, Connect::new("c", 60)).await;
    let qos0 = Publish::new(
        TopicName::parse("sensors/a").unwrap(),
        Bytes::from_static(b"0"),
    );
    send(&mut client, Packet::Publish(qos0)).await;
    // The next thing we receive is the answer to the PING, so the PUBLISH
    // produced nothing.
    send(&mut client, Packet::PingReq).await;
    assert_eq!(recv(&mut client).await, Packet::PingResp);
}

#[tokio::test(start_paused = true)]
async fn default_cap_turns_keep_alive_zero_into_600_seconds() {
    let (mut client, _task) = start(ConnectionConfig::default());
    let connack = connect(&mut client, Connect::new("c", 0)).await;
    assert_eq!(connack.properties.server_keep_alive, Some(600));
    let since = Instant::now();
    expect_disconnect(&mut client, ReasonCode::KeepAliveTimeout).await;
    assert_eq!(since.elapsed(), Duration::from_secs(900), "1.5 × 600 s");
}

// --- F1: memory bounds -------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn oversize_connect_is_refused_before_connack() {
    // Default small_packet_limit is 16 KiB; a 20 KB client id makes CONNECT bigger.
    let (mut client, task) = start(ConnectionConfig::default());
    let connack = connect(&mut client, Connect::new("x".repeat(20_000), 60)).await;
    assert_eq!(connack.reason_code, ReasonCode::PacketTooLarge);
    assert!(client.next().await.is_none());
    assert!(matches!(
        task.await.unwrap(),
        Closed::Refused(ReasonCode::PacketTooLarge)
    ));
}

/// QoS 0 PUBLISH to "t" with a payload making the whole packet `total` bytes
/// (for totals between 132 and 16 KiB: 2-byte length field).
fn publish_of_size(total: usize) -> Vec<u8> {
    let remaining = total - 3;
    let mut packet = vec![
        0x30,
        u8::try_from(remaining % 128).unwrap() | 0x80,
        u8::try_from(remaining / 128).unwrap(),
        0x00,
        0x01,
        b't',
        0x00,
    ];
    packet.resize(total, b'p');
    packet
}

#[tokio::test(start_paused = true)]
async fn large_packets_share_a_broker_wide_budget() {
    let config = ConnectionConfig {
        small_packet_limit: NonZeroU32::new(1024).unwrap(),
        ..ConnectionConfig::default()
    };
    let budget = ReadBudget::new(3000);
    let big = publish_of_size(2000);

    // Client A: connect, send most of a 2000-byte packet, stall.
    let (raw_a, task_a) = start_with_budget(config.clone(), 64 * 1024, budget.clone());
    let mut a = Framed::new(raw_a, MqttCodec::new(u32::MAX));
    connect(&mut a, Connect::new("a", 60)).await;
    a.get_mut().write_all(&big[..1500]).await.unwrap();
    wait_for_budget(&budget, 1000).await; // A reserved its packet's size

    // Client B does the same: only 1000 bytes left, so B is refused (0x97).
    let (raw_b, task_b) = start_with_budget(config.clone(), 64 * 1024, budget.clone());
    let mut b = Framed::new(raw_b, MqttCodec::new(u32::MAX));
    connect(&mut b, Connect::new("b", 60)).await;
    b.get_mut().write_all(&big[..1500]).await.unwrap();
    expect_disconnect(&mut b, ReasonCode::QuotaExceeded).await;
    assert!(matches!(
        task_b.await.unwrap(),
        Closed::ServerDisconnect(ReasonCode::QuotaExceeded)
    ));

    // A finishes its packet: the reservation comes back; A is still fine.
    a.get_mut().write_all(&big[1500..]).await.unwrap();
    send(&mut a, Packet::PingReq).await;
    assert_eq!(recv(&mut a).await, Packet::PingResp);
    assert_eq!(budget.available(), 3000);

    // A vanishes in the middle of another large packet: also given back.
    a.get_mut().write_all(&big[..1500]).await.unwrap();
    wait_for_budget(&budget, 1000).await;
    drop(a);
    assert!(matches!(task_a.await.unwrap(), Closed::Read(_)));
    assert_eq!(budget.available(), 3000, "permits always returned");
}

// --- Wills (Phase 2's F2 refusal is gone: retain is supported now) ----------

fn will(retain: bool) -> kestrel_codec::Will {
    kestrel_codec::Will {
        topic: TopicName::parse("status/w").unwrap(),
        payload: Bytes::from_static(b"offline"),
        qos: QoS::AtMostOnce,
        retain,
        properties: kestrel_codec::WillProperties::default(),
    }
}

/// Session Expiry (Phase 4): granted as asked up to the maximum (1 day); a
/// different grant is announced in CONNACK.
#[tokio::test(start_paused = true)]
async fn session_expiry_is_granted_up_to_the_maximum() {
    // Within the maximum: granted as is, nothing to announce.
    let (mut client, _task) = start(ConnectionConfig::default());
    let mut c = Connect::new("s", 60);
    c.clean_start = false;
    c.properties.session_expiry_interval = Some(3600);
    let connack = connect(&mut client, c).await;
    assert_eq!(connack.properties.session_expiry_interval, None);

    // "Never expire" (u32::MAX) is capped to the maximum, and said so.
    let (mut client, _task) = start(ConnectionConfig::default());
    let mut c = Connect::new("s2", 60);
    c.properties.session_expiry_interval = Some(u32::MAX);
    let connack = connect(&mut client, c).await;
    assert_eq!(connack.properties.session_expiry_interval, Some(86_400));

    // Asking for nothing (= 0) needs no override.
    let (mut client, _task) = start(ConnectionConfig::default());
    let connack = connect(&mut client, Connect::new("s3", 60)).await;
    assert_eq!(connack.properties.session_expiry_interval, None);
}

/// ADR-038: with every handshake slot taken, a CONNECT waits up to the
/// connect timeout, then gets CONNACK 0x89 Server busy.
#[tokio::test(start_paused = true)]
async fn handshake_slots_are_bounded() {
    let limit = kestrel_session::HandshakeLimit::new(1);
    let config = ConnectionConfig {
        handshakes: Some(limit.clone()),
        // Longer than the connect timeout, so the blocked CONNACK below keeps
        // its slot for the whole test.
        write_timeout: Duration::from_secs(60),
        ..ConnectionConfig::default()
    };

    // Client A sends CONNECT but never reads: with a 4-byte pipe the server's
    // CONNACK can't be written, so A's handshake (and its slot) stays open.
    let (mut a, _a_task) = start_raw(config.clone(), 4);
    let mut bytes = bytes::BytesMut::new();
    kestrel_codec::encode(
        &Packet::Connect(Box::new(Connect::new("a", 60))),
        &mut bytes,
    )
    .unwrap();
    for chunk in bytes.chunks(4) {
        a.write_all(chunk).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(limit.available(), 0, "A holds the only slot");

    // Client B: no slot within the connect timeout → CONNACK 0x89.
    let (mut b, b_task) = start(config);
    let connack = connect(&mut b, Connect::new("b", 60)).await;
    assert_eq!(connack.reason_code, ReasonCode::ServerBusy);
    assert!(matches!(
        b_task.await.unwrap(),
        Closed::Refused(ReasonCode::ServerBusy)
    ));
}

/// The handshake slot is given back once CONNACK is out.
#[tokio::test(start_paused = true)]
async fn handshake_slot_is_released_after_connack() {
    let limit = kestrel_session::HandshakeLimit::new(1);
    let (mut client, _task) = start(ConnectionConfig {
        handshakes: Some(limit.clone()),
        ..ConnectionConfig::default()
    });
    let connack = connect(&mut client, Connect::new("h", 60)).await;
    assert_eq!(connack.reason_code, ReasonCode::Success);
    assert_eq!(limit.available(), 1);
}

#[tokio::test(start_paused = true)]
async fn wills_are_accepted_with_or_without_retain() {
    for retain in [true, false] {
        let (mut client, _task) = start(ConnectionConfig::default());
        let mut c = Connect::new("w", 60);
        c.will = Some(will(retain));
        assert_eq!(
            connect(&mut client, c).await.reason_code,
            ReasonCode::Success,
            "retain = {retain}"
        );
    }
}

// --- F3: the client's Maximum Packet Size -----------------------------------

#[tokio::test(start_paused = true)]
async fn never_sends_more_than_the_client_accepts() {
    // Limit 10 bytes: our CONNACK (with its properties) can't fit, and none of
    // them may be left out, so we send nothing and close.
    let (mut client, task) = start(ConnectionConfig::default());
    let mut c = Connect::new("", 60);
    c.properties.maximum_packet_size = Some(10);
    send(&mut client, Packet::Connect(Box::new(c))).await;
    assert!(
        client.next().await.is_none(),
        "no oversized CONNACK was sent"
    );
    assert!(matches!(
        task.await.unwrap(),
        Closed::Write(kestrel_session::WriteError::TooLargeForPeer { max: 10, .. })
    ));

    // Limit 64: everything we send fits.
    let (mut client, _task) = start(ConnectionConfig::default());
    let mut c = Connect::new("", 60);
    c.properties.maximum_packet_size = Some(64);
    assert_eq!(
        connect(&mut client, c).await.reason_code,
        ReasonCode::Success
    );
    send(&mut client, Packet::PingReq).await;
    assert_eq!(recv(&mut client).await, Packet::PingResp);
}

// --- F5: graceful close ------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn disconnect_is_followed_by_a_graceful_close() {
    let config = ConnectionConfig {
        max_packet_size: NonZeroU32::new(1024).unwrap(),
        ..ConnectionConfig::default()
    };
    let (mut client, task) = start(config);
    connect(&mut client, Connect::new("c", 60)).await;
    // Announce a too-big packet and keep streaming its body.
    client
        .get_mut()
        .write_all(&publish_of_size(2000))
        .await
        .unwrap();
    // The DISCONNECT arrives, then a clean EOF (FIN), not a reset...
    expect_disconnect(&mut client, ReasonCode::PacketTooLarge).await;
    // ...and the server still reads (drains) our leftover input.
    client.get_mut().write_all(&[0u8; 4096]).await.unwrap();
    let started = Instant::now();
    assert!(matches!(
        task.await.unwrap(),
        Closed::ServerDisconnect(ReasonCode::PacketTooLarge)
    ));
    assert!(
        started.elapsed() <= Duration::from_secs(1),
        "drain is bounded"
    );
}

// --- F7: client id length ----------------------------------------------------

#[tokio::test(start_paused = true)]
async fn overlong_client_id_is_refused() {
    let (mut client, task) = start(ConnectionConfig::default());
    let connack = connect(&mut client, Connect::new("x".repeat(300), 60)).await;
    assert_eq!(connack.reason_code, ReasonCode::ClientIdentifierNotValid);
    assert!(matches!(
        task.await.unwrap(),
        Closed::Refused(ReasonCode::ClientIdentifierNotValid)
    ));
    let (mut client, _task) = start(ConnectionConfig::default());
    let ok = connect(&mut client, Connect::new("x".repeat(256), 60)).await;
    assert_eq!(
        ok.reason_code,
        ReasonCode::Success,
        "256 bytes is the limit"
    );
}

// --- N3: large packets must complete in time --------------------------------

#[tokio::test(start_paused = true)]
async fn stalled_large_packet_loses_its_reservation() {
    let config = ConnectionConfig {
        small_packet_limit: NonZeroU32::new(1024).unwrap(),
        ..ConnectionConfig::default()
    };
    let budget = ReadBudget::new(3000);
    let (raw, task) = start_with_budget(config, 64 * 1024, budget.clone());
    let mut client = Framed::new(raw, MqttCodec::new(u32::MAX));
    connect(&mut client, Connect::new("slow", 60)).await;

    let started = Instant::now();
    client
        .get_mut()
        .write_all(&publish_of_size(2000)[..1990])
        .await
        .unwrap();
    wait_for_budget(&budget, 1000).await;

    // Keep-alive alone would allow 90 s; the large-packet deadline is 30 s.
    expect_disconnect(&mut client, ReasonCode::QuotaExceeded).await;
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(30),
        "not before the deadline: {waited:?}"
    );
    assert!(
        waited <= Duration::from_secs(60),
        "within 2 × the deadline: {waited:?}"
    );
    assert!(matches!(
        task.await.unwrap(),
        Closed::ServerDisconnect(ReasonCode::QuotaExceeded)
    ));
    assert_eq!(budget.available(), 3000, "reservation returned");
}

// --- N1: per-packet User Property cap on CONNECT -----------------------------

#[tokio::test(start_paused = true)]
async fn connect_user_properties_are_capped() {
    let limit = ConnectionConfig::default().max_user_properties;
    let with = |n: usize| {
        let mut c = Connect::new("c", 60);
        c.properties.user_properties = vec![("a".into(), "b".into()); n];
        c
    };
    let (mut client, _task) = start(ConnectionConfig::default());
    assert_eq!(
        connect(&mut client, with(limit)).await.reason_code,
        ReasonCode::Success
    );

    let (mut client, task) = start(ConnectionConfig::default());
    let connack = connect(&mut client, with(limit + 1)).await;
    assert_eq!(connack.reason_code, ReasonCode::PacketTooLarge);
    assert!(matches!(
        task.await.unwrap(),
        Closed::Refused(ReasonCode::PacketTooLarge)
    ));
}

// --- N6: a reply too big for the client ends with DISCONNECT 0x95 -----------

#[tokio::test(start_paused = true)]
async fn reply_over_the_client_limit_disconnects_gracefully() {
    let (mut client, task) = start(ConnectionConfig::default());
    let mut c = Connect::new("c", 60);
    c.properties.maximum_packet_size = Some(30); // CONNACK (~20 bytes) fits
    assert_eq!(
        connect(&mut client, c).await.reason_code,
        ReasonCode::Success
    );

    // 30 filters → SUBACK of 35 bytes: over the client's 30.
    let filters = (0..30)
        .map(|i| Subscription {
            filter: TopicFilter::parse(&format!("f/{i}")).unwrap(),
            options: SubscriptionOptions::default(),
        })
        .collect();
    send(
        &mut client,
        Packet::Subscribe(Subscribe {
            packet_id: pid(1),
            properties: SubscribeProperties::default(),
            subscriptions: filters,
        }),
    )
    .await;
    expect_disconnect(&mut client, ReasonCode::PacketTooLarge).await;
    assert!(matches!(
        task.await.unwrap(),
        Closed::ServerDisconnect(ReasonCode::PacketTooLarge)
    ));
}

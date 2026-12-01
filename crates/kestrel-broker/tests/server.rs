//! The broker over real TCP sockets on 127.0.0.1, port chosen by the OS.
//! (Protocol details are tested faster in kestrel-session/tests/connection.rs.)

// Whole file is test code: helpers panic on failure, which fails the test.
// (The workspace exemption only covers `#[test]` functions themselves.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use kestrel_broker::{BrokerConfig, serve};
use kestrel_codec::{
    Connect, Disconnect, Packet, PacketId, Publish, QoS, ReasonCode, RetainHandling, Subscribe,
    SubscribeProperties, Subscription, SubscriptionOptions, Will, WillProperties,
};
use kestrel_session::MqttCodec;
use kestrel_topic::{TopicFilter, TopicName};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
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

/// Every test client connects from 127.0.0.1, so tests with more clients
/// than `max_connections_per_ip` (32) lift that limit.
fn all_from_localhost() -> BrokerConfig {
    BrokerConfig {
        max_connections_per_ip: 1000,
        ..BrokerConfig::default()
    }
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
    let addr = start(all_from_localhost()).await;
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

// --- Phase 3: routing between clients over real TCP -------------------------
//
// End-to-end through the router (kestrel-core): delivery, wildcards,
// No Local, retained messages, Wills.

/// SUBSCRIBE to `filter` (options as given) and return the SUBACK codes.
async fn subscribe_with(
    client: &mut Client,
    id: u16,
    filter: &str,
    options: SubscriptionOptions,
    identifier: Option<u32>,
) -> Vec<ReasonCode> {
    client
        .send(Packet::Subscribe(Subscribe {
            packet_id: PacketId::new(id).unwrap(),
            properties: SubscribeProperties {
                subscription_identifier: identifier,
                user_properties: vec![],
            },
            subscriptions: vec![Subscription {
                filter: TopicFilter::parse(filter).unwrap(),
                options,
            }],
        }))
        .await
        .expect("send SUBSCRIBE");
    match next_packet(client).await {
        Packet::SubAck(ack) => ack.reason_codes,
        other => panic!("expected SUBACK, got {other:?}"),
    }
}

async fn subscribe(client: &mut Client, id: u16, filter: &str) -> Vec<ReasonCode> {
    subscribe_with(client, id, filter, SubscriptionOptions::default(), None).await
}

/// PUBLISH at QoS 0.
async fn publish(client: &mut Client, topic: &str, payload: &[u8], retain: bool) {
    let mut p = Publish::new(
        TopicName::parse(topic).unwrap(),
        Bytes::copy_from_slice(payload),
    );
    p.retain = retain;
    client.send(Packet::Publish(p)).await.expect("send PUBLISH");
}

/// The next packet, failing the test after 5 s.
async fn next_packet(client: &mut Client) -> Packet {
    match tokio::time::timeout(Duration::from_secs(5), client.next()).await {
        Ok(Some(Ok(packet))) => packet,
        other => panic!("expected a packet within 5 s, got {other:?}"),
    }
}

async fn next_publish(client: &mut Client) -> Publish {
    match next_packet(client).await {
        Packet::Publish(p) => p,
        other => panic!("expected PUBLISH, got {other:?}"),
    }
}

/// Asserts no PUBLISH is on its way: waits briefly (for anything still
/// passing through the router), then does a PING round trip. If a delivery
/// had been queued, it would arrive before the PINGRESP and fail the check.
async fn expect_nothing(client: &mut Client) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.send(Packet::PingReq).await.expect("send PINGREQ");
    assert_eq!(next_packet(client).await, Packet::PingResp);
}

/// E5 over TCP: same client id → the first connection gets DISCONNECT 0x8E.
#[tokio::test]
async fn takeover_over_tcp() {
    let addr = start(BrokerConfig::default()).await;
    let mut first = connect(addr, "same-id").await;
    ping(&mut first).await;
    let mut second = connect(addr, "same-id").await;
    match next_packet(&mut first).await {
        Packet::Disconnect(d) => assert_eq!(d.reason_code, ReasonCode::SessionTakenOver),
        other => panic!("expected DISCONNECT 0x8E, got {other:?}"),
    }
    ping(&mut second).await;
}

/// E1: 100 clients each subscribe to the same topic, then each publishes one
/// message. Every client must receive exactly the 100 messages (its own
/// included: No Local is off), i.e. 10,000 deliveries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e1_hundred_clients_pub_sub() {
    const N: usize = 100;
    let addr = start(all_from_localhost()).await;
    let ready = Arc::new(Barrier::new(N));
    let mut clients = JoinSet::new();
    for i in 0..N {
        let ready = Arc::clone(&ready);
        clients.spawn(async move {
            let mut client = connect(addr, &format!("e1-{i}")).await;
            assert_eq!(
                subscribe(&mut client, 1, "e1/all").await,
                [ReasonCode::Success]
            );
            ready.wait().await; // everyone is subscribed before anyone publishes
            publish(&mut client, "e1/all", i.to_string().as_bytes(), false).await;
            let mut seen = HashSet::new();
            while seen.len() < N {
                let p = next_publish(&mut client).await;
                let from: usize = std::str::from_utf8(&p.payload).unwrap().parse().unwrap();
                assert!(seen.insert(from), "client {i} got message {from} twice");
            }
            expect_nothing(&mut client).await;
        });
    }
    while let Some(result) = clients.join_next().await {
        result.expect("client task panicked");
    }
}

#[tokio::test]
async fn wildcards_and_subscription_identifiers() {
    let addr = start(BrokerConfig::default()).await;
    let mut sub = connect(addr, "sub").await;
    let mut publisher = connect(addr, "pub").await;
    subscribe_with(
        &mut sub,
        1,
        "sensors/+/temp",
        SubscriptionOptions::default(),
        Some(42),
    )
    .await;

    publish(&mut publisher, "sensors/kitchen/temp", b"21.5", false).await;
    publish(&mut publisher, "sensors/kitchen/humidity", b"40", false).await; // no match
    let p = next_publish(&mut sub).await;
    assert_eq!(p.topic.unwrap().as_str(), "sensors/kitchen/temp");
    assert_eq!(&p.payload[..], b"21.5");
    assert_eq!(p.qos, QoS::AtMostOnce, "Phase 3 delivers at QoS 0");
    assert_eq!(p.properties.subscription_identifiers, [42]);
    expect_nothing(&mut sub).await;
}

#[tokio::test]
async fn no_local_skips_own_messages() {
    let addr = start(BrokerConfig::default()).await;
    let mut client = connect(addr, "self").await;
    let options = SubscriptionOptions {
        no_local: true,
        ..SubscriptionOptions::default()
    };
    subscribe_with(&mut client, 1, "loop/#", options, None).await;
    publish(&mut client, "loop/x", b"me", false).await;
    expect_nothing(&mut client).await;
}

/// E2: a retained message reaches a subscriber that arrives later, with the
/// RETAIN flag set; an empty retained payload deletes it.
#[tokio::test]
async fn e2_retained_message_for_late_subscriber() {
    let addr = start(BrokerConfig::default()).await;
    let mut publisher = connect(addr, "pub").await;
    publish(&mut publisher, "status/door", b"open", true).await;
    ping(&mut publisher).await; // the PUBLISH has been read by now

    let mut late = connect(addr, "late").await;
    assert_eq!(
        subscribe(&mut late, 1, "status/#").await,
        [ReasonCode::Success]
    );
    let p = next_publish(&mut late).await;
    assert_eq!(&p.payload[..], b"open");
    assert!(p.retain, "sent because of the new subscription: RETAIN = 1");

    // Empty payload + RETAIN deletes the retained message.
    publish(&mut publisher, "status/door", b"", true).await;
    let _live = next_publish(&mut late).await; // the delete is also delivered live
    ping(&mut publisher).await;
    let mut later = connect(addr, "later").await;
    subscribe(&mut later, 1, "status/#").await;
    expect_nothing(&mut later).await;
}

fn will_connect(client_id: &str, topic: &str) -> Connect {
    let mut c = Connect::new(client_id, 60);
    c.will = Some(Will {
        topic: TopicName::parse(topic).unwrap(),
        payload: Bytes::from_static(b"gone"),
        qos: QoS::AtMostOnce,
        retain: false,
        properties: WillProperties::default(),
    });
    c
}

async fn connect_with(addr: SocketAddr, connect: Connect) -> Client {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut client = Framed::new(stream, MqttCodec::new(u32::MAX));
    client
        .send(Packet::Connect(Box::new(connect)))
        .await
        .expect("send CONNECT");
    assert!(matches!(next_packet(&mut client).await, Packet::ConnAck(_)));
    client
}

/// E3: the Will is published when a client vanishes (TCP closed without
/// DISCONNECT) and after DISCONNECT 0x04, but not after DISCONNECT 0x00.
#[tokio::test]
async fn e3_will_rules() {
    let addr = start(BrokerConfig::default()).await;
    let mut watcher = connect(addr, "watcher").await;
    subscribe(&mut watcher, 1, "will/#").await;

    // Vanishes: Will published.
    let vanishing = connect_with(addr, will_connect("a", "will/a")).await;
    drop(vanishing);
    let p = next_publish(&mut watcher).await;
    assert_eq!(p.topic.unwrap().as_str(), "will/a");
    assert_eq!(&p.payload[..], b"gone");

    // DISCONNECT 0x04 "with Will Message": published.
    let mut b = connect_with(addr, will_connect("b", "will/b")).await;
    b.send(Packet::Disconnect(Disconnect::new(
        ReasonCode::DisconnectWithWillMessage,
    )))
    .await
    .unwrap();
    assert_eq!(
        next_publish(&mut watcher).await.topic.unwrap().as_str(),
        "will/b"
    );

    // Normal DISCONNECT 0x00: the Will is deleted, nothing published.
    let mut c = connect_with(addr, will_connect("c", "will/c")).await;
    c.send(Packet::Disconnect(Disconnect::new(ReasonCode::Success)))
        .await
        .unwrap();
    expect_nothing(&mut watcher).await;
}

/// Phase 3 delivery is QoS 0, whatever the publisher used: a QoS 2 publish
/// still completes its handshake with the publisher and reaches subscribers.
#[tokio::test]
async fn qos2_publish_is_delivered_at_qos0() {
    let addr = start(BrokerConfig::default()).await;
    let mut sub = connect(addr, "sub").await;
    subscribe(&mut sub, 1, "q/#").await;
    let mut publisher = connect(addr, "pub").await;

    let mut p = Publish::new(TopicName::parse("q/2").unwrap(), Bytes::from_static(b"x"));
    p.qos = QoS::ExactlyOnce;
    p.packet_id = Some(PacketId::new(9).unwrap());
    publisher.send(Packet::Publish(p.clone())).await.unwrap();
    assert!(matches!(
        next_packet(&mut publisher).await,
        Packet::PubRec(_)
    ));
    // A retransmission (DUP) must not be delivered twice.
    p.dup = true;
    publisher.send(Packet::Publish(p)).await.unwrap();
    assert!(matches!(
        next_packet(&mut publisher).await,
        Packet::PubRec(_)
    ));

    let delivered = next_publish(&mut sub).await;
    assert_eq!(delivered.qos, QoS::AtMostOnce);
    expect_nothing(&mut sub).await;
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

// --- Phase 3 review fixes (P7, P10) -------------------------------------------

/// [MQTT-3.1.2-25]: a delivery larger than the client's Maximum Packet Size
/// is not sent, and the connection carries on as if it had been.
#[tokio::test]
async fn too_big_delivery_is_dropped_and_the_connection_keeps_working() {
    let addr = start(BrokerConfig::default()).await;
    let mut small = Connect::new("small", 60);
    small.properties.maximum_packet_size = Some(64);
    let mut sub = connect_with(addr, small).await;
    subscribe(&mut sub, 1, "size/#").await;

    let mut publisher = connect(addr, "pub").await;
    publish(&mut publisher, "size/big", &[b'x'; 200], false).await;
    publish(&mut publisher, "size/small", b"ok", false).await;

    // Only the small one arrives; the big one was discarded silently.
    let p = next_publish(&mut sub).await;
    assert_eq!(p.topic.unwrap().as_str(), "size/small");
    ping(&mut sub).await; // still connected
}

/// Retain Handling 0 / 1 / 2 and Retain As Published over TCP.
#[tokio::test]
async fn retain_handling_and_retain_as_published() {
    let addr = start(BrokerConfig::default()).await;
    let mut publisher = connect(addr, "pub").await;
    publish(&mut publisher, "rh/x", b"kept", true).await;
    ping(&mut publisher).await; // the retained message is stored by now

    let mut sub = connect(addr, "sub").await;
    let opts = |rh, rap| SubscriptionOptions {
        retain_handling: rh,
        retain_as_published: rap,
        ..SubscriptionOptions::default()
    };

    // RH 2: never send retained messages.
    subscribe_with(
        &mut sub,
        1,
        "rh/+",
        opts(RetainHandling::DoNotSend, false),
        None,
    )
    .await;
    expect_nothing(&mut sub).await;

    // RH 1 on a new filter: sent, with RETAIN set.
    subscribe_with(
        &mut sub,
        2,
        "rh/#",
        opts(RetainHandling::SendIfNew, false),
        None,
    )
    .await;
    let p = next_publish(&mut sub).await;
    assert!(p.retain, "retained messages sent on subscribe keep RETAIN");
    assert_eq!(&p.payload[..], b"kept");

    // RH 1 again on the same filter: the subscription exists, nothing sent.
    subscribe_with(
        &mut sub,
        3,
        "rh/#",
        opts(RetainHandling::SendIfNew, false),
        None,
    )
    .await;
    expect_nothing(&mut sub).await;

    // RH 0 on the same filter: sent again.
    subscribe_with(
        &mut sub,
        4,
        "rh/#",
        opts(RetainHandling::SendOnSubscribe, true),
        None,
    )
    .await;
    assert_eq!(&next_publish(&mut sub).await.payload[..], b"kept");

    // Live delivery of a retained publish: RETAIN is kept only if some
    // matching subscription asked for Retain As Published ("rh/#" did now).
    publish(&mut publisher, "rh/x", b"live", true).await;
    let p = next_publish(&mut sub).await;
    assert!(p.retain, "Retain As Published keeps RETAIN");

    // Without RAP on any matching subscription, RETAIN is cleared.
    let mut plain = connect(addr, "plain").await;
    subscribe_with(
        &mut plain,
        1,
        "rh/x",
        opts(RetainHandling::DoNotSend, false),
        None,
    )
    .await;
    publish(&mut publisher, "rh/x", b"again", true).await;
    let p = next_publish(&mut plain).await;
    assert!(!p.retain, "normal delivery clears RETAIN");
}

/// P7: on takeover, the old connection's (delay 0) Will is published
/// (spec 3.1.4 refers to 3.1.2.5; its session ends with it).
#[tokio::test]
async fn takeover_publishes_the_old_connections_will() {
    let addr = start(BrokerConfig::default()).await;
    let mut watcher = connect(addr, "watcher").await;
    subscribe(&mut watcher, 1, "will/#").await;

    let mut first = connect_with(addr, will_connect("same", "will/same")).await;
    let _second = connect(addr, "same").await;
    match next_packet(&mut first).await {
        Packet::Disconnect(d) => assert_eq!(d.reason_code, ReasonCode::SessionTakenOver),
        other => panic!("expected DISCONNECT 0x8E, got {other:?}"),
    }
    let p = next_publish(&mut watcher).await;
    assert_eq!(p.topic.unwrap().as_str(), "will/same");
}

/// P1: topic length / level limits over TCP (docs/01 §6: 1 KiB, 16 levels).
#[tokio::test]
async fn topic_limits_over_tcp() {
    let addr = start(BrokerConfig::default()).await;
    let mut client = connect(addr, "limits").await;
    let deep = vec!["a"; 17].join("/");
    assert_eq!(
        subscribe(&mut client, 1, &deep).await,
        [ReasonCode::TopicFilterInvalid]
    );
    assert_eq!(
        subscribe(&mut client, 2, "ok/#").await,
        [ReasonCode::Success]
    );
    publish(&mut client, &deep, b"x", false).await;
    match next_packet(&mut client).await {
        Packet::Disconnect(d) => assert_eq!(d.reason_code, ReasonCode::TopicNameInvalid),
        other => panic!("expected DISCONNECT 0x90, got {other:?}"),
    }
}

/// E4 over TCP: a subscriber that never reads can't block a healthy one or
/// make the queued bytes grow past the broker-wide budget. Uses its own small
/// accept loop to reach the router's stats.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e4_slow_subscriber_is_bounded_and_does_not_block_others() {
    use kestrel_core::{OutboxLimits, RouterConfig, spawn_router};
    use kestrel_session::{ConnectionConfig, ReadBudget, handle_connection};

    const BUDGET: usize = 2 * 1024 * 1024;
    const N: usize = 3000;
    const PAYLOAD: usize = 8 * 1024; // 24 MB in total: far more than any buffer

    let (router, _task) = spawn_router(RouterConfig {
        outbox: OutboxLimits {
            max_messages: 100,
            max_bytes: 1024 * 1024,
        },
        outbox_budget_bytes: BUDGET,
        ..RouterConfig::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let config = Arc::new(ConnectionConfig {
        write_timeout: Duration::from_secs(2),
        ..ConnectionConfig::default()
    });
    let accept_router = router.clone();
    tokio::spawn(async move {
        let budget = ReadBudget::new(32 * 1024 * 1024);
        while let Ok((stream, _)) = listener.accept().await {
            let (config, budget, router) =
                (Arc::clone(&config), budget.clone(), accept_router.clone());
            tokio::spawn(handle_connection(stream, config, budget, router));
        }
    });

    // The slow subscriber: subscribes, then never reads again.
    let mut slow = connect(addr, "slow").await;
    subscribe(&mut slow, 1, "flood/#").await;
    let mut healthy = connect(addr, "healthy").await;
    subscribe(&mut healthy, 1, "flood/#").await;

    let reader = tokio::spawn(async move {
        let mut received = 0usize;
        while let Ok(Some(Ok(packet))) =
            tokio::time::timeout(Duration::from_secs(3), healthy.next()).await
        {
            if matches!(packet, Packet::Publish(_)) {
                received += 1;
            }
        }
        received
    });

    let mut publisher = connect(addr, "pub").await;
    let mut max_queued = 0;
    for i in 0..N {
        publish(&mut publisher, "flood/x", &[b'p'; PAYLOAD], false).await;
        if i % 100 == 0 {
            max_queued = max_queued.max(router.stats().queued_bytes());
        }
    }
    let received = reader.await.expect("reader task");

    assert!(
        max_queued <= BUDGET,
        "queued {max_queued} > budget {BUDGET}"
    );
    assert!(
        router.stats().dropped_deliveries() > 0,
        "the slow subscriber's deliveries were dropped, not queued"
    );
    assert!(
        received >= N / 2,
        "the healthy subscriber kept receiving ({received} of {N})"
    );
    drop(slow);
}

// --- Phase 4: sessions and QoS 1/2 (connection side) --------------------------

/// N3: CONNACK 0x90 for a Will topic over the topic limits, over TCP.
#[tokio::test]
async fn will_topic_over_the_limits_gets_connack_0x90() {
    let addr = start(BrokerConfig::default()).await;
    let deep = vec!["w"; 17].join("/");
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut client = Framed::new(stream, MqttCodec::new(u32::MAX));
    client
        .send(Packet::Connect(Box::new(will_connect("deepwill", &deep))))
        .await
        .expect("send CONNECT");
    match next_packet(&mut client).await {
        Packet::ConnAck(c) => assert_eq!(c.reason_code, ReasonCode::TopicNameInvalid),
        other => panic!("expected CONNACK 0x90, got {other:?}"),
    }
}

/// N3: UNSUBACK 0x8F for a filter over the topic limits, over TCP; a valid
/// filter in the same packet is still handled.
#[tokio::test]
async fn unsubscribe_over_the_limits_gets_unsuback_0x8f() {
    use kestrel_codec::Unsubscribe;
    let addr = start(BrokerConfig::default()).await;
    let mut client = connect(addr, "unsub-limits").await;
    subscribe(&mut client, 1, "ok/#").await;
    let deep = vec!["a"; 17].join("/");
    client
        .send(Packet::Unsubscribe(Unsubscribe {
            packet_id: PacketId::new(2).unwrap(),
            user_properties: vec![],
            filters: vec![
                TopicFilter::parse(&deep).unwrap(),
                TopicFilter::parse("ok/#").unwrap(),
            ],
        }))
        .await
        .expect("send UNSUBSCRIBE");
    match next_packet(&mut client).await {
        Packet::UnsubAck(ack) => assert_eq!(
            ack.reason_codes,
            [ReasonCode::TopicFilterInvalid, ReasonCode::Success]
        ),
        other => panic!("expected UNSUBACK, got {other:?}"),
    }
}

/// Inbound topic aliases over TCP: define, then publish with an empty topic.
#[tokio::test]
async fn topic_alias_over_tcp() {
    let addr = start(BrokerConfig::default()).await;
    let mut sub = connect(addr, "alias-sub").await;
    subscribe(&mut sub, 1, "alias/#").await;
    let mut publisher = connect(addr, "alias-pub").await;
    let mut define = Publish::new(
        TopicName::parse("alias/x").unwrap(),
        Bytes::from_static(b"1"),
    );
    define.properties.topic_alias = Some(5);
    publisher.send(Packet::Publish(define)).await.unwrap();
    let mut using = Publish::new(
        TopicName::parse("ignored").unwrap(),
        Bytes::from_static(b"2"),
    );
    using.topic = None;
    using.properties.topic_alias = Some(5);
    publisher.send(Packet::Publish(using)).await.unwrap();
    for payload in [&b"1"[..], b"2"] {
        let p = next_publish(&mut sub).await;
        assert_eq!(p.topic.unwrap().as_str(), "alias/x");
        assert_eq!(&p.payload[..], payload);
    }
}

/// CONNECT with Clean Start / Session Expiry; returns Session Present too.
async fn connect_session(
    addr: SocketAddr,
    client_id: &str,
    clean: bool,
    expiry: u32,
) -> (Client, bool) {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut client = Framed::new(stream, MqttCodec::new(u32::MAX));
    let mut c = Connect::new(client_id, 60);
    c.clean_start = clean;
    c.properties.session_expiry_interval = Some(expiry);
    client.send(Packet::Connect(Box::new(c))).await.unwrap();
    match next_packet(&mut client).await {
        Packet::ConnAck(ack) => {
            assert_eq!(ack.reason_code, ReasonCode::Success);
            (client, ack.session_present)
        }
        other => panic!("expected CONNACK, got {other:?}"),
    }
}

fn qos_options(qos: QoS) -> SubscriptionOptions {
    SubscriptionOptions {
        max_qos: qos,
        ..SubscriptionOptions::default()
    }
}

/// A QoS 1/2 PUBLISH from `publisher` with packet id 1.
async fn publish_qos(publisher: &mut Client, topic: &str, payload: &'static [u8], qos: QoS) {
    let mut p = Publish::new(
        TopicName::parse(topic).unwrap(),
        Bytes::from_static(payload),
    );
    p.qos = qos;
    p.packet_id = PacketId::new(1);
    publisher.send(Packet::Publish(p)).await.unwrap();
}

/// QoS 1 delivery end to end: the subscriber gets QoS 1 with a packet id,
/// and must PUBACK.
#[tokio::test]
async fn qos1_delivery_end_to_end() {
    use kestrel_codec::PublishAck;
    let addr = start(BrokerConfig::default()).await;
    let mut sub = connect(addr, "q1-sub").await;
    assert_eq!(
        subscribe_with(&mut sub, 1, "q/#", qos_options(QoS::AtLeastOnce), None).await,
        [ReasonCode::GrantedQos1]
    );
    let mut publisher = connect(addr, "q1-pub").await;
    publish_qos(&mut publisher, "q/1", b"one", QoS::AtLeastOnce).await;
    let got = next_publish(&mut sub).await;
    assert_eq!(got.qos, QoS::AtLeastOnce);
    let id = got.packet_id.expect("QoS 1 has a packet id");
    sub.send(Packet::PubAck(PublishAck::new(id))).await.unwrap();
    expect_nothing(&mut sub).await;
}

/// E3 (connection side): a persistent session resumes with Session Present
/// and gets the QoS 1 message published while it was offline.
#[tokio::test]
async fn persistent_session_resumes_and_receives_offline_messages() {
    let addr = start(BrokerConfig::default()).await;
    let (mut sub, present) = connect_session(addr, "persist", false, 3600).await;
    assert!(!present, "first time: nothing to resume");
    subscribe_with(
        &mut sub,
        1,
        "offline/#",
        qos_options(QoS::AtLeastOnce),
        None,
    )
    .await;
    sub.send(Packet::Disconnect(Disconnect::new(ReasonCode::Success)))
        .await
        .unwrap();
    drop(sub);

    let mut publisher = connect(addr, "persist-pub").await;
    publish_qos(&mut publisher, "offline/a", b"while away", QoS::AtLeastOnce).await;
    let _ = next_packet(&mut publisher).await; // PUBACK

    let (mut back, present) = connect_session(addr, "persist", false, 3600).await;
    assert!(present, "the session was resumed");
    let got = next_publish(&mut back).await;
    assert_eq!(&got.payload[..], b"while away");
    assert_eq!(got.qos, QoS::AtLeastOnce);
}

/// E2 (connection side): exactly once outbound across a drop. The
/// subscriber receives a QoS 2 message, sends PUBREC, and the connection
/// drops before PUBCOMP. On resume the broker re-sends PUBREL (not the
/// PUBLISH), so the message is delivered exactly once.
#[tokio::test]
async fn qos2_exactly_once_across_a_drop_between_pubrec_and_pubcomp() {
    use kestrel_codec::PublishAck;
    let addr = start(BrokerConfig::default()).await;
    let (mut sub, _) = connect_session(addr, "eo", false, 3600).await;
    subscribe_with(&mut sub, 1, "eo/#", qos_options(QoS::ExactlyOnce), None).await;
    let mut publisher = connect(addr, "eo-pub").await;
    publish_qos(&mut publisher, "eo/a", b"once", QoS::ExactlyOnce).await;

    let got = next_publish(&mut sub).await;
    let id = got.packet_id.expect("QoS 2 has a packet id");
    sub.send(Packet::PubRec(PublishAck::new(id))).await.unwrap();
    assert_eq!(
        next_packet(&mut sub).await,
        Packet::PubRel(PublishAck::new(id))
    );
    drop(sub); // gone before PUBCOMP

    let (mut back, present) = connect_session(addr, "eo", false, 3600).await;
    assert!(present);
    // The PUBREL again, not the PUBLISH: the client already has the message.
    assert_eq!(
        next_packet(&mut back).await,
        Packet::PubRel(PublishAck::new(id))
    );
    back.send(Packet::PubComp(PublishAck::new(id)))
        .await
        .unwrap();
    expect_nothing(&mut back).await;
}

/// E2 (connection side): QoS 1 not acknowledged before a drop is re-sent
/// with DUP = 1 and the same packet id on resume.
#[tokio::test]
async fn qos1_unacknowledged_is_resent_with_dup_after_resume() {
    let addr = start(BrokerConfig::default()).await;
    let (mut sub, _) = connect_session(addr, "dup", false, 3600).await;
    subscribe_with(&mut sub, 1, "dup/#", qos_options(QoS::AtLeastOnce), None).await;
    let mut publisher = connect(addr, "dup-pub").await;
    publish_qos(&mut publisher, "dup/a", b"x", QoS::AtLeastOnce).await;
    let first = next_publish(&mut sub).await;
    assert!(!first.dup);
    drop(sub); // never PUBACKed

    let (mut back, present) = connect_session(addr, "dup", false, 3600).await;
    assert!(present);
    let again = next_publish(&mut back).await;
    assert!(again.dup);
    assert_eq!(again.packet_id, first.packet_id);
}

// --- Phase 4 fix round (audit findings C3, C4, C5, C9) ----------------------

/// Reads until a DISCONNECT arrives (other packets are skipped) and returns
/// its reason; fails if none comes within `within`.
async fn disconnect_reason(client: &mut Client, within: Duration) -> ReasonCode {
    tokio::time::timeout(within, async {
        loop {
            match client.next().await {
                Some(Ok(Packet::Disconnect(d))) => return d.reason_code,
                Some(Ok(_)) => {}
                other => panic!("expected DISCONNECT, got {other:?}"),
            }
        }
    })
    .await
    .expect("DISCONNECT in time")
}

/// C4, outbound: a QoS 2 delivery at PUBREL stage when the session is
/// taken over continues with PUBREL on the new connection; the PUBLISH is
/// not sent again (it would be a second delivery).
#[tokio::test]
async fn qos2_outbound_takeover_continues_with_pubrel() {
    use kestrel_codec::PublishAck;
    let addr = start(BrokerConfig::default()).await;
    let (mut old, _) = connect_session(addr, "to2", false, 3600).await;
    subscribe_with(&mut old, 1, "to2/#", qos_options(QoS::ExactlyOnce), None).await;
    let mut publisher = connect(addr, "to2-pub").await;
    publish_qos(&mut publisher, "to2/a", b"once", QoS::ExactlyOnce).await;
    let id = next_publish(&mut old).await.packet_id.unwrap();
    old.send(Packet::PubRec(PublishAck::new(id))).await.unwrap();
    assert_eq!(
        next_packet(&mut old).await,
        Packet::PubRel(PublishAck::new(id))
    );

    // Takeover while the old connection is still open.
    let (mut new, present) = connect_session(addr, "to2", false, 3600).await;
    assert!(present);
    assert_eq!(
        disconnect_reason(&mut old, Duration::from_secs(2)).await,
        ReasonCode::SessionTakenOver
    );
    assert_eq!(
        next_packet(&mut new).await,
        Packet::PubRel(PublishAck::new(id))
    );
    new.send(Packet::PubComp(PublishAck::new(id)))
        .await
        .unwrap();
    expect_nothing(&mut new).await;
}

/// C4, inbound: a QoS 2 PUBLISH acknowledged with PUBREC on the old
/// connection and re-sent (DUP) on the new one after a takeover is routed
/// only once.
#[tokio::test]
async fn qos2_inbound_takeover_is_routed_once() {
    use kestrel_codec::PublishAck;
    let addr = start(BrokerConfig::default()).await;
    let mut sub = connect(addr, "ti2-sub").await;
    subscribe(&mut sub, 1, "ti2/#").await;
    let (mut old, _) = connect_session(addr, "ti2", false, 3600).await;
    let mut p = Publish::new(TopicName::parse("ti2/a").unwrap(), Bytes::from_static(b"x"));
    p.qos = QoS::ExactlyOnce;
    p.packet_id = PacketId::new(5);
    old.send(Packet::Publish(p.clone())).await.unwrap();
    assert!(matches!(next_packet(&mut old).await, Packet::PubRec(_)));
    assert_eq!(&next_publish(&mut sub).await.payload[..], b"x");

    let (mut new, present) = connect_session(addr, "ti2", false, 3600).await;
    assert!(present);
    p.dup = true;
    new.send(Packet::Publish(p)).await.unwrap();
    assert!(matches!(next_packet(&mut new).await, Packet::PubRec(_)));
    new.send(Packet::PubRel(PublishAck::new(PacketId::new(5).unwrap())))
        .await
        .unwrap();
    assert!(matches!(next_packet(&mut new).await, Packet::PubComp(_)));
    expect_nothing(&mut sub).await;
}

/// C3 + C5: a takeover while deliveries are parked (window full) is acted
/// on at once, and nothing the old connection held is lost: the in-flight
/// message is re-sent (DUP), then the parked / queued ones, in order.
#[tokio::test]
async fn takeover_while_parked_is_prompt_and_loses_nothing() {
    use kestrel_codec::PublishAck;
    let addr = start(BrokerConfig::default()).await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut old = Framed::new(stream, MqttCodec::new(u32::MAX));
    let mut c = Connect::new("park", 60);
    c.clean_start = false;
    c.properties.session_expiry_interval = Some(3600);
    c.properties.receive_maximum = Some(1);
    old.send(Packet::Connect(Box::new(c))).await.unwrap();
    assert!(matches!(next_packet(&mut old).await, Packet::ConnAck(_)));
    subscribe_with(&mut old, 1, "park/#", qos_options(QoS::AtLeastOnce), None).await;

    let mut publisher = connect(addr, "park-pub").await;
    for payload in [&b"1"[..], b"2", b"3", b"4"] {
        let mut p = Publish::new(
            TopicName::parse("park/a").unwrap(),
            Bytes::from_static(payload),
        );
        p.qos = QoS::AtLeastOnce;
        p.packet_id = PacketId::new(1);
        publisher.send(Packet::Publish(p)).await.unwrap();
        let _ = next_packet(&mut publisher).await; // PUBACK
    }
    let first = next_publish(&mut old).await;
    assert_eq!(&first.payload[..], b"1");
    // Never acknowledged: "2" is parked, "3" and "4" wait in the outbox.

    let started = tokio::time::Instant::now();
    let (mut new, present) = connect_session(addr, "park", false, 3600).await;
    assert!(present);
    assert_eq!(
        disconnect_reason(&mut old, Duration::from_secs(2)).await,
        ReasonCode::SessionTakenOver
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "prompt takeover"
    );
    let mut got = Vec::new();
    for _ in 0..4 {
        let p = next_publish(&mut new).await;
        got.push(p.payload.to_vec());
        new.send(Packet::PubAck(PublishAck::new(p.packet_id.unwrap())))
            .await
            .unwrap();
    }
    assert_eq!(
        got,
        [b"1".to_vec(), b"2".to_vec(), b"3".to_vec(), b"4".to_vec()]
    );
    expect_nothing(&mut new).await;
}

/// C9: Session Expiry 0 on DISCONNECT ends the session.
#[tokio::test]
async fn disconnect_session_expiry_zero_ends_the_session() {
    let addr = start(BrokerConfig::default()).await;
    let (mut c, _) = connect_session(addr, "dx", false, 3600).await;
    subscribe_with(&mut c, 1, "dx/#", qos_options(QoS::AtLeastOnce), None).await;
    let mut d = Disconnect::new(ReasonCode::Success);
    d.properties.session_expiry_interval = Some(0);
    c.send(Packet::Disconnect(d)).await.unwrap();
    drop(c);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_back, present) = connect_session(addr, "dx", false, 3600).await;
    assert!(!present, "the session ended with the DISCONNECT");
}

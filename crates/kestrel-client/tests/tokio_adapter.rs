//! The tokio adapter against a real Kestrel broker on 127.0.0.1 (port picked
//! by the OS), in the same process.
#![cfg(feature = "tokio")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use kestrel_broker::{BrokerConfig, serve};
use kestrel_client::{
    AsyncClient, ClientOptions, Messages, OutgoingMessage, QoS, ReasonCode, Subscription,
    SubscriptionOptions, TopicFilter, TopicName,
};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::timeout;

async fn start() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, BrokerConfig::default()));
    addr
}

async fn subscriber(addr: SocketAddr, id: &str, filter: &str, qos: QoS) -> (AsyncClient, Messages) {
    let (client, messages) = AsyncClient::connect(addr, ClientOptions::new(id))
        .await
        .unwrap();
    let mut options = SubscriptionOptions::default();
    options.max_qos = qos;
    let codes = client
        .subscribe(vec![Subscription {
            filter: TopicFilter::parse(filter).unwrap(),
            options,
        }])
        .await
        .unwrap();
    assert!(!codes[0].is_error(), "{codes:?}");
    (client, messages)
}

fn message(topic: &str, payload: &'static [u8], qos: QoS) -> OutgoingMessage {
    let mut m = OutgoingMessage::new(
        TopicName::parse(topic).unwrap(),
        Bytes::from_static(payload),
    );
    m.qos = qos;
    m
}

async fn next(messages: &mut Messages) -> kestrel_client::Message {
    timeout(Duration::from_secs(5), messages.recv())
        .await
        .expect("message in time")
        .expect("connection open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_and_receive_at_every_qos() {
    let addr = start().await;
    let (sub, mut messages) = subscriber(addr, "sub", "sensors/#", QoS::ExactlyOnce).await;
    let (publisher, _) = AsyncClient::connect(addr, ClientOptions::new("pub"))
        .await
        .unwrap();
    for (qos, payload) in [
        (QoS::AtMostOnce, &b"zero"[..]),
        (QoS::AtLeastOnce, &b"one"[..]),
        (QoS::ExactlyOnce, &b"two"[..]),
    ] {
        let reason = publisher
            .publish(message("sensors/t", payload, qos))
            .await
            .unwrap();
        assert_eq!(reason, ReasonCode::Success);
        let got = next(&mut messages).await;
        assert_eq!(got.topic.as_str(), "sensors/t");
        assert_eq!(&got.payload[..], payload);
        assert_eq!(got.qos, qos);
    }
    publisher.disconnect().await.unwrap();
    sub.disconnect().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_concurrent_qos2_messages_arrive_exactly_once() {
    let addr = start().await;
    let (sub, mut messages) = subscriber(addr, "sub", "n", QoS::ExactlyOnce).await;
    let (publisher, _) = AsyncClient::connect(addr, ClientOptions::new("pub"))
        .await
        .unwrap();
    // 200 publishes at once: far more than the in-flight window (32), so the
    // adapter must park the excess and retry as acks free slots.
    let publisher = Arc::new(publisher);
    let mut tasks = JoinSet::new();
    for i in 0..200u32 {
        let publisher = Arc::clone(&publisher);
        tasks.spawn(async move {
            let mut m = OutgoingMessage::new(
                TopicName::parse("n").unwrap(),
                Bytes::from(i.to_be_bytes().to_vec()),
            );
            m.qos = QoS::ExactlyOnce;
            publisher.publish(m).await
        });
    }
    let mut seen = BTreeSet::new();
    for _ in 0..200 {
        let got = next(&mut messages).await;
        let n = u32::from_be_bytes(got.payload[..].try_into().unwrap());
        assert!(seen.insert(n), "duplicate {n}");
    }
    while let Some(result) = tasks.join_next().await {
        assert_eq!(result.unwrap().unwrap(), ReasonCode::Success);
    }
    assert!(
        timeout(Duration::from_millis(200), messages.recv())
            .await
            .is_err(),
        "no duplicates"
    );
    let Ok(publisher) = Arc::try_unwrap(publisher) else {
        panic!("all publish tasks finished")
    };
    publisher.disconnect().await.unwrap();
    sub.disconnect().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_session_keeps_messages_while_away() {
    let addr = start().await;
    let mut options = ClientOptions::new("durable");
    options.clean_start = false;
    options.session_expiry_secs = 300;
    {
        let (client, _) = AsyncClient::connect(addr, options.clone()).await.unwrap();
        let mut sub = SubscriptionOptions::default();
        sub.max_qos = QoS::AtLeastOnce;
        client
            .subscribe(vec![Subscription {
                filter: TopicFilter::parse("away").unwrap(),
                options: sub,
            }])
            .await
            .unwrap();
        client.disconnect().await.unwrap();
    }
    let (publisher, _) = AsyncClient::connect(addr, ClientOptions::new("pub"))
        .await
        .unwrap();
    publisher
        .publish(message("away", b"while you were out", QoS::AtLeastOnce))
        .await
        .unwrap();
    publisher.disconnect().await.unwrap();

    let (client, mut messages) = AsyncClient::connect(addr, options).await.unwrap();
    assert!(client.info().session_present);
    let got = next(&mut messages).await;
    assert_eq!(&got.payload[..], b"while you were out");
    client.disconnect().await.unwrap();
}

#[tokio::test]
async fn connect_to_a_closed_port_fails_cleanly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    assert!(
        AsyncClient::connect(addr, ClientOptions::new("x"))
            .await
            .is_err()
    );
}

/// Reads from a fake server's socket until one whole packet has arrived.
async fn read_packet(
    socket: &mut tokio::net::TcpStream,
    buf: &mut bytes::BytesMut,
) -> kestrel_codec::Packet {
    use tokio::io::AsyncReadExt;
    loop {
        if let Some(packet) = kestrel_codec::decode(buf, u32::MAX).unwrap() {
            return packet;
        }
        assert!(socket.read_buf(buf).await.unwrap() > 0, "client closed");
    }
}

/// A server that answers our QoS 1 publish, sends three messages and then
/// DISCONNECT, all in one write: nothing decoded before the DISCONNECT may
/// be lost (the PUBACK completes the publish, the messages are delivered).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn everything_before_a_server_disconnect_is_delivered() {
    use kestrel_codec::{ConnAck, Disconnect, Packet, Publish, PublishAck, encode};
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = bytes::BytesMut::new();
        assert!(matches!(
            read_packet(&mut socket, &mut buf).await,
            Packet::Connect(_)
        ));
        let mut out = bytes::BytesMut::new();
        encode(
            &Packet::ConnAck(Box::new(ConnAck::new(ReasonCode::Success))),
            &mut out,
        )
        .unwrap();
        socket.write_all(&out).await.unwrap();
        let Packet::Publish(publish) = read_packet(&mut socket, &mut buf).await else {
            panic!("expected PUBLISH")
        };
        let mut out = bytes::BytesMut::new();
        encode(
            &Packet::PubAck(PublishAck::new(publish.packet_id.unwrap())),
            &mut out,
        )
        .unwrap();
        for payload in [&b"one"[..], b"two", b"three"] {
            let message = Publish {
                dup: false,
                qos: QoS::AtMostOnce,
                retain: false,
                topic: Some(TopicName::parse("t").unwrap()),
                packet_id: None,
                properties: kestrel_codec::PublishProperties::default(),
                payload: Bytes::copy_from_slice(payload),
            };
            encode(&Packet::Publish(message), &mut out).unwrap();
        }
        encode(
            &Packet::Disconnect(Disconnect::new(ReasonCode::ServerShuttingDown)),
            &mut out,
        )
        .unwrap();
        socket.write_all(&out).await.unwrap();
        // Keep the socket open: the client must not need EOF to finish.
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let (client, mut messages) = AsyncClient::connect(addr, ClientOptions::new("m1"))
        .await
        .unwrap();
    let ack = timeout(
        Duration::from_secs(5),
        client.publish(message("t", b"x", QoS::AtLeastOnce)),
    )
    .await
    .expect("ack in time");
    assert_eq!(ack, Ok(ReasonCode::Success));
    for want in [&b"one"[..], b"two", b"three"] {
        assert_eq!(next(&mut messages).await.payload, want);
    }
    assert_eq!(
        timeout(Duration::from_secs(5), client.closed())
            .await
            .unwrap(),
        Err(kestrel_client::ClientError::ServerDisconnected(
            ReasonCode::ServerShuttingDown
        ))
    );
    server.abort();
}

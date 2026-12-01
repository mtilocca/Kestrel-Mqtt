//! Phase 6 in the connection task: authentication through the
//! `Authenticator` seam, PUBLISH / Will authorisation, and Reason Strings on
//! server DISCONNECTs (ADR-064, docs/14 §7).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration-test helpers; a panic is a test failure"
)]

use std::sync::Arc;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use kestrel_codec::{
    ConnAck, Connect, Packet, PacketId, Password, Publish, PublishAck, QoS, ReasonCode,
};
use kestrel_core::{Action, Authorizer, Principal, RouterConfig, spawn_router};
use kestrel_session::{
    AuthDecision, AuthFuture, AuthRequest, Authenticator, ConnectionConfig, MqttCodec, ReadBudget,
    handle_connection,
};
use kestrel_topic::TopicName;
use secrecy::ExposeSecret;
use tokio::io::DuplexStream;
use tokio_util::codec::Framed;

type Client = Framed<DuplexStream, MqttCodec>;

fn start(config: ConnectionConfig, router: &kestrel_core::RouterHandle) -> Client {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(handle_connection(
        server,
        Arc::new(config),
        ReadBudget::new(1 << 20),
        router.clone(),
    ));
    Framed::new(client, MqttCodec::new(u32::MAX))
}

async fn recv(client: &mut Client) -> Packet {
    tokio::time::timeout(std::time::Duration::from_secs(5), client.next())
        .await
        .expect("reply in time")
        .expect("open")
        .expect("valid packet")
}

async fn connect(client: &mut Client, connect: Connect) -> ConnAck {
    client
        .send(Packet::Connect(Box::new(connect)))
        .await
        .unwrap();
    match recv(client).await {
        Packet::ConnAck(c) => *c,
        other => panic!("expected CONNACK, got {other:?}"),
    }
}

fn pid(n: u16) -> PacketId {
    PacketId::new(n).unwrap()
}

/// Denies every topic under `secret/` and `status/`.
#[derive(Debug)]
struct NoSecrets;

impl Authorizer for NoSecrets {
    fn authorize(&self, _principal: &Principal, _action: Action, topic: &str) -> bool {
        !topic.starts_with("secret/") && !topic.starts_with("status/")
    }
}

fn publish(topic: &str, qos: QoS, id: Option<u16>) -> Packet {
    let mut p = Publish::new(TopicName::parse(topic).unwrap(), Bytes::from_static(b"x"));
    p.qos = qos;
    p.packet_id = id.map(pid);
    Packet::Publish(p)
}

#[tokio::test]
async fn publish_is_authorised_after_alias_resolution() {
    let (router, _task) = spawn_router(RouterConfig::default());
    let config = ConnectionConfig {
        authorizer: Arc::new(NoSecrets),
        ..ConnectionConfig::default()
    };
    let mut c = start(config, &router);
    assert_eq!(
        connect(&mut c, Connect::new("p", 60)).await.reason_code,
        ReasonCode::Success
    );

    // QoS 1 → PUBACK 0x87; QoS 2 → PUBREC 0x87, and the id isn't kept
    // (the same id again gets 0x87 again, not a "duplicate" Success).
    c.send(publish("secret/a", QoS::AtLeastOnce, Some(1)))
        .await
        .unwrap();
    assert!(
        matches!(recv(&mut c).await, Packet::PubAck(a) if a.reason_code == ReasonCode::NotAuthorized)
    );
    for _ in 0..2 {
        c.send(publish("secret/a", QoS::ExactlyOnce, Some(2)))
            .await
            .unwrap();
        assert!(
            matches!(recv(&mut c).await, Packet::PubRec(a) if a.reason_code == ReasonCode::NotAuthorized)
        );
    }
    // QoS 0: dropped silently; the connection carries on.
    c.send(publish("secret/a", QoS::AtMostOnce, None))
        .await
        .unwrap();
    c.send(Packet::PingReq).await.unwrap();
    assert_eq!(recv(&mut c).await, Packet::PingResp);

    // An alias can't hide the topic: defined on a denied topic, then used.
    let mut define = Publish::new(
        TopicName::parse("secret/b").unwrap(),
        Bytes::from_static(b"x"),
    );
    define.qos = QoS::AtLeastOnce;
    define.packet_id = Some(pid(3));
    define.properties.topic_alias = Some(1);
    c.send(Packet::Publish(define)).await.unwrap();
    assert!(
        matches!(recv(&mut c).await, Packet::PubAck(a) if a.reason_code == ReasonCode::NotAuthorized)
    );
    let mut used = Publish::new(TopicName::parse("x").unwrap(), Bytes::from_static(b"x"));
    used.topic = None;
    used.qos = QoS::AtLeastOnce;
    used.packet_id = Some(pid(4));
    used.properties.topic_alias = Some(1);
    c.send(Packet::Publish(used)).await.unwrap();
    assert!(
        matches!(recv(&mut c).await, Packet::PubAck(a) if a.reason_code == ReasonCode::NotAuthorized)
    );

    // Allowed topics still work.
    c.send(publish("open/a", QoS::AtLeastOnce, Some(5)))
        .await
        .unwrap();
    assert_eq!(recv(&mut c).await, Packet::PubAck(PublishAck::new(pid(5))));
}

#[tokio::test]
async fn a_will_on_a_forbidden_topic_is_refused_at_connect() {
    let (router, _task) = spawn_router(RouterConfig::default());
    let config = ConnectionConfig {
        authorizer: Arc::new(NoSecrets),
        ..ConnectionConfig::default()
    };
    let mut c = start(config, &router);
    let mut with_will = Connect::new("w", 60);
    with_will.will = Some(kestrel_codec::Will {
        topic: TopicName::parse("status/w").unwrap(),
        payload: Bytes::from_static(b"offline"),
        qos: QoS::AtMostOnce,
        retain: false,
        properties: kestrel_codec::WillProperties::default(),
    });
    assert_eq!(
        connect(&mut c, with_will).await.reason_code,
        ReasonCode::NotAuthorized
    );
}

/// Accepts user `ok` with password `pw`; checks the secret really arrived.
#[derive(Debug)]
struct OnlyOk;

impl Authenticator for OnlyOk {
    fn authenticate(&self, request: AuthRequest) -> AuthFuture<'_> {
        let ok = request.username.as_deref() == Some("ok")
            && request
                .password
                .as_ref()
                .is_some_and(|p| p.expose_secret() == b"pw");
        // The password's Debug output must not show it.
        assert!(!format!("{request:?}").contains("pw\""));
        Box::pin(async move {
            if ok {
                AuthDecision::Allow(Principal {
                    username: Some(Arc::from("ok")),
                    method: kestrel_core::AuthMethod::Password,
                    client_id: request.client_id,
                })
            } else {
                AuthDecision::Refuse(ReasonCode::BadUserNameOrPassword)
            }
        })
    }
}

#[tokio::test]
async fn the_authenticator_decides_connack() {
    let (router, _task) = spawn_router(RouterConfig::default());
    let config = || ConnectionConfig {
        authenticator: Arc::new(OnlyOk),
        ..ConnectionConfig::default()
    };
    let mut good = start(config(), &router);
    let mut credentials = Connect::new("a", 60);
    credentials.username = Some("ok".into());
    credentials.password = Some(Password::new(&b"pw"[..]));
    assert_eq!(
        connect(&mut good, credentials).await.reason_code,
        ReasonCode::Success
    );

    let mut bad = start(config(), &router);
    let mut wrong = Connect::new("b", 60);
    wrong.username = Some("ok".into());
    wrong.password = Some(Password::new(&b"nope"[..]));
    assert_eq!(
        connect(&mut bad, wrong).await.reason_code,
        ReasonCode::BadUserNameOrPassword
    );
}

/// Server DISCONNECTs carry a Reason String when it fits the client's
/// Maximum Packet Size, and fall back to the bare form when it doesn't.
#[tokio::test]
async fn server_disconnects_carry_a_reason_string_when_it_fits() {
    let (router, _task) = spawn_router(RouterConfig::default());
    for (max, expect_text) in [(None, true), (Some(40), false)] {
        let id = format!("dup-{expect_text}");
        let mut first = start(ConnectionConfig::default(), &router);
        let mut c = Connect::new(id.clone(), 60);
        c.properties.maximum_packet_size = max;
        assert_eq!(
            connect(&mut first, c).await.reason_code,
            ReasonCode::Success
        );
        // A second connection with the same id takes over the first.
        let mut second = start(ConnectionConfig::default(), &router);
        connect(&mut second, Connect::new(id, 60)).await;
        match recv(&mut first).await {
            Packet::Disconnect(d) => {
                assert_eq!(d.reason_code, ReasonCode::SessionTakenOver);
                assert_eq!(
                    d.properties.reason_string.is_some(),
                    expect_text,
                    "max packet size {max:?}"
                );
            }
            other => panic!("expected DISCONNECT, got {other:?}"),
        }
    }
}

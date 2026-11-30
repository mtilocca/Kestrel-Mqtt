//! The sans-I/O core, driven by a fake server: no sockets, no clock, every
//! byte checked. Time is just a number we pass in.
#![allow(
    clippy::unwrap_used,
    clippy::assert_is_empty,
    reason = "test helpers; a panic is a test failure"
)]

use bytes::{Bytes, BytesMut};
use kestrel_client::{
    Client, ClientError, ClientOptions, Event, OutgoingMessage, PacketId, QoS, ReasonCode,
    Subscription, SubscriptionOptions, TopicFilter, TopicName,
};
use kestrel_codec::{
    ConnAck, Disconnect, Packet, Publish, PublishAck, Subscribe, SubscribeAck, SubscribeProperties,
    decode, encode,
};

fn wire(packet: &Packet) -> Vec<u8> {
    let mut buf = BytesMut::new();
    encode(packet, &mut buf).unwrap();
    buf.to_vec()
}

/// Everything the client queued, decoded.
fn sent(client: &mut Client) -> Vec<Packet> {
    let mut buf = BytesMut::new();
    while let Some(bytes) = client.poll_transmit() {
        buf.extend_from_slice(&bytes);
    }
    let mut packets = Vec::new();
    while let Some(packet) = decode(&mut buf, u32::MAX).unwrap() {
        packets.push(packet);
    }
    assert!(buf.is_empty());
    packets
}

fn events(client: &mut Client) -> Vec<Event> {
    std::iter::from_fn(|| client.poll_event()).collect()
}

fn pid(n: u16) -> PacketId {
    PacketId::new(n).unwrap()
}

fn topic(s: &str) -> TopicName {
    TopicName::parse(s).unwrap()
}

fn msg(t: &str, qos: QoS) -> OutgoingMessage {
    let mut m = OutgoingMessage::new(topic(t), Bytes::from_static(b"hi"));
    m.qos = qos;
    m
}

/// A connected client; `edit` adjusts the server's CONNACK.
fn connected_with(options: ClientOptions, edit: impl FnOnce(&mut ConnAck)) -> Client {
    let mut client = Client::new(options);
    client.connect(0).unwrap();
    sent(&mut client);
    let mut connack = ConnAck::new(ReasonCode::Success);
    edit(&mut connack);
    client
        .handle_bytes(&wire(&Packet::ConnAck(Box::new(connack))), 1)
        .unwrap();
    assert!(client.is_connected());
    events(&mut client);
    client
}

fn connected() -> Client {
    connected_with(ClientOptions::new("c"), |_| {})
}

#[test]
fn connect_sends_the_options_and_reports_connack() {
    let mut options = ClientOptions::new("");
    options.keep_alive_secs = 30;
    options.session_expiry_secs = 600;
    options.clean_start = false;
    let mut client = Client::new(options);
    client.connect(0).unwrap();
    let Packet::Connect(connect) = sent(&mut client).remove(0) else {
        panic!("not CONNECT")
    };
    assert_eq!(connect.keep_alive, 30);
    assert!(!connect.clean_start);
    assert_eq!(connect.properties.session_expiry_interval, Some(600));
    assert_eq!(connect.properties.receive_maximum, Some(32));

    let mut connack = ConnAck::new(ReasonCode::Success);
    connack.session_present = false;
    connack.properties.assigned_client_identifier = Some("kestrel-abc".into());
    connack.properties.server_keep_alive = Some(10);
    connack.properties.receive_maximum = Some(5);
    client
        .handle_bytes(&wire(&Packet::ConnAck(Box::new(connack))), 2)
        .unwrap();
    let Some(Event::Connected(info)) = client.poll_event() else {
        panic!("no Connected")
    };
    assert_eq!(info.assigned_client_id.as_deref(), Some("kestrel-abc"));
    assert_eq!(info.keep_alive_secs, 10, "the server's keep-alive wins");
    assert_eq!(info.receive_maximum, 5);
    // The keep-alive deadline follows the server's value: 10 s after CONNACK.
    assert_eq!(client.next_deadline(), Some(2 + 10_000));
}

#[test]
fn refused_and_timed_out_connects() {
    let mut client = Client::new(ClientOptions::new("c"));
    client.connect(0).unwrap();
    let refused = wire(&Packet::ConnAck(Box::new(ConnAck::new(
        ReasonCode::NotAuthorized,
    ))));
    assert_eq!(
        client.handle_bytes(&refused, 1),
        Err(ClientError::ConnectRefused(ReasonCode::NotAuthorized))
    );
    assert!(!client.is_connected());

    let mut client = Client::new(ClientOptions::new("c"));
    client.connect(0).unwrap();
    assert_eq!(client.handle_timeout(9_999), Ok(()));
    assert_eq!(
        client.handle_timeout(10_000),
        Err(ClientError::ConnectTimeout)
    );
}

#[test]
fn qos1_and_qos2_publish_flows() {
    let mut client = connected();
    // QoS 0: no packet id, nothing to wait for.
    assert_eq!(client.publish(msg("a", QoS::AtMostOnce), 2), Ok(None));
    let id1 = client
        .publish(msg("a", QoS::AtLeastOnce), 2)
        .unwrap()
        .unwrap();
    let id2 = client
        .publish(msg("a", QoS::ExactlyOnce), 2)
        .unwrap()
        .unwrap();
    assert_eq!(sent(&mut client).len(), 3);

    client
        .handle_bytes(&wire(&Packet::PubAck(PublishAck::new(id1))), 3)
        .unwrap();
    assert_eq!(
        events(&mut client),
        [Event::Published {
            packet_id: id1,
            reason_code: ReasonCode::Success
        }]
    );

    client
        .handle_bytes(&wire(&Packet::PubRec(PublishAck::new(id2))), 3)
        .unwrap();
    assert_eq!(sent(&mut client), [Packet::PubRel(PublishAck::new(id2))]);
    assert!(events(&mut client).is_empty(), "not done before PUBCOMP");
    client
        .handle_bytes(&wire(&Packet::PubComp(PublishAck::new(id2))), 4)
        .unwrap();
    assert_eq!(
        events(&mut client),
        [Event::Published {
            packet_id: id2,
            reason_code: ReasonCode::Success
        }]
    );
}

#[test]
fn refused_qos2_ends_at_pubrec() {
    let mut client = connected();
    let id = client
        .publish(msg("a", QoS::ExactlyOnce), 2)
        .unwrap()
        .unwrap();
    sent(&mut client);
    let mut rec = PublishAck::new(id);
    rec.reason_code = ReasonCode::NotAuthorized;
    client.handle_bytes(&wire(&Packet::PubRec(rec)), 3).unwrap();
    assert!(sent(&mut client).is_empty(), "no PUBREL after a refusal");
    assert_eq!(
        events(&mut client),
        [Event::PublishFailed {
            packet_id: id,
            reason_code: Some(ReasonCode::NotAuthorized)
        }]
    );
}

#[test]
fn server_receive_maximum_and_packet_size_are_respected() {
    let mut client = connected_with(ClientOptions::new("c"), |c| {
        c.properties.receive_maximum = Some(2);
        c.properties.maximum_packet_size = Some(64);
    });
    client.publish(msg("a", QoS::AtLeastOnce), 2).unwrap();
    client.publish(msg("a", QoS::AtLeastOnce), 2).unwrap();
    assert_eq!(
        client.publish(msg("a", QoS::AtLeastOnce), 2),
        Err(ClientError::InflightFull)
    );
    let mut big = msg("a", QoS::AtMostOnce);
    big.payload = Bytes::from(vec![0u8; 100]);
    assert!(matches!(
        client.publish(big, 2),
        Err(ClientError::PacketTooLarge { max: 64, .. })
    ));
}

#[test]
fn inbound_qos1_is_acked_and_qos2_reported_exactly_once() {
    let mut client = connected();
    let mut p1 = Publish::new(topic("t"), Bytes::from_static(b"one"));
    p1.qos = QoS::AtLeastOnce;
    p1.packet_id = Some(pid(7));
    client.handle_bytes(&wire(&Packet::Publish(p1)), 2).unwrap();
    assert_eq!(sent(&mut client), [Packet::PubAck(PublishAck::new(pid(7)))]);
    assert_eq!(events(&mut client).len(), 1);

    let mut p2 = Publish::new(topic("t"), Bytes::from_static(b"two"));
    p2.qos = QoS::ExactlyOnce;
    p2.packet_id = Some(pid(8));
    let mut dup = p2.clone();
    dup.dup = true;
    client.handle_bytes(&wire(&Packet::Publish(p2)), 2).unwrap();
    client
        .handle_bytes(&wire(&Packet::Publish(dup)), 3)
        .unwrap();
    // Two PUBRECs (one per copy), but the message is reported once.
    assert_eq!(
        sent(&mut client),
        [
            Packet::PubRec(PublishAck::new(pid(8))),
            Packet::PubRec(PublishAck::new(pid(8)))
        ]
    );
    let got = events(&mut client);
    assert_eq!(got.len(), 1);
    assert!(matches!(&got[0], Event::Message(m) if m.payload == "two"));

    client
        .handle_bytes(&wire(&Packet::PubRel(PublishAck::new(pid(8)))), 4)
        .unwrap();
    assert_eq!(
        sent(&mut client),
        [Packet::PubComp(PublishAck::new(pid(8)))]
    );
    // A PUBREL for an unknown id gets PUBCOMP 0x92.
    client
        .handle_bytes(&wire(&Packet::PubRel(PublishAck::new(pid(9)))), 5)
        .unwrap();
    let mut comp = PublishAck::new(pid(9));
    comp.reason_code = ReasonCode::PacketIdentifierNotFound;
    assert_eq!(sent(&mut client), [Packet::PubComp(comp)]);
}

#[test]
fn subscribe_and_unsubscribe_acks() {
    let mut client = connected();
    let filter = TopicFilter::parse("a/#").unwrap();
    let id = client
        .subscribe(
            vec![Subscription {
                filter: filter.clone(),
                options: SubscriptionOptions::default(),
            }],
            2,
        )
        .unwrap();
    let Packet::Subscribe(Subscribe { packet_id, .. }) = sent(&mut client).remove(0) else {
        panic!("not SUBSCRIBE")
    };
    assert_eq!(packet_id, id);
    client
        .handle_bytes(
            &wire(&Packet::SubAck(SubscribeAck::new(
                id,
                vec![ReasonCode::Success],
            ))),
            3,
        )
        .unwrap();
    assert_eq!(
        events(&mut client),
        [Event::Subscribed {
            packet_id: id,
            reason_codes: vec![ReasonCode::Success]
        }]
    );
    let id = client.unsubscribe(vec![filter], 4).unwrap();
    client
        .handle_bytes(
            &wire(&Packet::UnsubAck(SubscribeAck::new(
                id,
                vec![ReasonCode::Success],
            ))),
            5,
        )
        .unwrap();
    assert!(matches!(
        events(&mut client).as_slice(),
        [Event::Unsubscribed { .. }]
    ));
}

#[test]
fn keep_alive_pings_and_detects_a_dead_link() {
    let mut options = ClientOptions::new("c");
    options.keep_alive_secs = 10;
    let mut client = connected_with(options, |_| {});
    // Connected at t = 1 ms: nothing to do before 10 s of silence.
    assert_eq!(client.handle_timeout(5_000), Ok(()));
    assert!(sent(&mut client).is_empty());
    assert_eq!(client.handle_timeout(10_001), Ok(()));
    assert_eq!(sent(&mut client), [Packet::PingReq]);
    // PINGRESP resets it...
    client
        .handle_bytes(&wire(&Packet::PingResp), 10_050)
        .unwrap();
    assert_eq!(client.handle_timeout(15_000), Ok(()));
    // ...the next ping gets no answer: dead after one more keep-alive.
    assert_eq!(client.handle_timeout(20_001), Ok(()));
    assert_eq!(sent(&mut client), [Packet::PingReq]);
    assert_eq!(client.handle_timeout(30_001), Err(ClientError::PingTimeout));
    assert!(!client.is_connected());
}

#[test]
fn resume_resends_in_order_with_dup_and_pubrel() {
    let mut client = connected();
    let a = client
        .publish(msg("a", QoS::AtLeastOnce), 2)
        .unwrap()
        .unwrap();
    let b = client
        .publish(msg("b", QoS::ExactlyOnce), 2)
        .unwrap()
        .unwrap();
    let c = client
        .publish(msg("c", QoS::ExactlyOnce), 2)
        .unwrap()
        .unwrap();
    sent(&mut client);
    // b got as far as PUBREC (PUBREL sent), a and c are unacknowledged.
    client
        .handle_bytes(&wire(&Packet::PubRec(PublishAck::new(b))), 3)
        .unwrap();
    sent(&mut client);

    client.connection_lost();
    client.set_clean_start(false);
    client.connect(100).unwrap();
    sent(&mut client);
    let mut connack = ConnAck::new(ReasonCode::Success);
    connack.session_present = true;
    client
        .handle_bytes(&wire(&Packet::ConnAck(Box::new(connack))), 101)
        .unwrap();
    let resent = sent(&mut client);
    assert_eq!(resent.len(), 3);
    assert!(matches!(&resent[0], Packet::Publish(p) if p.dup && p.packet_id == Some(a)));
    assert_eq!(resent[1], Packet::PubRel(PublishAck::new(b)));
    assert!(matches!(&resent[2], Packet::Publish(p) if p.dup && p.packet_id == Some(c)));
}

#[test]
fn resume_respects_a_smaller_receive_maximum() {
    let mut client = connected();
    let ids: Vec<PacketId> = (0..4)
        .map(|_| {
            client
                .publish(msg("a", QoS::AtLeastOnce), 2)
                .unwrap()
                .unwrap()
        })
        .collect();
    client.connection_lost();
    client.set_clean_start(false);
    client.connect(100).unwrap();
    sent(&mut client);
    let mut connack = ConnAck::new(ReasonCode::Success);
    connack.session_present = true;
    connack.properties.receive_maximum = Some(2);
    client
        .handle_bytes(&wire(&Packet::ConnAck(Box::new(connack))), 101)
        .unwrap();
    let resent_ids = |packets: Vec<Packet>| -> Vec<PacketId> {
        packets
            .into_iter()
            .filter_map(|p| match p {
                Packet::Publish(p) => p.packet_id,
                _ => None,
            })
            .collect()
    };
    assert_eq!(resent_ids(sent(&mut client)), ids[..2], "only the window");
    // No room for new messages until the held ones are out.
    assert_eq!(
        client.publish(msg("a", QoS::AtLeastOnce), 102),
        Err(ClientError::InflightFull)
    );
    client
        .handle_bytes(&wire(&Packet::PubAck(PublishAck::new(ids[0]))), 103)
        .unwrap();
    assert_eq!(resent_ids(sent(&mut client)), [ids[2]]);
    client
        .handle_bytes(&wire(&Packet::PubAck(PublishAck::new(ids[1]))), 104)
        .unwrap();
    assert_eq!(resent_ids(sent(&mut client)), [ids[3]]);
}

#[test]
fn lost_session_reports_messages_in_flight() {
    let mut client = connected();
    let a = client
        .publish(msg("a", QoS::AtLeastOnce), 2)
        .unwrap()
        .unwrap();
    client.connection_lost();
    client.set_clean_start(false);
    client.connect(100).unwrap();
    // Session Present = 0: the server forgot us.
    client
        .handle_bytes(
            &wire(&Packet::ConnAck(Box::new(ConnAck::new(
                ReasonCode::Success,
            )))),
            101,
        )
        .unwrap();
    let got = events(&mut client);
    assert!(got.contains(&Event::PublishFailed {
        packet_id: a,
        reason_code: None
    }));
    sent(&mut client);
    assert!(sent(&mut client).is_empty(), "nothing resent");
}

#[test]
fn server_protocol_errors_end_the_connection() {
    let mut client = connected();
    let bogus = Packet::Subscribe(Subscribe {
        packet_id: pid(1),
        properties: SubscribeProperties::default(),
        subscriptions: vec![Subscription {
            filter: TopicFilter::parse("x").unwrap(),
            options: SubscriptionOptions::default(),
        }],
    });
    assert!(matches!(
        client.handle_bytes(&wire(&bogus), 2),
        Err(ClientError::Protocol(_))
    ));
    assert_eq!(
        sent(&mut client),
        [Packet::Disconnect(Disconnect::new(
            ReasonCode::ProtocolError
        ))]
    );

    // A topic alias we never allowed.
    let mut client = connected();
    let mut aliased = Publish::new(topic("t"), Bytes::new());
    aliased.topic = None;
    aliased.properties.topic_alias = Some(1);
    assert!(
        client
            .handle_bytes(&wire(&Packet::Publish(aliased)), 2)
            .is_err()
    );

    // The server's DISCONNECT.
    let mut client = connected();
    let bye = wire(&Packet::Disconnect(Disconnect::new(
        ReasonCode::ServerShuttingDown,
    )));
    assert_eq!(
        client.handle_bytes(&bye, 2),
        Err(ClientError::ServerDisconnected(
            ReasonCode::ServerShuttingDown
        ))
    );
}

#[test]
fn full_event_queue_applies_back_pressure() {
    let mut options = ClientOptions::new("c");
    options.max_events = 2;
    let mut client = connected_with(options, |_| {});
    let mut stream = Vec::new();
    for i in 0..5u8 {
        stream.extend(wire(&Packet::Publish(Publish::new(
            topic("t"),
            Bytes::from(vec![i]),
        ))));
    }
    client.handle_bytes(&stream, 2).unwrap();
    assert_eq!(events(&mut client).len(), 2, "decoding paused at the limit");
    client.handle_bytes(&[], 3).unwrap();
    assert_eq!(events(&mut client).len(), 2);
    client.handle_bytes(&[], 4).unwrap();
    assert_eq!(
        events(&mut client).len(),
        1,
        "all five delivered in the end"
    );
}

#[test]
fn operations_need_a_connection() {
    let mut client = Client::new(ClientOptions::new("c"));
    assert_eq!(
        client.publish(msg("a", QoS::AtMostOnce), 0),
        Err(ClientError::NotConnected)
    );
    client.connect(0).unwrap();
    assert_eq!(client.connect(0), Err(ClientError::AlreadyConnected));
}

/// Reconnects with Session Present 1 (the session is kept).
fn resume(client: &mut Client, now: u64, edit: impl FnOnce(&mut ConnAck)) {
    client.set_clean_start(false);
    client.connect(now).unwrap();
    sent(client);
    let mut connack = ConnAck::new(ReasonCode::Success);
    connack.session_present = true;
    edit(&mut connack);
    client
        .handle_bytes(&wire(&Packet::ConnAck(Box::new(connack))), now + 1)
        .unwrap();
}

#[test]
fn unanswered_subscribes_fail_on_reconnect_and_free_their_ids() {
    let mut client = connected();
    let sub = || {
        vec![Subscription {
            filter: TopicFilter::parse("a/#").unwrap(),
            options: SubscriptionOptions::default(),
        }]
    };
    // More lost connections than `max_pending_acks`, each with a SUBSCRIBE
    // that never got its SUBACK.
    for round in 0..20u64 {
        let id = client.subscribe(sub(), round * 10).unwrap();
        sent(&mut client);
        client.connection_lost();
        assert!(events(&mut client).contains(&Event::RequestFailed { packet_id: id }));
        resume(&mut client, round * 10 + 5, |_| {});
        assert!(client.is_connected());
        events(&mut client);
    }
    // An unsubscribe pending at a reconnect fails too.
    let id = client
        .unsubscribe(vec![TopicFilter::parse("a/#").unwrap()], 300)
        .unwrap();
    client.connection_lost();
    assert_eq!(
        events(&mut client),
        [Event::RequestFailed { packet_id: id }]
    );
    resume(&mut client, 310, |_| {});
    events(&mut client);
    // Still works: nothing piled up.
    let id = client.subscribe(sub(), 400).unwrap();
    client
        .handle_bytes(
            &wire(&Packet::SubAck(SubscribeAck::new(
                id,
                vec![ReasonCode::Success],
            ))),
            401,
        )
        .unwrap();
    assert!(events(&mut client).contains(&Event::Subscribed {
        packet_id: id,
        reason_codes: vec![ReasonCode::Success]
    }));
}

#[test]
fn resume_drops_a_held_publish_the_server_no_longer_accepts() {
    let mut client = connected();
    let mut big = msg("a", QoS::AtLeastOnce);
    big.payload = Bytes::from(vec![7u8; 4096]);
    let small = client
        .publish(msg("a", QoS::AtLeastOnce), 2)
        .unwrap()
        .unwrap();
    let too_big = client.publish(big, 3).unwrap().unwrap();
    let after = client
        .publish(msg("a", QoS::ExactlyOnce), 4)
        .unwrap()
        .unwrap();
    sent(&mut client);
    client.connection_lost();
    // The server comes back with a 1 KiB packet limit.
    resume(&mut client, 100, |c| {
        c.properties.maximum_packet_size = Some(1024);
    });
    assert!(client.is_connected());
    let got = events(&mut client);
    assert!(got.contains(&Event::PublishFailed {
        packet_id: too_big,
        reason_code: Some(ReasonCode::PacketTooLarge)
    }));
    assert!(matches!(got.last(), Some(Event::Connected(_))));
    let resent: Vec<PacketId> = sent(&mut client)
        .into_iter()
        .filter_map(|p| match p {
            Packet::Publish(p) => p.packet_id,
            _ => None,
        })
        .collect();
    assert_eq!(resent, [small, after], "the others still go, in order");
    // The dropped id is free and the flow goes on.
    client
        .handle_bytes(&wire(&Packet::PubAck(PublishAck::new(small))), 101)
        .unwrap();
    assert!(events(&mut client).contains(&Event::Published {
        packet_id: small,
        reason_code: ReasonCode::Success
    }));
}

//! Golden tests: real bytes sent by Eclipse Mosquitto's `mosquitto_pub` and
//! `mosquitto_sub` (MQTT 5 mode), recorded by `tests/golden/capture.py`.
//!
//! Our own round-trip tests can't catch a bug that the encoder and decoder
//! share (both wrong the same way). Bytes from an independent implementation can.

use bytes::{Bytes, BytesMut};
use kestrel_codec::{Packet, PacketId, PacketType, QoS, RetainHandling, decode, encode};

/// Decodes every packet in `bytes` and checks nothing is left over.
fn decode_all(bytes: &[u8]) -> Vec<Packet> {
    let mut buf = BytesMut::from(bytes);
    let mut packets = Vec::new();
    loop {
        match decode(&mut buf, 1024 * 1024) {
            Ok(Some(packet)) => packets.push(packet),
            Ok(None) => break,
            Err(err) => panic!("decode failed after {} packets: {err}", packets.len()),
        }
    }
    assert!(buf.is_empty(), "{} bytes left undecoded", buf.len());
    packets
}

fn encode_one(packet: &Packet) -> Vec<u8> {
    let mut buf = BytesMut::new();
    if let Err(err) = encode(packet, &mut buf) {
        panic!("encode failed for {packet:?}: {err}");
    }
    buf.to_vec()
}

/// decode → encode → decode must be stable for every captured packet.
/// If `byte_exact`, re-encoding must also reproduce mosquitto's bytes.
/// (Properties may legally appear in any order, so only scenarios whose
/// order matches ours can be byte-exact.)
fn check_reencode(bytes: &[u8], byte_exact: bool) {
    let originals = decode_all(bytes);
    let mut reencoded = Vec::new();
    for packet in &originals {
        reencoded.extend(encode_one(packet));
    }
    assert_eq!(
        decode_all(&reencoded),
        originals,
        "re-encoded packets differ"
    );
    if byte_exact {
        assert_eq!(reencoded, bytes, "re-encoded bytes differ from mosquitto's");
    }
}

fn types(packets: &[Packet]) -> Vec<PacketType> {
    packets.iter().map(Packet::packet_type).collect()
}

#[test]
fn mosquitto_pub_qos0() {
    let bytes = include_bytes!("golden/pub_qos0.bin");
    let packets = decode_all(bytes);
    assert_eq!(
        types(&packets),
        [
            PacketType::Connect,
            PacketType::Publish,
            PacketType::Disconnect
        ]
    );

    let Packet::Connect(connect) = &packets[0] else {
        panic!("not CONNECT")
    };
    assert_eq!(connect.keep_alive, 60);
    assert!(connect.clean_start);
    assert!(
        connect.client_id.is_empty(),
        "mosquitto_pub lets the server assign one"
    );
    assert_eq!(connect.properties.receive_maximum, Some(20));

    let Packet::Publish(publish) = &packets[1] else {
        panic!("not PUBLISH")
    };
    assert_eq!(publish.qos, QoS::AtMostOnce);
    assert_eq!(
        publish.topic.as_ref().unwrap().as_str(),
        "sensors/kitchen/temp"
    );
    assert_eq!(publish.payload, Bytes::from_static(b"21.5"));

    check_reencode(bytes, true);
}

#[test]
fn mosquitto_pub_qos1_with_properties() {
    let bytes = include_bytes!("golden/pub_qos1_props.bin");
    let packets = decode_all(bytes);
    assert_eq!(types(&packets), [PacketType::Connect, PacketType::Publish]);

    let Packet::Publish(publish) = &packets[1] else {
        panic!("not PUBLISH")
    };
    assert_eq!(publish.qos, QoS::AtLeastOnce);
    assert!(publish.retain);
    assert!(!publish.dup);
    assert_eq!(publish.packet_id, PacketId::new(1));
    assert_eq!(
        publish.properties.content_type.as_deref(),
        Some("application/json")
    );
    assert_eq!(publish.properties.message_expiry_interval, Some(60));
    assert_eq!(
        publish.properties.user_properties,
        [("unit".to_owned(), "celsius".to_owned())]
    );
    assert_eq!(publish.payload, Bytes::from_static(br#"{"t":21.5}"#));

    // mosquitto writes Content Type before Message Expiry; we write it after.
    check_reencode(bytes, false);
}

#[test]
fn mosquitto_pub_qos2_handshake() {
    let bytes = include_bytes!("golden/pub_qos2.bin");
    let packets = decode_all(bytes);
    assert_eq!(
        types(&packets),
        [PacketType::Connect, PacketType::Publish, PacketType::PubRel]
    );

    let Packet::Publish(publish) = &packets[1] else {
        panic!("not PUBLISH")
    };
    assert_eq!(publish.qos, QoS::ExactlyOnce);
    let Packet::PubRel(pubrel) = &packets[2] else {
        panic!("not PUBREL")
    };
    assert_eq!(
        Some(pubrel.packet_id),
        publish.packet_id,
        "PUBREL releases the same id"
    );

    check_reencode(bytes, true);
}

#[test]
fn mosquitto_pub_full_connect() {
    let bytes = include_bytes!("golden/connect_full.bin");
    let packets = decode_all(bytes);
    let Packet::Connect(connect) = &packets[0] else {
        panic!("not CONNECT")
    };

    assert_eq!(connect.client_id, "kestrel-golden");
    assert_eq!(connect.keep_alive, 30);
    assert!(!connect.clean_start, "-c means 'keep my session'");
    assert_eq!(connect.username.as_deref(), Some("alice"));
    assert_eq!(connect.password.as_ref().unwrap().expose(), b"s3cret");
    assert_eq!(connect.properties.session_expiry_interval, Some(u32::MAX));
    assert_eq!(connect.properties.receive_maximum, Some(10));

    let will = connect.will.as_ref().unwrap();
    assert_eq!(will.topic.as_str(), "status/kestrel-golden");
    assert_eq!(will.payload, Bytes::from_static(b"offline"));
    assert_eq!(will.qos, QoS::AtLeastOnce);
    assert!(will.retain);
    assert_eq!(
        will.properties.user_properties,
        [("reason".to_owned(), "lost".to_owned())]
    );

    // mosquitto writes Receive Maximum before Session Expiry; we write it after.
    check_reencode(bytes, false);
}

#[test]
fn mosquitto_sub_with_options() {
    let bytes = include_bytes!("golden/sub_options.bin");
    let packets = decode_all(bytes);
    assert_eq!(
        types(&packets),
        [
            PacketType::Connect,
            PacketType::Subscribe,
            PacketType::Disconnect
        ]
    );

    let Packet::Subscribe(subscribe) = &packets[1] else {
        panic!("not SUBSCRIBE")
    };
    assert_eq!(subscribe.properties.subscription_identifier, Some(5));
    // Two -t flags → ONE packet with two filters.
    let filters: Vec<&str> = subscribe
        .subscriptions
        .iter()
        .map(|s| s.filter.as_str())
        .collect();
    assert_eq!(filters, ["sensors/+/temp", "alerts/#"]);
    for subscription in &subscribe.subscriptions {
        let options = subscription.options;
        assert_eq!(options.max_qos, QoS::AtLeastOnce);
        assert!(options.retain_as_published);
        assert_eq!(options.retain_handling, RetainHandling::SendIfNew);
        assert!(!options.no_local);
    }

    check_reencode(bytes, true);
}

#[test]
fn mosquitto_sub_shared_and_unsubscribe() {
    let bytes = include_bytes!("golden/sub_shared_unsub.bin");
    let packets = decode_all(bytes);
    assert_eq!(
        types(&packets),
        [
            PacketType::Connect,
            PacketType::Subscribe,
            PacketType::Unsubscribe,
            PacketType::Disconnect
        ]
    );

    let Packet::Subscribe(subscribe) = &packets[1] else {
        panic!("not SUBSCRIBE")
    };
    let filter = &subscribe.subscriptions[0].filter;
    assert!(filter.is_shared());
    assert_eq!(filter.share_group(), Some("workers"));
    assert_eq!(filter.filter(), "jobs/#");

    let Packet::Unsubscribe(unsubscribe) = &packets[2] else {
        panic!("not UNSUBSCRIBE")
    };
    assert_eq!(unsubscribe.packet_id, PacketId::new(2).unwrap());
    assert_eq!(unsubscribe.filters[0].as_str(), "old/topic");

    // CONNECT has Session Expiry before Receive Maximum here, like ours.
    check_reencode(bytes, true);
}

// --- Server → client: bytes sent by a real Mosquitto 2.x broker -------------
// Recorded by tests/golden/capture_broker.py through a TCP proxy.

#[test]
fn mosquitto_broker_to_subscriber() {
    let bytes = include_bytes!("golden/broker_to_subscriber.bin");
    let packets = decode_all(bytes);
    assert_eq!(
        types(&packets),
        [
            PacketType::ConnAck,
            PacketType::SubAck,
            PacketType::Publish, // the retained message
            PacketType::Publish, // QoS 2
            PacketType::PubRel,  // broker releasing that QoS 2 message
            PacketType::Publish, // QoS 0
        ]
    );

    // The broker announces its limits in CONNACK and assigns a client id,
    // because mosquitto_sub connected with an empty one.
    let Packet::ConnAck(connack) = &packets[0] else {
        panic!("not CONNACK")
    };
    let props = &connack.properties;
    assert!(
        props
            .assigned_client_identifier
            .as_deref()
            .is_some_and(|id| id.starts_with("auto-"))
    );
    assert_eq!(props.topic_alias_maximum, Some(10));
    assert_eq!(props.receive_maximum, Some(20));
    assert!(props.maximum_packet_size.is_some());

    let Packet::SubAck(suback) = &packets[1] else {
        panic!("not SUBACK")
    };
    assert_eq!(
        suback.reason_codes,
        [kestrel_codec::ReasonCode::GrantedQos2]
    );

    // Every delivered PUBLISH carries the Subscription Identifier we asked for.
    let publishes: Vec<_> = packets
        .iter()
        .filter_map(|p| match p {
            Packet::Publish(publish) => Some(publish),
            _ => None,
        })
        .collect();
    for publish in &publishes {
        assert_eq!(publish.properties.subscription_identifiers, [7]);
    }
    let retained = publishes[0];
    assert!(
        retained.retain,
        "retained message keeps RETAIN on subscribe"
    );
    assert_eq!(retained.payload, Bytes::from_static(b"retained"));
    assert_eq!(publishes[1].qos, QoS::ExactlyOnce);
    assert_eq!(
        publishes[1].properties.user_properties,
        [("origin".to_owned(), "golden".to_owned())]
    );
    assert_eq!(publishes[2].qos, QoS::AtMostOnce);

    // CONNACK property order differs from ours, so not byte-exact.
    check_reencode(bytes, false);
}

#[test]
fn mosquitto_broker_to_qos2_publisher() {
    let bytes = include_bytes!("golden/broker_to_qos2_publisher.bin");
    let packets = decode_all(bytes);
    assert_eq!(
        types(&packets),
        [PacketType::ConnAck, PacketType::PubRec, PacketType::PubComp]
    );
    check_reencode(bytes, false);
}

//! Error paths that the per-packet unit tests don't reach, found with
//! `cargo llvm-cov --show-missing-lines`. Untested error branches are where
//! bugs hide, so every rejection rule gets exercised at least once here.

use bytes::{Bytes, BytesMut};
use kestrel_codec::{
    Auth, AuthProperties, ConnAck, Connect, DecodeError, Disconnect, EncodeError, Packet, PacketId,
    PacketType, PropertyId, Publish, PublishAck, QoS, ReasonCode, Subscribe, SubscribeAck,
    SubscribeProperties, Subscription, SubscriptionOptions, Unsubscribe, decode, encode,
};
use kestrel_topic::{TopicFilter, TopicName};

fn decode_err(bytes: &[u8]) -> DecodeError {
    match decode(&mut BytesMut::from(bytes), 1024) {
        Err(err) => err,
        other => panic!("expected an error for {bytes:02X?}, got {other:?}"),
    }
}

fn encode_err(packet: &Packet) -> EncodeError {
    match encode(packet, &mut BytesMut::new()) {
        Err(err) => err,
        Ok(()) => panic!("expected an encode error for {packet:?}"),
    }
}

fn pid(n: u16) -> PacketId {
    PacketId::new(n).unwrap_or_else(|| panic!("packet id {n} must be non-zero"))
}

#[test]
fn decode_rejections_and_their_reason_codes() {
    use DecodeError as E;
    use ReasonCode as R;
    let cases: Vec<(&[u8], DecodeError, ReasonCode)> = vec![
        // Property id 256 (var int 0x80 0x02): doesn't even fit in a byte.
        (&[0xE0, 4, 0x00, 2, 0x80, 0x02], E::InvalidPropertyId(256), R::MalformedPacket),
        // Topic Alias in SUBSCRIBE.
        (
            &[0x82, 9, 0, 1, 3, 0x23, 0, 1, 0, 1, b'a', 0][..],
            E::PropertyNotAllowed {
                property: PropertyId::TopicAlias,
                packet: PacketType::Subscribe,
            },
            R::ProtocolError,
        ),
        // Session Expiry inside the WILL properties of a CONNECT.
        (
            b"\x10\x16\x00\x04MQTT\x05\x04\x00\x00\x00\x00\x00\x05\x11\x00\x00\x00\x01\x00\x01t\x00\x00",
            E::PropertyNotAllowed {
                property: PropertyId::SessionExpiryInterval,
                packet: PacketType::Connect,
            },
            R::ProtocolError,
        ),
        // CONNACK: Content Type isn't a CONNACK property.
        (
            &[0x20, 6, 0, 0, 3, 0x03, 0, 0],
            E::PropertyNotAllowed {
                property: PropertyId::ContentType,
                packet: PacketType::ConnAck,
            },
            R::ProtocolError,
        ),
        // CONNACK: Authentication Data without Authentication Method.
        (
            &[0x20, 6, 0, 0, 3, 0x16, 0, 0],
            E::ProtocolViolation("Authentication Data without Authentication Method"),
            R::ProtocolError,
        ),
        // SUBSCRIBE with an invalid filter → 0x8F.
        (
            &[0x82, 8, 0, 1, 0, 0, 2, b'a', b'+', 0],
            E::InvalidTopicFilter(kestrel_topic::TopicError::InvalidSingleLevelWildcard),
            R::TopicFilterInvalid,
        ),
        // Retain Handling = 3.
        (&[0x82, 7, 0, 1, 0, 0, 1, b'a', 0b0011_0000], E::InvalidRetainHandling(3), R::ProtocolError),
    ];
    for (input, expected, reason) in cases {
        let err = decode_err(input);
        assert_eq!(err, expected, "input {input:02X?}");
        assert_eq!(err.reason_code(), reason, "reason code for {err}");
        assert_ne!(err.to_string(), "", "every error has a message");
    }
}

#[test]
fn auth_lenient_reason_only_form() {
    // [F0 01 00]: reason code Success without a property block. Accepted on
    // decode; we always encode the canonical [F0 00] instead.
    let packet = decode(&mut BytesMut::from(&[0xF0, 1, 0x00][..]), 1024).unwrap();
    let expected = Packet::Auth(Auth {
        reason_code: ReasonCode::Success,
        properties: AuthProperties::default(),
    });
    assert_eq!(packet, Some(expected.clone()));
    let mut out = BytesMut::new();
    encode(&expected, &mut out).unwrap();
    assert_eq!(&out[..], [0xF0, 0x00]);
}

#[test]
fn connack_with_auth_properties_round_trips() {
    let mut connack = ConnAck::new(ReasonCode::Success);
    connack.properties.authentication_method = Some("SCRAM-SHA-256".into());
    connack.properties.authentication_data = Some(Bytes::from_static(b"server-final"));
    connack.properties.server_reference = Some("backup:1883".into());
    let packet = Packet::ConnAck(Box::new(connack));
    let mut buf = BytesMut::new();
    encode(&packet, &mut buf).unwrap();
    assert_eq!(decode(&mut buf, 1024), Ok(Some(packet)));
}

#[test]
fn encoder_refuses_invalid_packets() {
    let topic = TopicName::parse("t").unwrap();

    // CONNACK with a DISCONNECT-only reason code.
    assert!(matches!(
        encode_err(&Packet::ConnAck(Box::new(ConnAck::new(
            ReasonCode::SessionTakenOver
        )))),
        EncodeError::ReasonCodeNotAllowed { .. }
    ));

    // PUBLISH QoS 0 with DUP.
    let mut dup = Publish::new(topic.clone(), Bytes::new());
    dup.dup = true;
    assert_eq!(
        encode_err(&Packet::Publish(dup)),
        EncodeError::Invalid("PUBLISH QoS 0 must not set DUP")
    );

    // PUBLISH without topic and without alias.
    let mut no_topic = Publish::new(topic, Bytes::new());
    no_topic.topic = None;
    assert_eq!(
        encode_err(&Packet::Publish(no_topic)),
        EncodeError::Invalid("PUBLISH with an empty topic needs a Topic Alias")
    );

    // UNSUBSCRIBE without filters.
    let empty = Unsubscribe {
        packet_id: pid(1),
        user_properties: vec![],
        filters: vec![],
    };
    assert_eq!(
        encode_err(&Packet::Unsubscribe(empty)),
        EncodeError::Invalid("UNSUBSCRIBE needs at least one topic filter")
    );

    // DISCONNECT with a CONNACK-only reason code.
    assert!(matches!(
        encode_err(&Packet::Disconnect(Disconnect::new(
            ReasonCode::BadUserNameOrPassword
        ))),
        EncodeError::ReasonCodeNotAllowed { .. }
    ));

    // A string field longer than 65,535 bytes.
    let huge = Connect::new("x".repeat(70_000), 0);
    assert_eq!(
        encode_err(&Packet::Connect(Box::new(huge))),
        EncodeError::FieldTooLong(70_000)
    );
}

/// `Packet::packet_type()` must agree with the type nibble the encoder writes,
/// for all 15 packet types.
#[test]
fn packet_type_matches_wire_type_for_every_packet() {
    let topic = TopicName::parse("t").unwrap();
    let filter = TopicFilter::parse("t/#").unwrap();
    let mut qos1 = Publish::new(topic.clone(), Bytes::new());
    qos1.qos = QoS::AtLeastOnce;
    qos1.packet_id = Some(pid(1));
    let packets = vec![
        Packet::Connect(Box::new(Connect::new("id", 60))),
        Packet::ConnAck(Box::new(ConnAck::new(ReasonCode::Success))),
        Packet::Publish(qos1),
        Packet::PubAck(PublishAck::new(pid(1))),
        Packet::PubRec(PublishAck::new(pid(1))),
        Packet::PubRel(PublishAck::new(pid(1))),
        Packet::PubComp(PublishAck::new(pid(1))),
        Packet::Subscribe(Subscribe {
            packet_id: pid(2),
            properties: SubscribeProperties::default(),
            subscriptions: vec![Subscription {
                filter: filter.clone(),
                options: SubscriptionOptions::default(),
            }],
        }),
        Packet::SubAck(SubscribeAck::new(pid(2), vec![ReasonCode::Success])),
        Packet::Unsubscribe(Unsubscribe {
            packet_id: pid(3),
            user_properties: vec![],
            filters: vec![filter],
        }),
        Packet::UnsubAck(SubscribeAck::new(pid(3), vec![ReasonCode::Success])),
        Packet::PingReq,
        Packet::PingResp,
        Packet::Disconnect(Disconnect::new(ReasonCode::Success)),
        Packet::Auth(Auth {
            reason_code: ReasonCode::Success,
            properties: AuthProperties::default(),
        }),
    ];
    assert_eq!(packets.len(), 15, "one of each packet type");
    for packet in packets {
        let mut buf = BytesMut::new();
        encode(&packet, &mut buf).unwrap();
        assert_eq!(buf[0] >> 4, packet.packet_type() as u8, "{packet:?}");
        assert_eq!(decode(&mut buf, 1024), Ok(Some(packet)));
    }
}

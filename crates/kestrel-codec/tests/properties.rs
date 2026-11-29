//! Properties of the public `decode` API on arbitrary input.

use bytes::Bytes;
use bytes::BytesMut;
use kestrel_codec::{
    ConnAck, ConnAckProperties, Connect, ConnectProperties, DecodeError, Disconnect,
    DisconnectProperties, Packet, Password, QoS, ReasonCode, Will, WillProperties, decode, encode,
};
use kestrel_topic::TopicName;
use proptest::prelude::*;

/// Decodes everything in `buf`, stopping at the first error or "need more".
fn decode_all(buf: &mut BytesMut) -> (Vec<Packet>, Option<DecodeError>) {
    let mut packets = Vec::new();
    loop {
        match decode(buf, 1024) {
            Ok(Some(packet)) => packets.push(packet),
            Ok(None) => return (packets, None),
            Err(err) => return (packets, Some(err)),
        }
    }
}

/// A proptest "strategy" describes how to generate random values.
/// This one builds random DISCONNECT packets: any reason code from a list,
/// any mix of optional properties, 0-3 user properties.
fn disconnect() -> impl Strategy<Value = Disconnect> {
    let reason = prop::sample::select(vec![
        ReasonCode::Success,
        ReasonCode::DisconnectWithWillMessage,
        ReasonCode::ServerShuttingDown,
        ReasonCode::KeepAliveTimeout,
        ReasonCode::SessionTakenOver,
    ]);
    let text = "[^\u{0}]{0,20}"; // any string without U+0000
    (
        reason,
        any::<Option<u32>>(),
        prop::option::of(text),
        prop::option::of(text),
        prop::collection::vec((text, text), 0..4),
    )
        .prop_map(
            |(reason_code, expiry, reason_string, server_ref, user)| Disconnect {
                reason_code,
                properties: DisconnectProperties {
                    session_expiry_interval: expiry,
                    reason_string,
                    server_reference: server_ref,
                    user_properties: user,
                },
            },
        )
}

// --- Small building blocks, combined into packet strategies below ----------

fn text() -> impl Strategy<Value = String> {
    "[^\u{0}]{0,16}" // any string without U+0000
}

fn bytes() -> impl Strategy<Value = Bytes> {
    prop::collection::vec(any::<u8>(), 0..16).prop_map(Bytes::from)
}

fn user_props() -> impl Strategy<Value = Vec<(String, String)>> {
    prop::collection::vec((text(), text()), 0..3)
}

fn topic() -> impl Strategy<Value = TopicName> {
    "[a-z0-9]{1,6}(/[a-z0-9]{0,6}){0,3}"
        // `.ok()` turns Result into Option; None values are skipped.
        .prop_filter_map("valid topic name", |s| TopicName::parse(&s).ok())
}

fn qos() -> impl Strategy<Value = QoS> {
    prop::sample::select(vec![QoS::AtMostOnce, QoS::AtLeastOnce, QoS::ExactlyOnce])
}

fn will() -> impl Strategy<Value = Will> {
    let props = (
        any::<Option<u32>>(),
        any::<Option<bool>>(),
        any::<Option<u32>>(),
        prop::option::of(text()),
        prop::option::of(topic()),
        prop::option::of(bytes()),
        user_props(),
    )
        .prop_map(
            |(delay, utf8, expiry, content, resp, corr, user)| WillProperties {
                will_delay_interval: delay,
                payload_format_indicator: utf8,
                message_expiry_interval: expiry,
                content_type: content,
                response_topic: resp,
                correlation_data: corr,
                user_properties: user,
            },
        );
    (topic(), bytes(), qos(), any::<bool>(), props).prop_map(
        |(topic, payload, qos, retain, properties)| Will {
            topic,
            payload,
            qos,
            retain,
            properties,
        },
    )
}

fn connect() -> impl Strategy<Value = Connect> {
    let props = (
        any::<Option<u32>>(),
        prop::option::of(1..=u16::MAX), // Receive Maximum: 0 is invalid
        prop::option::of(1..=u32::MAX), // Maximum Packet Size: 0 is invalid
        any::<Option<u16>>(),
        any::<Option<bool>>(),
        any::<Option<bool>>(),
        // Auth data only together with a method (else it's a protocol error).
        prop::option::of((text(), prop::option::of(bytes()))),
        user_props(),
    )
        .prop_map(|(expiry, recv, max, alias, rri, rpi, auth, user)| {
            let (method, data) = match auth {
                Some((m, d)) => (Some(m), d),
                None => (None, None),
            };
            ConnectProperties {
                session_expiry_interval: expiry,
                receive_maximum: recv,
                maximum_packet_size: max,
                topic_alias_maximum: alias,
                request_response_information: rri,
                request_problem_information: rpi,
                authentication_method: method,
                authentication_data: data,
                user_properties: user,
            }
        });
    (
        text(),
        any::<u16>(),
        any::<bool>(),
        prop::option::of(will()),
        prop::option::of(text()),
        prop::option::of(bytes().prop_map(Password::new)),
        props,
    )
        .prop_map(
            |(client_id, keep_alive, clean_start, will, username, password, properties)| Connect {
                client_id,
                keep_alive,
                clean_start,
                will,
                username,
                password,
                properties,
            },
        )
}

fn connack() -> impl Strategy<Value = ConnAck> {
    let props = (
        any::<Option<u32>>(),
        prop::option::of(1..=u16::MAX),
        prop::option::of(prop::sample::select(vec![
            QoS::AtMostOnce,
            QoS::AtLeastOnce,
        ])),
        any::<Option<bool>>(),
        prop::option::of(1..=u32::MAX),
        prop::option::of(text()),
        any::<Option<u16>>(),
        prop::option::of(text()),
        user_props(),
        (
            any::<Option<bool>>(),
            any::<Option<bool>>(),
            any::<Option<bool>>(),
        ),
        (
            any::<Option<u16>>(),
            prop::option::of(text()),
            prop::option::of(text()),
        ),
    )
        .prop_map(
            |(
                expiry,
                recv,
                max_qos,
                retain,
                max_size,
                assigned,
                alias,
                reason,
                user,
                avail,
                more,
            )| {
                let (wildcard, sub_ids, shared) = avail;
                let (keep_alive, resp_info, server_ref) = more;
                ConnAckProperties {
                    session_expiry_interval: expiry,
                    receive_maximum: recv,
                    maximum_qos: max_qos,
                    retain_available: retain,
                    maximum_packet_size: max_size,
                    assigned_client_identifier: assigned,
                    topic_alias_maximum: alias,
                    reason_string: reason,
                    user_properties: user,
                    wildcard_subscription_available: wildcard,
                    subscription_identifiers_available: sub_ids,
                    shared_subscription_available: shared,
                    server_keep_alive: keep_alive,
                    response_information: resp_info,
                    server_reference: server_ref,
                    authentication_method: None,
                    authentication_data: None,
                }
            },
        );
    let reason = prop::sample::select(vec![
        ReasonCode::Success,
        ReasonCode::NotAuthorized,
        ReasonCode::BadUserNameOrPassword,
        ReasonCode::ServerBusy,
    ]);
    (reason, any::<bool>(), props).prop_map(|(reason_code, session, properties)| ConnAck {
        // Session Present only allowed on success.
        session_present: session && !reason_code.is_error(),
        reason_code,
        properties,
    })
}

/// encode → decode must give back the same packet, consuming every byte.
fn assert_round_trip(packet: Packet) -> Result<(), TestCaseError> {
    let mut buf = BytesMut::new();
    // An encode error fails the test case with the error text.
    encode(&packet, &mut buf).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_assert_eq!(decode(&mut buf, u32::MAX), Ok(Some(packet)));
    prop_assert!(buf.is_empty());
    Ok(())
}

proptest! {
    #[test]
    fn connect_round_trip(c in connect()) {
        assert_round_trip(Packet::Connect(Box::new(c)))?;
    }

    #[test]
    fn connack_round_trip(c in connack()) {
        assert_round_trip(Packet::ConnAck(Box::new(c)))?;
    }

    /// decode(encode(p)) == p, for many random packets (roadmap step 8).
    #[test]
    fn disconnect_round_trip(d in disconnect()) {
        let packet = Packet::Disconnect(d);
        let mut buf = BytesMut::new();
        encode(&packet, &mut buf).unwrap();
        prop_assert_eq!(decode(&mut buf, u32::MAX), Ok(Some(packet)));
        prop_assert!(buf.is_empty());
    }

    /// Untrusted input must never crash the decoder: any byte sequence
    /// gives packets, "need more" or an error, never a panic.
    #[test]
    fn decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut buf = BytesMut::from(&bytes[..]);
        let _ = decode_all(&mut buf);
    }

    /// TCP may split the stream anywhere. Feeding it in random chunks must
    /// give the same packets as feeding it all at once.
    #[test]
    fn chunking_does_not_matter(
        bytes in prop::collection::vec(prop::sample::select(vec![0xC0u8, 0xD0, 0x00]), 0..64),
        chunk in 1usize..8,
    ) {
        let (expected, expected_err) = decode_all(&mut BytesMut::from(&bytes[..]));

        let mut buf = BytesMut::new();
        let mut packets = Vec::new();
        let mut err = None;
        for piece in bytes.chunks(chunk) {
            buf.extend_from_slice(piece);
            let (mut got, e) = decode_all(&mut buf);
            packets.append(&mut got);
            if e.is_some() {
                err = e;
                break;
            }
        }
        prop_assert_eq!(packets, expected);
        prop_assert_eq!(err, expected_err);
    }
}

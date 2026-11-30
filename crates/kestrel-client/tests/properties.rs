//! Property tests: the client must survive anything a server sends, and its
//! QoS 1/2 bookkeeping must stay consistent whatever order acks arrive in.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers; a panic is a test failure"
)]

use std::collections::BTreeSet;

use bytes::{Bytes, BytesMut};
use kestrel_client::{Client, ClientOptions, Event, OutgoingMessage, QoS, ReasonCode, TopicName};
use kestrel_codec::{ConnAck, Packet, PublishAck, encode};
use proptest::prelude::*;

fn wire(packet: &Packet) -> Vec<u8> {
    let mut buf = BytesMut::new();
    encode(packet, &mut buf).unwrap();
    buf.to_vec()
}

fn connected() -> Client {
    let mut client = Client::new(ClientOptions::new("p"));
    client.connect(0).unwrap();
    client
        .handle_bytes(
            &wire(&Packet::ConnAck(Box::new(ConnAck::new(
                ReasonCode::Success,
            )))),
            1,
        )
        .unwrap();
    while client.poll_transmit().is_some() {}
    while client.poll_event().is_some() {}
    client
}

proptest! {
    /// Arbitrary bytes from a "server", in arbitrary chunks, never panic.
    #[test]
    fn any_server_bytes_never_panic(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 0..16),
        connected_first in any::<bool>(),
    ) {
        let mut client = if connected_first {
            connected()
        } else {
            let mut c = Client::new(ClientOptions::new("p"));
            c.connect(0).unwrap();
            c
        };
        for (t, chunk) in (2u64..).zip(&chunks) {
            let take = chunk.len().min(client.receive_capacity());
            let _ = client.handle_bytes(&chunk[..take], t);
            while client.poll_transmit().is_some() {}
            while client.poll_event().is_some() {}
            let _ = client.handle_timeout(t);
        }
    }

    /// Publish QoS 1/2 messages, then feed acks (including duplicates and
    /// unknown ids) in random order: every message completes at most once,
    /// and all complete once every proper ack has arrived.
    #[test]
    fn acks_in_any_order(
        qos2 in prop::collection::vec(any::<bool>(), 1..12),
        order in prop::collection::vec(any::<prop::sample::Index>(), 0..80),
    ) {
        let mut client = connected();
        let mut ids = Vec::new();
        for two in &qos2 {
            let mut m = OutgoingMessage::new(TopicName::parse("t").unwrap(), Bytes::new());
            m.qos = if *two { QoS::ExactlyOnce } else { QoS::AtLeastOnce };
            let id = client.publish(m, 2).unwrap().unwrap();
            ids.push((id, *two));
        }
        // Candidate acks: PUBACK / PUBREC / PUBCOMP for every id (valid or not).
        let mut candidates = Vec::new();
        for (id, _) in &ids {
            candidates.push(Packet::PubAck(PublishAck::new(*id)));
            candidates.push(Packet::PubRec(PublishAck::new(*id)));
            candidates.push(Packet::PubComp(PublishAck::new(*id)));
        }
        let mut done = BTreeSet::new();
        let feed = |client: &mut Client, packet: &Packet, done: &mut BTreeSet<u16>| {
            client.handle_bytes(&wire(packet), 3).unwrap();
            while client.poll_transmit().is_some() {}
            while let Some(event) = client.poll_event() {
                if let Event::Published { packet_id, .. } = event {
                    prop_assert!(done.insert(packet_id.get()), "completed twice");
                }
            }
            Ok(())
        };
        for index in &order {
            feed(&mut client, index.get(&candidates), &mut done)?;
        }
        // Now the proper sequence for each: everything must end up done.
        for (id, two) in &ids {
            if *two {
                feed(&mut client, &Packet::PubRec(PublishAck::new(*id)), &mut done)?;
                feed(&mut client, &Packet::PubComp(PublishAck::new(*id)), &mut done)?;
            } else {
                feed(&mut client, &Packet::PubAck(PublishAck::new(*id)), &mut done)?;
            }
        }
        prop_assert_eq!(done.len(), ids.len());
    }
}

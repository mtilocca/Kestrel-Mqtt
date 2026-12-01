//! Outbound QoS 1 / QoS 2: the messages we send *to* the client and their
//! acknowledgements (spec 4.3, 4.4). Plain synchronous code, like `Session`:
//! packets and deliveries in, packets out; no sockets, no timers.
//!
//! # The handshake as an enum
//!
//! ```text
//!   QoS 1:  PUBLISH ──► AwaitPubAck ──PUBACK──► done
//!   QoS 2:  PUBLISH ──► AwaitPubRec ──PUBREC──► (send PUBREL) AwaitPubComp ──PUBCOMP──► done
//! ```
//!
//! Each in-flight message is one [`InflightStage`] value (defined in
//! `kestrel-core`, because the router stores it while the client is offline).
//! A Rust `enum` makes the state machine explicit: a message waiting for
//! PUBCOMP *can't* still hold a payload (the variant has none), and every
//! `match` must handle every stage, so a forgotten case doesn't compile.
//!
//! # Flow control
//!
//! The client's Receive Maximum (from CONNECT) caps how many QoS 1/2
//! messages may be unacknowledged at once [MQTT-3.3.4-9]; we also apply our
//! own cap (`ConnectionConfig::max_outbound_inflight`), because every entry
//! keeps a message alive. While the window is full the connection stops taking
//! deliveries from its outbox; the router then sees a full outbox (ADR-021).
//!
//! The window is also capped in **bytes** (ADR-041, audit finding C2): every
//! entry still holding a message counts its size against a per-connection
//! limit and, when the broker sets one, a broker-wide budget. Without that,
//! many clients that never acknowledge held window × 256 KiB each, counted
//! nowhere. A delivery that doesn't fit waits (the connection parks it).
//!
//! # Packet identifiers
//!
//! 1..=65535, never one still in use [MQTT-2.2.1-3]. The next id is chosen
//! round-robin from the last one, skipping ids in flight; the in-flight table
//! is a `BTreeMap` keyed by id (ordered, no hashing, and lookups are
//! O(log n) in the window size).

use std::collections::BTreeMap;

use kestrel_codec::{PacketId, PublishAck, QoS, ReasonCode};
use kestrel_core::{Delivery, Inflight, InflightStage};
use tokio::sync::OwnedSemaphorePermit;

use crate::budget::ReadBudget;

/// The bytes one in-flight entry holds, and its share of the broker-wide
/// budget (given back when dropped).
#[derive(Debug, Default)]
struct Held {
    bytes: usize,
    _permit: Option<OwnedSemaphorePermit>,
}

/// One in-flight entry: send sequence number, stage, bytes held.
type Entry = (u64, InflightStage, Held);

/// Not enough room in the in-flight byte limits for this delivery now.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NoRoom;

/// The outbound in-flight window of one connection.
#[derive(Debug)]
pub(crate) struct Outflight {
    /// Most unacknowledged QoS 1/2 messages at once.
    window: usize,
    /// In flight, by packet id. The `u64` is a send sequence number, so the
    /// state handed back to the router keeps the original send order (ids
    /// wrap around, so their order alone isn't the send order).
    entries: BTreeMap<PacketId, Entry>,
    /// Bytes held by entries (messages not yet acknowledged / released).
    bytes: usize,
    /// Most bytes held at once (one entry always fits).
    max_bytes: usize,
    /// Broker-wide in-flight budget, if any.
    budget: Option<ReadBudget>,
    /// Next sequence number.
    seq: u64,
    /// The last packet id handed out.
    last_id: u16,
}

/// What to do after an acknowledgement from the client.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AckOutcome {
    /// Nothing to send.
    Done,
    /// Send this PUBREL.
    PubRel(PublishAck),
}

impl Outflight {
    /// An empty window of `window` messages (at least 1).
    pub(crate) fn new(window: usize) -> Self {
        Self {
            window: window.max(1),
            entries: BTreeMap::new(),
            bytes: 0,
            max_bytes: usize::MAX,
            budget: None,
            seq: 0,
            last_id: 0,
        }
    }

    /// Adds the byte limits: `max_bytes` for this connection, `budget` shared
    /// by all connections.
    pub(crate) fn with_byte_limits(mut self, max_bytes: usize, budget: Option<ReadBudget>) -> Self {
        self.max_bytes = max_bytes;
        self.budget = budget;
        self
    }

    /// Reserves room for `size` bytes, or `None` if neither limit allows it.
    fn hold(&self, size: usize) -> Option<Held> {
        if !self.entries.is_empty() && self.bytes.saturating_add(size) > self.max_bytes {
            return None;
        }
        let permit = match &self.budget {
            Some(budget) => Some(budget.try_reserve(size)?),
            None => None,
        };
        Some(Held {
            bytes: size,
            _permit: permit,
        })
    }

    /// Removes an entry and gives back what it held.
    fn remove(&mut self, id: PacketId) {
        if let Some((_, _, held)) = self.entries.remove(&id) {
            self.bytes = self.bytes.saturating_sub(held.bytes);
        }
    }

    /// Bytes held by in-flight messages.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Room for one more QoS 1/2 message?
    pub(crate) fn has_room(&self) -> bool {
        self.entries.len() < self.window
    }

    /// Messages in flight.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The window: most unacknowledged QoS 1/2 messages at once.
    pub(crate) fn window(&self) -> usize {
        self.window
    }

    /// Is this packet id still in flight?
    pub(crate) fn contains(&self, id: PacketId) -> bool {
        self.entries.contains_key(&id)
    }

    /// Restores the state saved when the session's previous connection
    /// ended, and returns what must be re-sent first, in the original order
    /// (spec 4.4): the PUBLISH again with DUP = 1 and the *same* packet id
    /// for messages still waiting for PUBACK / PUBREC, a PUBREL for those
    /// waiting for PUBCOMP. Resumed entries may exceed the window (the old
    /// connection's client may have announced a bigger one); new messages
    /// then wait until enough are acknowledged.
    pub(crate) fn resume(&mut self, saved: Vec<Inflight>) -> Vec<Resend> {
        let mut resend = Vec::with_capacity(saved.len());
        for Inflight { packet_id, stage } in saved {
            self.seq += 1;
            resend.push(match &stage {
                InflightStage::AwaitPubAck(delivery) | InflightStage::AwaitPubRec(delivery) => {
                    Resend::Publish {
                        delivery: delivery.clone(),
                        packet_id,
                    }
                }
                InflightStage::AwaitPubComp => Resend::PubRel(packet_id),
            });
            self.last_id = packet_id.get();
            // Counted like any entry. Over the limits it is kept anyway (it
            // must be re-sent), uncharged to the shared budget.
            let held = match &stage {
                InflightStage::AwaitPubAck(d) | InflightStage::AwaitPubRec(d) => {
                    let size = d.message.size();
                    let permit = self.budget.as_ref().and_then(|b| b.try_reserve(size));
                    Held {
                        bytes: size,
                        _permit: permit,
                    }
                }
                InflightStage::AwaitPubComp => Held::default(),
            };
            self.bytes = self.bytes.saturating_add(held.bytes);
            self.entries.insert(packet_id, (self.seq, stage, held));
        }
        resend
    }

    /// Starts tracking a QoS 1/2 delivery and returns its packet id, or
    /// `Ok(None)` for QoS 0 (nothing to track). `Err(NoRoom)`: the window
    /// is full or over the byte limits; nothing was started.
    pub(crate) fn start(&mut self, delivery: &Delivery) -> Result<Option<PacketId>, NoRoom> {
        let stage = match delivery.qos {
            QoS::AtMostOnce => return Ok(None),
            QoS::AtLeastOnce => InflightStage::AwaitPubAck(delivery.clone()),
            QoS::ExactlyOnce => InflightStage::AwaitPubRec(delivery.clone()),
        };
        if !self.has_room() {
            return Err(NoRoom);
        }
        let held = self.hold(delivery.message.size()).ok_or(NoRoom)?;
        let Some(id) = self.next_id() else {
            return Err(NoRoom);
        };
        self.seq += 1;
        self.bytes = self.bytes.saturating_add(held.bytes);
        self.entries.insert(id, (self.seq, stage, held));
        Ok(Some(id))
    }

    /// The next free packet id after the last one, wrapping 65535 → 1.
    /// `None` only if all 65,535 are in use, which the window prevents.
    fn next_id(&mut self) -> Option<PacketId> {
        let mut candidate = self.last_id;
        for _ in 0..u16::MAX {
            candidate = candidate.checked_add(1).unwrap_or(1);
            let id = PacketId::new(candidate)?;
            if !self.entries.contains_key(&id) {
                self.last_id = candidate;
                return Some(id);
            }
        }
        None
    }

    /// PUBACK from the client (QoS 1 done). An id we don't know, or one not
    /// waiting for PUBACK, is ignored: the client may be acknowledging a
    /// message from before a reconnect that we no longer track.
    pub(crate) fn on_puback(&mut self, id: PacketId) {
        if matches!(
            self.entries.get(&id),
            Some((_, InflightStage::AwaitPubAck(_), _))
        ) {
            self.remove(id);
        }
    }

    /// PUBREC from the client (QoS 2, step 1).
    ///
    /// * Success: the message is stored by the client. We drop our copy and
    ///   answer PUBREL; the id stays in use until PUBCOMP.
    /// * A reason code ≥ 0x80: the client refused the message. The flow ends
    ///   here, no PUBREL [MQTT-4.3.3-4 / spec 4.3.3].
    /// * A duplicate PUBREC (we already sent PUBREL): send PUBREL again.
    /// * Unknown id: answer PUBREL "Packet Identifier not found" (spec 3.6.2.1).
    pub(crate) fn on_pubrec(&mut self, id: PacketId, reason: ReasonCode) -> AckOutcome {
        match self.entries.get_mut(&id) {
            Some((_, stage @ InflightStage::AwaitPubRec(_), held)) => {
                if reason.is_error() {
                    self.remove(id);
                    return AckOutcome::Done;
                }
                *stage = InflightStage::AwaitPubComp; // the message is released here
                let released = core::mem::take(held);
                self.bytes = self.bytes.saturating_sub(released.bytes);
                AckOutcome::PubRel(PublishAck::new(id))
            }
            Some((_, InflightStage::AwaitPubComp, _)) => AckOutcome::PubRel(PublishAck::new(id)),
            Some((_, InflightStage::AwaitPubAck(_), _)) | None => {
                let mut pubrel = PublishAck::new(id);
                pubrel.reason_code = ReasonCode::PacketIdentifierNotFound;
                AckOutcome::PubRel(pubrel)
            }
        }
    }

    /// PUBCOMP from the client (QoS 2 done). Unknown ids are ignored.
    pub(crate) fn on_pubcomp(&mut self, id: PacketId) {
        if matches!(
            self.entries.get(&id),
            Some((_, InflightStage::AwaitPubComp, _))
        ) {
            self.remove(id);
        }
    }

    /// Stops tracking `id` whatever its stage (a delivery never sent because
    /// it exceeded the client's Maximum Packet Size counts as delivered).
    pub(crate) fn forget(&mut self, id: PacketId) {
        self.remove(id);
    }

    /// The state to hand back to the router when the connection ends, in
    /// the order the messages were sent.
    pub(crate) fn into_state(self) -> Vec<Inflight> {
        let mut entries: Vec<_> = self.entries.into_iter().collect();
        entries.sort_by_key(|(_, (seq, _, _))| *seq);
        entries
            .into_iter()
            .map(|(packet_id, (_, stage, _))| Inflight { packet_id, stage })
            .collect()
    }
}

/// Something to re-send after a session resumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resend {
    /// The PUBLISH again, with DUP = 1 and this packet id.
    Publish {
        delivery: Delivery,
        packet_id: PacketId,
    },
    /// A PUBREL for this packet id (the message was already released).
    PubRel(PacketId),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use bytes::Bytes;
    use kestrel_core::{Message, MessageProperties};
    use kestrel_topic::TopicName;

    fn delivery(qos: QoS) -> Delivery {
        Delivery {
            message: Arc::new(Message {
                topic: TopicName::parse("t").unwrap(),
                payload: Bytes::from_static(b"x"),
                qos,
                retain: false,
                properties: MessageProperties::default(),
                origin: None,
                published_at: tokio::time::Instant::now(),
            }),
            qos,
            retain: false,
            subscription_identifiers: vec![],
        }
    }

    fn pid(n: u16) -> PacketId {
        PacketId::new(n).unwrap()
    }

    #[test]
    fn qos0_is_not_tracked() {
        let mut out = Outflight::new(2);
        assert_eq!(out.start(&delivery(QoS::AtMostOnce)), Ok(None));
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn qos1_flow_and_window() {
        let mut out = Outflight::new(2);
        let a = out.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap();
        let b = out.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap();
        assert_ne!(a, b);
        assert!(!out.has_room(), "window of 2 is full");
        out.on_puback(a);
        assert!(out.has_room());
        out.on_puback(a); // duplicate: ignored
        out.on_puback(pid(999)); // unknown: ignored
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn qos2_flow() {
        let mut out = Outflight::new(4);
        let id = out.start(&delivery(QoS::ExactlyOnce)).unwrap().unwrap();
        // PUBCOMP before PUBREC: out of order, ignored.
        out.on_pubcomp(id);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out.on_pubrec(id, ReasonCode::Success),
            AckOutcome::PubRel(PublishAck::new(id))
        );
        // Duplicate PUBREC: PUBREL again.
        assert_eq!(
            out.on_pubrec(id, ReasonCode::Success),
            AckOutcome::PubRel(PublishAck::new(id))
        );
        // The id stays in use until PUBCOMP.
        assert_eq!(out.len(), 1);
        out.on_pubcomp(id);
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn pubrec_with_error_ends_the_flow() {
        let mut out = Outflight::new(4);
        let id = out.start(&delivery(QoS::ExactlyOnce)).unwrap().unwrap();
        assert_eq!(
            out.on_pubrec(id, ReasonCode::QuotaExceeded),
            AckOutcome::Done
        );
        assert_eq!(out.len(), 0);
    }

    #[test]
    fn unknown_pubrec_gets_pubrel_not_found() {
        let mut out = Outflight::new(4);
        let AckOutcome::PubRel(pubrel) = out.on_pubrec(pid(5), ReasonCode::Success) else {
            panic!("expected PUBREL");
        };
        assert_eq!(pubrel.reason_code, ReasonCode::PacketIdentifierNotFound);
    }

    #[test]
    fn packet_ids_wrap_and_skip_ids_in_use() {
        let mut out = Outflight::new(10);
        out.last_id = 65_534;
        let a = out.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap();
        assert_eq!(a.get(), 65_535);
        let b = out.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap();
        assert_eq!(b.get(), 1, "wraps to 1, never 0");
        // 2 is in use: the allocator skips it.
        out.entries
            .insert(pid(2), (0, InflightStage::AwaitPubComp, Held::default()));
        let c = out.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap();
        assert_eq!(c.get(), 3);
    }

    #[test]
    fn state_round_trip_keeps_send_order_and_resends() {
        let mut out = Outflight::new(10);
        out.last_id = 65_534;
        let first = out.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap(); // 65535
        let second = out.start(&delivery(QoS::ExactlyOnce)).unwrap().unwrap(); // 1
        let third = out.start(&delivery(QoS::ExactlyOnce)).unwrap().unwrap(); // 2
        let _ = out.on_pubrec(third, ReasonCode::Success); // → AwaitPubComp
        let state = out.into_state();
        let ids: Vec<u16> = state.iter().map(|i| i.packet_id.get()).collect();
        assert_eq!(ids, [65_535, 1, 2], "send order, not id order");

        let mut resumed = Outflight::new(1);
        let resend = resumed.resume(state);
        assert_eq!(resend.len(), 3);
        assert!(matches!(&resend[0], Resend::Publish { packet_id, .. } if *packet_id == first));
        assert!(matches!(&resend[1], Resend::Publish { packet_id, .. } if *packet_id == second));
        assert_eq!(resend[2], Resend::PubRel(third));
        // Over the (new, smaller) window: no new messages until acks arrive,
        // and new ids never collide with resumed ones.
        assert!(!resumed.has_room());
        resumed.on_puback(first);
        resumed.on_pubcomp(third);
        let _ = resumed.on_pubrec(second, ReasonCode::Success);
        resumed.on_pubcomp(second);
        assert_eq!(resumed.len(), 0);
        let next = resumed.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap();
        assert_eq!(next.get(), 3);
    }

    #[test]
    fn byte_limits_park_and_release() {
        let size = delivery(QoS::AtLeastOnce).message.size();
        let budget = ReadBudget::new(size * 3);
        let mut out = Outflight::new(10).with_byte_limits(size * 2, Some(budget.clone()));
        let a = out.start(&delivery(QoS::AtLeastOnce)).unwrap().unwrap();
        let b = out.start(&delivery(QoS::ExactlyOnce)).unwrap().unwrap();
        assert_eq!(
            out.start(&delivery(QoS::AtLeastOnce)),
            Err(NoRoom),
            "per connection"
        );
        assert_eq!(out.bytes(), size * 2);
        assert_eq!(budget.available(), size);
        out.on_puback(a);
        assert_eq!(budget.available(), size * 2);
        // PUBREC releases the message (only the packet id stays).
        assert!(matches!(
            out.on_pubrec(b, ReasonCode::Success),
            AckOutcome::PubRel(_)
        ));
        assert_eq!(out.bytes(), 0);
        assert_eq!(budget.available(), size * 3);
        // The shared budget refuses even an empty window.
        let mut other = Outflight::new(10).with_byte_limits(usize::MAX, Some(ReadBudget::new(1)));
        assert_eq!(other.start(&delivery(QoS::AtLeastOnce)), Err(NoRoom));
    }
}

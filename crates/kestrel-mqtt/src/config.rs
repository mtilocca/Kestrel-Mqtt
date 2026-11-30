//! Per-connection limits and timeouts (defaults from docs/01-architecture.md §6).

use core::num::{NonZeroU16, NonZeroU32};
use core::time::Duration;

use crate::budget::ReadBudget;

// Compile-time constants: `NonZeroU32::new` returns an Option, and in a
// `const` an impossible `None` would stop the *build*, never the broker.
const DEFAULT_MAX_PACKET_SIZE: NonZeroU32 = match NonZeroU32::new(256 * 1024) {
    Some(n) => n,
    None => panic!("not zero"),
};
const DEFAULT_SMALL_PACKET_LIMIT: NonZeroU32 = match NonZeroU32::new(16 * 1024) {
    Some(n) => n,
    None => panic!("not zero"),
};
const DEFAULT_RECEIVE_MAXIMUM: NonZeroU16 = match NonZeroU16::new(32) {
    Some(n) => n,
    None => panic!("not zero"),
};
const DEFAULT_MAX_KEEP_ALIVE: NonZeroU16 = match NonZeroU16::new(600) {
    Some(n) => n,
    None => panic!("not zero"),
};

/// Settings every connection task uses.
///
/// `NonZero*` types make invalid settings unrepresentable: MQTT forbids a
/// Receive Maximum or Maximum Packet Size of 0, so the type can't hold 0.
#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    /// Close a TCP connection that hasn't sent a complete CONNECT by then.
    pub connect_timeout: Duration,
    /// Largest packet we accept once connected, header included (sent to
    /// clients in CONNACK as Maximum Packet Size).
    pub max_packet_size: NonZeroU32,
    /// Two jobs (ADR-020):
    /// 1. the largest packet accepted *before* CONNACK. An unauthenticated
    ///    socket may only make us buffer this much. 16 KiB fits any realistic
    ///    CONNECT (client id, credentials, and a will message of up to ~15 KiB);
    ///    raise it if your devices send bigger will payloads;
    /// 2. once connected, packets above it are "large" and must reserve their
    ///    size from the broker-wide buffer budget while they arrive.
    pub small_packet_limit: NonZeroU32,
    /// How many unacknowledged QoS 1 and QoS 2 messages a client may have in
    /// flight with us (sent in CONNACK as Receive Maximum). We acknowledge
    /// QoS 1 at once, so in practice only QoS 2 messages awaiting PUBREL count.
    pub receive_maximum: NonZeroU16,
    /// Upper bound for the client's keep-alive, in seconds. A client asking
    /// for more, or for 0 (= no keep-alive), is told to use this value via the
    /// Server Keep Alive property. Default 600 s: a vanished client (power
    /// cut, half-open TCP) frees its slot within 15 minutes, at the cost of
    /// clients pinging at least every 10 minutes. `None` = no limit.
    pub max_keep_alive: Option<NonZeroU16>,
    /// Longest Client Identifier accepted (bytes); longer ones get CONNACK
    /// 0x85 Client Identifier not valid. MQTT requires servers to accept 1–23
    /// characters; 256 leaves plenty of room for UUIDs and serial numbers.
    pub max_client_id_len: usize,
    /// Most User Properties in one packet (for CONNECT: its own plus the
    /// Will's). Each decodes to two heap strings, so a 16 KiB CONNECT of
    /// one-letter pairs costs ~190 KB of memory: 13 × its size. 32 is far more
    /// than applications use; more gets 0x95 Packet too large (ADR-020).
    pub max_user_properties: usize,
    /// Most topic filters in one SUBSCRIBE / UNSUBSCRIBE (more → 0x95). Bounds
    /// the reply (one reason code per filter) and the decoded list. 32 per
    /// packet is plenty (clients typically send 1–10); a client needing more
    /// subscriptions sends several packets. The per-client total (docs/01 §6:
    /// 100) is Phase 3.
    pub max_topic_filters: usize,
    /// Longest topic name or filter, in bytes (docs/01 §6: 1 KiB). MQTT allows
    /// 65,535, but the router *stores* filters (and retained topics) level by
    /// level, so length and depth are memory (ADR-028). Longer: SUBACK /
    /// UNSUBACK 0x8F for a filter, DISCONNECT 0x90 for a PUBLISH topic,
    /// CONNACK 0x90 for a Will topic.
    pub max_topic_len: usize,
    /// Most levels in a topic name or filter (docs/01 §6: 16), counted after
    /// the `$share/{group}/` prefix. Same refusals as `max_topic_len`.
    pub max_topic_levels: usize,
    /// A large packet (over `small_packet_limit`) must arrive completely
    /// within this time, or the client gets DISCONNECT 0x97. Without it, a few
    /// clients sending large packets *almost* completely could hold the whole
    /// shared budget for up to 1.5 × keep-alive and lock every other client
    /// out of large messages. 30 s allows a 256 KiB packet at ~9 KB/s.
    pub large_packet_timeout: Duration,
    /// Give up on a client that doesn't read what we send for this long.
    /// Without it, a client that never reads would block its task forever.
    pub write_timeout: Duration,
    /// Shared budget for *large outgoing* deliveries while they are written
    /// (ADR-029). A delivery over `small_packet_limit` reserves its size here
    /// until the client has read it; when the budget is full it is discarded
    /// (QoS 0). It is **separate** from the inbound large-packet budget on
    /// purpose: slow subscribers holding outbound bytes must never get an
    /// honest publisher refused with `0x97` (Phase 3 re-review N1). `None`
    /// (the default, used by tests) means no limit; the broker sets one.
    pub write_budget: Option<ReadBudget>,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            max_packet_size: DEFAULT_MAX_PACKET_SIZE,
            small_packet_limit: DEFAULT_SMALL_PACKET_LIMIT,
            receive_maximum: DEFAULT_RECEIVE_MAXIMUM,
            max_keep_alive: Some(DEFAULT_MAX_KEEP_ALIVE),
            max_client_id_len: 256,
            max_user_properties: 32,
            max_topic_filters: 32,
            max_topic_len: 1024,
            max_topic_levels: 16,
            large_packet_timeout: Duration::from_secs(30),
            write_budget: None,
            write_timeout: Duration::from_secs(10),
        }
    }
}

//! The router: who is subscribed to what, and fan-out of published messages.
//!
//! ```text
//!   connection task ──RouterHandle──► router task ──Outbox──► connection task
//!   (kestrel-mqtt)     (bounded mpsc)  (this crate)  (bounded)  (subscriber)
//! ```
//!
//! **One router task owns all routing state** (subscriptions, retained
//! messages, pending wills, which client is connected where). Connections
//! never touch that state; they send commands through a [`RouterHandle`] and
//! receive deliveries through their [`OutboxReceiver`]. One owner, no locks:
//! the actor pattern from docs/01-architecture.md §4.
//!
//! **The router never waits for a connection.** It pushes into each
//! subscriber's outbox with a non-blocking `try_send`; when an outbox is full,
//! the (QoS 0) message is dropped and counted. A slow subscriber can only hurt
//! itself, never the router or other subscribers.
//!
//! # Phase 3 contract
//!
//! The public types in [`types`], [`outbox`] and [`router`] are the interface
//! between the router (Writer A) and the connection side in `kestrel-mqtt`
//! (Writer B); see docs/10-phase-3-plan.md §3. Their *signatures* only change
//! by agreement. The bodies in this skeleton are a working "null router"
//! (everyone is granted QoS 0, nothing is ever delivered) so the connection
//! side can be built and tested before the real router exists.
//!
//! This crate reuses a few plain MQTT enums from `kestrel-codec` (`QoS`,
//! `RetainHandling`, `SubscriptionOptions`). Phase 10 (multi-protocol) will
//! replace them with protocol-neutral types.

pub mod outbox;
pub mod router;
pub mod types;

pub use outbox::{Full, OutboxLimits, OutboxReceiver};
pub use router::{RouterClosed, RouterConfig, RouterHandle, spawn_router};
pub use types::{
    ClientId, ConnectionId, Delivery, DisconnectReason, Message, MessageProperties, Outbound,
    SubscribeOutcome, SubscriptionRequest, Will,
};

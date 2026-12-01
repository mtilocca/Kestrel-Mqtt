//! The router: who is subscribed to what, and fan-out of published messages.
//!
//! ```text
//!   connection task ──RouterHandle──► router task ──Outbox──► connection task
//!   (kestrel-session)     (bounded mpsc)  (this crate)  (bounded)  (subscriber)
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
//! between the router and the connection side in `kestrel-session`; see
//! docs/10-phase-3-plan.md §3. Their *signatures* only change by agreement.
//!
//! # Inside
//!
//! * `state` holds `RouterState`: every routing rule as synchronous code,
//!   tested without tasks or sockets;
//! * [`session`] is the session store (ADR-031): subscriptions, QoS 1/2
//!   state and queued messages of each client id, behind a trait;
//! * [`retained`] is the retained-message store, behind a trait (Phase 9 adds
//!   a disk-backed one);
//! * [`outbox`] has the bounded queues and the broker-wide byte budget
//!   (ADR-021);
//! * [`router`] has the async task and the handle;
//! * [`stats`] has the counters.
//!
//! This crate reuses a few plain MQTT enums from `kestrel-codec` (`QoS`,
//! `RetainHandling`, `SubscriptionOptions`). Phase 10 (multi-protocol) will
//! replace them with protocol-neutral types.

pub mod acl;
pub mod auth;
pub mod outbox;
pub mod retained;
pub mod router;
pub mod session;
mod state;
pub mod stats;
pub mod types;

pub use acl::{Acl, AclError, AclRules, Permission, Role, Rule, SharedAcl, UserRoles};
pub use auth::{Action, AllowAll, AuthMethod, Authorizer, Principal};
pub use outbox::{Full, OutboxLimits, OutboxReceiver};
pub use retained::{MemoryRetainedStore, RetainOutcome, RetainedStore};
pub use router::{
    ConnectError, RouterClosed, RouterConfig, RouterHandle, spawn_router,
    spawn_router_with_authorizer,
};
pub use session::{MemorySessionStore, SessionStore, StoredSession};
pub use stats::RouterStats;
pub use types::{
    ClientId, Connected, ConnectionId, ConnectionState, Delivery, DisconnectReason, Inflight,
    InflightStage, Message, MessageProperties, Outbound, SessionRequest, SubscribeOutcome,
    SubscriptionRequest, Will,
};

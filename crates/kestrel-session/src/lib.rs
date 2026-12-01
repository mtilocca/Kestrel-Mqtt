//! MQTT 5 over tokio: turns a byte stream into a connected MQTT client.
//!
//! This crate sits between the pure protocol crates and the broker:
//!
//! ```text
//!  kestrel-broker   accept loop, limits, logging setup      (async, std)
//!        │ spawns one task per TCP connection running ▼
//!  kestrel-session     handle_connection: CONNECT, keep-alive,  (async, std)
//!                   packet rules (Session), MqttCodec ──► RouterHandle (kestrel-core)
//!        │ uses ▼
//!  kestrel-codec    bytes ⇄ Packet                           (no_std, sans-I/O)
//!  kestrel-topic    topic names and filters                  (no_std)
//! ```
//!
//! SUBSCRIBE / UNSUBSCRIBE / PUBLISH go to the router (`kestrel-core`), and
//! its deliveries come back through the connection's outbox. Since Phase 4
//! they are sent at their real QoS: QoS 1/2 deliveries are tracked in an
//! in-flight window (`inflight`) until acknowledged, and that state survives a
//! reconnect through the router's session store. Wills are handed to the
//! router when the connection ends (see `connection` and `session`).

mod auth;
mod budget;
mod client_id;
mod codec;
mod config;
mod connection;
mod inflight;
mod session;

pub use auth::{AuthDecision, AuthFuture, AuthRequest, Authenticator, NoAuthentication, PeerInfo};
pub use budget::{HandshakeLimit, ReadBudget};
pub use codec::{MqttCodec, ReadError, WriteError};
pub use config::ConnectionConfig;
pub use connection::{Closed, for_log, handle_connection, handle_connection_with_peer};

//! MQTT 5 over tokio: turns a byte stream into a connected MQTT client.
//!
//! This crate sits between the pure protocol crates and the broker:
//!
//! ```text
//!  kestrel-broker   accept loop, limits, logging setup      (async, std)
//!        │ spawns one task per TCP connection running ▼
//!  kestrel-mqtt     handle_connection: CONNECT, keep-alive,  (async, std)
//!                   packet rules (Session), MqttCodec
//!        │ uses ▼
//!  kestrel-codec    bytes ⇄ Packet                           (no_std, sans-I/O)
//!  kestrel-topic    topic names and filters                  (no_std)
//! ```
//!
//! Phase 2 scope: connect, ping, keep-alive, protocol checks. Routing
//! messages between clients is Phase 3; until then SUBSCRIBE/PUBLISH get
//! honest stub answers (see the `session` module).

mod budget;
mod client_id;
mod codec;
mod config;
mod connection;
mod session;

pub use budget::ReadBudget;
pub use codec::{MqttCodec, ReadError, WriteError};
pub use config::ConnectionConfig;
pub use connection::{Closed, handle_connection};

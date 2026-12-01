//! MQTT 5 client: a `no_std` sans-I/O core plus an optional tokio adapter.
//!
//! Two layers, like the broker's codec and session (ADR-015, ADR-046, ADR-047):
//!
//! * [`Client`], the **core**: `no_std + alloc`, no socket, no clock. Bytes
//!   and the current time go in; bytes to send and [`Event`]s come out. The
//!   same code runs on Linux and in ESP32 / STM32 firmware; `make nostd`
//!   builds it for `thumbv7em-none-eabihf`.
//! * `AsyncClient` (feature **`tokio`**): drives the core over TCP for
//!   `kestrel pub` / `kestrel sub` and the tests.
//!
//! Cargo **features** turn optional code on: `default = []` keeps the crate
//! `no_std`; `tokio` pulls in tokio and `std`. Firmware simply doesn't
//! enable it, so none of that code is even compiled there.
//!
//! ```
//! use kestrel_client::{Client, ClientOptions, Event};
//!
//! let mut client = Client::new(ClientOptions::new("sensor-1"));
//! client.connect(0)?;                                   // now = 0 ms
//! let connect = client.poll_transmit().expect("CONNECT"); // send these bytes
//! assert_eq!(connect[0] >> 4, 1);                       // packet type 1 = CONNECT
//! // ...feed the server's reply: CONNACK Success, no properties.
//! client.handle_bytes(&[0x20, 0x03, 0x00, 0x00, 0x00], 5)?;
//! assert!(matches!(client.poll_event(), Some(Event::Connected(_))));
//! # Ok::<(), kestrel_client::ClientError>(())
//! ```

#![cfg_attr(not(any(test, feature = "std")), no_std)]

extern crate alloc;

mod client;
mod error;
mod event;
mod options;
#[cfg(feature = "tokio")]
mod tls;
#[cfg(feature = "tokio")]
mod tokio_adapter;

pub use client::{Client, OutgoingMessage};
pub use error::ClientError;
pub use event::{ConnectionInfo, Event, Message};
pub use options::{ClientOptions, LastWill};
#[cfg(feature = "tokio")]
pub use tls::{Transport, insecure_tls_config, tls_config};
#[cfg(feature = "tokio")]
pub use tokio_adapter::{AsyncClient, Messages};

// The types an application needs from the codec, re-exported so firmware
// depends on one crate.
pub use kestrel_codec::{
    PacketId, PublishProperties, QoS, ReasonCode, RetainHandling, Subscription,
    SubscriptionOptions, WillProperties,
};
pub use kestrel_topic::{TopicFilter, TopicName};

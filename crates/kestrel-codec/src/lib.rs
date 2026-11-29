//! MQTT 5.0 packet codec, "sans-I/O".
//!
//! This crate only turns bytes into typed [`Packet`]s and back. It never
//! touches a socket, a file or a clock, which makes it easy to test, fuzz and
//! reuse (the broker, the CLI client and, one day, an MCU client).
//!
//! ```
//! use bytes::BytesMut;
//! use kestrel_codec::{Packet, decode, encode};
//!
//! let mut buf = BytesMut::new();
//! encode(&Packet::PingReq, &mut buf)?;
//! assert_eq!(&buf[..], [0xC0, 0x00]);
//!
//! let packet = decode(&mut buf, 1024)?;
//! assert_eq!(packet, Some(Packet::PingReq));
//! assert!(buf.is_empty()); // decode consumed the bytes
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Status: all 15 MQTT 5 packet types decode and encode. They are tested
//! with unit tests, property tests, golden bytes captured from Mosquitto's
//! clients, and fuzzing (`make fuzz`).

// `no_std`: this crate only uses `core` + `alloc`, never the OS-dependent
// parts of `std`, so it also builds for microcontrollers (ADR-014). Unit tests
// (`cfg(test)`) still get `std`. CI proves it with a `thumbv7em-none-eabihf`
// build, a target that has no `std` at all.
#![cfg_attr(not(test), no_std)]
// This crate parses untrusted bytes from the network. These two lints make
// every `buf[i]` (can panic) and every `a + b` (can overflow) a warning, which
// CI turns into an error. Use `.get(i)` and `checked_add` instead.
#![warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

// `String`, `Vec`, `Box`... live in `alloc`. In a `no_std` crate they must be
// imported explicitly (see the `use alloc::...` lines in each module).
extern crate alloc;

mod decode;
mod encode;
mod error;
mod header;
mod macros;
mod packet;
mod primitives;
mod properties;
mod qos;
mod reason;

pub use decode::{decode, packet_size};
pub use encode::encode;
pub use error::{DecodeError, EncodeError};
pub use packet::{
    AckProperties, Auth, AuthProperties, ConnAck, ConnAckProperties, Connect, ConnectProperties,
    Disconnect, DisconnectProperties, Packet, PacketId, PacketType, Password, Publish, PublishAck,
    PublishProperties, RetainHandling, Subscribe, SubscribeAck, SubscribeProperties, Subscription,
    SubscriptionOptions, Unsubscribe, Will, WillProperties,
};
pub use primitives::MAX_VAR_INT;
pub use properties::PropertyId;
pub use qos::QoS;
pub use reason::ReasonCode;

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
//! Status (Phase 1, in progress): primitives, fixed header, reason codes and
//! the PINGREQ / PINGRESP packets. Other packet types return
//! [`DecodeError::NotImplemented`].

// This crate parses untrusted bytes from the network. These two lints make
// every `buf[i]` (can panic) and every `a + b` (can overflow) a warning, which
// CI turns into an error. Use `.get(i)` and `checked_add` instead.
#![warn(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod decode;
mod encode;
mod error;
mod header;
mod packet;
// `expect` is like `allow`, but warns once the lint stops firing. When the
// next packets use every helper, the compiler tells us to delete this line.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "helpers for packets coming in the next slices")
)]
mod primitives;
mod reason;

pub use decode::decode;
pub use encode::encode;
pub use error::{DecodeError, EncodeError};
pub use packet::{Packet, PacketType};
pub use primitives::MAX_VAR_INT;
pub use reason::ReasonCode;

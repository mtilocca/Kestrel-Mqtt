//! MQTT 5 client (Phase 5, Writer A; docs/13-phase-5-plan.md).
//!
//! CONTRACT SKELETON. Two layers, like the broker's codec and session:
//!
//! * the **core**: `no_std + alloc`, sans-I/O. A state machine that takes
//!   bytes and the current time in, and gives bytes to send and events
//!   (connected, message, acked, disconnected) out. It owns no socket and no
//!   clock, so the same code runs on Linux and in ESP32 / STM32 firmware
//!   (ADR-015, ADR-046). It builds for `thumbv7em-none-eabihf` (`make nostd`).
//! * the **tokio adapter** (feature `tokio`): drives the core over a TCP
//!   socket for `kestrel pub` / `kestrel sub` and the tests.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

extern crate alloc;

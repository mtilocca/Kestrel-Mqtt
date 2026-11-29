//! A tiny command-line program that decodes MQTT packets from hex bytes.
//!
//! This file has a `main` function, so Cargo builds it as an executable.
//! Files in `examples/` are not part of the library; they show how to use it.
//!
//! ```text
//! cargo run -p kestrel-codec --example decode_hex -- c0 00
//! cargo run -p kestrel-codec --example decode_hex -- e0 01 8e
//! cargo run -p kestrel-codec --example decode_hex -- e0 07 8b 05 1f 00 02 6f 6b
//! cargo run -p kestrel-codec --example decode_hex -- e0 01 01     # invalid
//!
//! # CONNECT, client id "abc", keep alive 60 s:
//! cargo run -p kestrel-codec --example decode_hex -- \
//!     10 10 00 04 4d 51 54 54 05 02 00 3c 00 00 03 61 62 63
//! ```

use bytes::BytesMut;
use kestrel_codec::decode;

/// Largest packet we accept here (1 MiB).
const MAX_PACKET_SIZE: u32 = 1024 * 1024;

// `main` may return a `Result`. If it returns `Err`, Rust prints the error
// and exits with code 1. `Box<dyn Error>` means "any error type", so `?`
// works on any error (here: hex parsing errors and DecodeError).
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `args()` yields the program name first; `skip(1)` drops it.
    let mut buf = BytesMut::new();
    for arg in std::env::args().skip(1) {
        let byte =
            u8::from_str_radix(&arg, 16).map_err(|e| format!("{arg:?} is not a hex byte: {e}"))?;
        buf.extend_from_slice(&[byte]);
    }
    println!("input: {:02X?}\n", &buf[..]);

    // Decode packets until the buffer is empty or incomplete.
    loop {
        match decode(&mut buf, MAX_PACKET_SIZE) {
            // `{:#?}` is pretty-printed Debug output (multi-line).
            Ok(Some(packet)) => println!("{packet:#?}\n"),
            Ok(None) => {
                if !buf.is_empty() {
                    println!("incomplete packet: {} byte(s) waiting for more", buf.len());
                }
                return Ok(());
            }
            Err(err) => {
                println!(
                    "error: {err}\n(a server would reply with reason code {:?})",
                    err.reason_code()
                );
                return Err(err.into());
            }
        }
    }
}

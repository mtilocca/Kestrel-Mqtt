//! Fuzz target: the MQTT decoder on arbitrary bytes.
//!
//! libFuzzer calls this function millions of times with mutated inputs and
//! watches for panics, crashes, hangs and runaway memory. Two checks:
//!
//! 1. `decode` must never panic, whatever the bytes (it parses network input).
//! 2. Round-trip oracle: any packet `decode` accepts must encode again, and
//!    decoding that must give the identical packet. This catches encoder and
//!    decoder disagreeing, not just crashes.
#![no_main]

use bytes::BytesMut;
use kestrel_codec::{decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    while let Ok(Some(packet)) = decode(&mut buf, 64 * 1024) {
        let mut out = BytesMut::new();
        if let Err(err) = encode(&packet, &mut out) {
            panic!("decoded packet failed to re-encode: {err}\n{packet:?}");
        }
        match decode(&mut out, u32::MAX) {
            Ok(Some(again)) => assert_eq!(again, packet, "round trip changed the packet"),
            other => panic!("re-encoded packet did not decode: {other:?}\n{packet:?}"),
        }
        assert!(out.is_empty(), "re-encoded packet left trailing bytes");
    }
});

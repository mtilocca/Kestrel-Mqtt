//! MQTT 5 topic names and topic filters (OASIS MQTT 5.0, section 4.7).
//!
//! Two validated "newtypes":
//!
//! * [`TopicName`]: what a PUBLISH is sent to. No wildcards allowed.
//! * [`TopicFilter`]: what a SUBSCRIBE asks for. May contain `+` (one level)
//!   and `#` (this level and everything below), and may be a shared
//!   subscription (`$share/{group}/{filter}`).
//!
//! The only way to get either type is through `parse`, so any function that
//! takes a `&TopicName` knows the input is already valid.
//!
//! ```
//! use kestrel_topic::{TopicFilter, TopicName, matches};
//!
//! let filter = TopicFilter::parse("sensors/+/temperature")?;
//! let topic = TopicName::parse("sensors/kitchen/temperature")?;
//! assert!(matches(&filter, &topic));
//! # Ok::<(), kestrel_topic::TopicError>(())
//! ```

// `no_std`: this crate only uses `core` + `alloc`, never the OS-dependent
// parts of `std`, so it also builds for microcontrollers (ADR-014). Unit tests
// (`cfg(test)`) still get `std`. CI proves it with a `thumbv7em-none-eabihf`
// build, a target that has no `std` at all.
#![cfg_attr(not(test), no_std)]

// `String`, `Vec`, `Box`... live in `alloc`. In a `no_std` crate they must be
// imported explicitly (see the `use alloc::...` lines in each module).
extern crate alloc;

mod error;
mod filter;
mod matching;
mod name;
mod tree;

pub use error::TopicError;
pub use filter::TopicFilter;
pub use matching::matches;
pub use name::TopicName;
pub use tree::SubscriptionTree;

/// Maximum length of a topic in bytes. MQTT encodes strings with a two-byte
/// length prefix, so 65,535 is the protocol limit. The broker will enforce a
/// much smaller, configurable limit on top of this (see docs/01 section 6).
pub const MAX_TOPIC_LEN: usize = 65_535;

/// Level separator.
pub(crate) const SEPARATOR: char = '/';

/// Prefix that marks a shared subscription filter (MQTT 5 section 4.8.2).
pub(crate) const SHARE_PREFIX: &str = "$share/";

/// Checks shared by topic names and topic filters.
pub(crate) fn validate_common(s: &str) -> Result<(), TopicError> {
    // Note: `&str` is guaranteed valid UTF-8 by Rust itself, so the
    // "must be UTF-8" rule of the spec is already enforced by the type system.
    if s.is_empty() {
        return Err(TopicError::Empty);
    }
    if s.len() > MAX_TOPIC_LEN {
        return Err(TopicError::TooLong { len: s.len() });
    }
    if s.contains('\0') {
        return Err(TopicError::NullCharacter);
    }
    Ok(())
}

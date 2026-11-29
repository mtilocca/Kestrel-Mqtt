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

mod error;
mod filter;
mod matching;
mod name;

pub use error::TopicError;
pub use filter::TopicFilter;
pub use matching::matches;
pub use name::TopicName;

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

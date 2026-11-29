//! MQTT 5 topic names and topic filters (OASIS MQTT 5.0, section 4.7).
//!
//! This crate will provide validated newtypes for topic names and filters,
//! plus the matching rules between them. Phase 0 skeleton: the types exist,
//! parsing and matching are not implemented yet.

use core::fmt;

/// Errors produced when validating a topic name or filter.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TopicError {
    /// The input was empty (zero-length topics are invalid).
    Empty,
}

impl fmt::Display for TopicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("topic must not be empty"),
        }
    }
}

impl core::error::Error for TopicError {}

/// A validated MQTT topic name (as used in PUBLISH): no wildcards.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TopicName(String);

/// A validated MQTT topic filter (as used in SUBSCRIBE): may contain `+` and `#`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TopicFilter(String);

impl TopicName {
    /// Returns the topic as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TopicFilter {
    /// Returns the filter as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

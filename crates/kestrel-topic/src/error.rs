use core::fmt;

use crate::MAX_TOPIC_LEN;

/// Errors produced when validating a topic name or filter.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TopicError {
    /// The input was empty (zero-length topics are invalid).
    Empty,
    /// The input is longer than [`MAX_TOPIC_LEN`] bytes.
    TooLong {
        /// Actual length in bytes.
        len: usize,
    },
    /// The input contains U+0000, which MQTT forbids in all strings.
    NullCharacter,
    /// A topic name contains `+` or `#`. Wildcards are only allowed in filters.
    WildcardInName,
    /// A topic name starts with `$share/`, which is reserved for shared
    /// subscription filters. No subscription could ever receive it.
    SharePrefixInName,
    /// `+` is not alone in its level (e.g. `a/b+/c`).
    InvalidSingleLevelWildcard,
    /// `#` is not alone in its level, or not the last level (e.g. `a/#/b`).
    InvalidMultiLevelWildcard,
    /// A `$share/` filter is malformed: empty or invalid share name, or no
    /// topic filter after it.
    InvalidSharedSubscription,
}

impl fmt::Display for TopicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("topic must not be empty"),
            Self::TooLong { len } => {
                write!(f, "topic is {len} bytes, maximum is {MAX_TOPIC_LEN}")
            }
            Self::NullCharacter => f.write_str("topic must not contain U+0000"),
            Self::WildcardInName => f.write_str("topic name must not contain '+' or '#'"),
            Self::SharePrefixInName => f.write_str(
                "topic name must not start with '$share/' (reserved for shared subscriptions)",
            ),
            Self::InvalidSingleLevelWildcard => {
                f.write_str("'+' must occupy an entire topic level")
            }
            Self::InvalidMultiLevelWildcard => {
                f.write_str("'#' must occupy an entire topic level and be the last level")
            }
            Self::InvalidSharedSubscription => f.write_str(
                "shared subscription must be '$share/{name}/{filter}' with a non-empty name \
                 containing no '/', '+' or '#'",
            ),
        }
    }
}

impl core::error::Error for TopicError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_has_a_distinct_message() {
        let errors = [
            TopicError::Empty,
            TopicError::TooLong { len: 70_000 },
            TopicError::NullCharacter,
            TopicError::WildcardInName,
            TopicError::SharePrefixInName,
            TopicError::InvalidSingleLevelWildcard,
            TopicError::InvalidMultiLevelWildcard,
            TopicError::InvalidSharedSubscription,
        ];
        let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
        for (i, m) in messages.iter().enumerate() {
            assert_ne!(m, "");
            assert!(!messages[i + 1..].contains(m), "duplicate message {m:?}");
        }
        assert!(messages[1].contains("70000"), "TooLong shows the length");
    }
}

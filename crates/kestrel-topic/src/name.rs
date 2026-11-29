use alloc::{borrow::ToOwned, string::String};
use core::{fmt, str::FromStr};

use crate::{SEPARATOR, SHARE_PREFIX, TopicError, validate_common};

/// A validated MQTT topic name (as used in PUBLISH): no wildcards.
///
/// ```
/// use kestrel_topic::{TopicError, TopicName};
///
/// let topic = TopicName::parse("home/kitchen/temp")?;
/// assert_eq!(topic.first_level(), "home");
/// assert_eq!(TopicName::parse("home/+"), Err(TopicError::WildcardInName));
/// # Ok::<(), TopicError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TopicName(String);

impl TopicName {
    /// Validates `s` as a topic name (MQTT 5 section 4.7.3).
    ///
    /// Rules: non-empty, at most [`crate::MAX_TOPIC_LEN`] bytes, no U+0000,
    /// no `+` or `#` anywhere, and not starting with `$share/` (that prefix
    /// belongs to shared subscription filters; see ADR-013). Empty levels
    /// (`a//b`, `/a`) are allowed.
    ///
    /// Guarantee: every valid topic name is also a valid [`crate::TopicFilter`].
    pub fn parse(s: &str) -> Result<Self, TopicError> {
        validate_common(s)?;
        if s.contains(['+', '#']) {
            return Err(TopicError::WildcardInName);
        }
        if s.starts_with(SHARE_PREFIX) {
            return Err(TopicError::SharePrefixInName);
        }
        Ok(Self(s.to_owned()))
    }

    /// Returns the topic as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterates over the levels of the topic. `"a//b"` yields `"a"`, `""`, `"b"`.
    pub fn levels(&self) -> impl Iterator<Item = &str> {
        self.0.split(SEPARATOR)
    }

    /// Returns the first level, e.g. `"$SYS"` for `"$SYS/broker/uptime"`.
    #[must_use]
    pub fn first_level(&self) -> &str {
        // `split` always yields at least one item, so the default is never used.
        // We still avoid `unwrap()`: the workspace lints forbid it outside tests.
        self.levels().next().unwrap_or_default()
    }

    /// True if the topic starts with `$` (e.g. `$SYS/...`). Such topics are
    /// reserved for the broker and are not matched by leading wildcards.
    #[must_use]
    pub fn is_system(&self) -> bool {
        self.0.starts_with('$')
    }
}

impl FromStr for TopicName {
    type Err = TopicError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for TopicName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for TopicName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_TOPIC_LEN;

    #[test]
    fn valid_names() {
        let cases = [
            "a",
            "a/b/c",
            "/",
            "/leading",
            "trailing/",
            "a//b",
            "$SYS/broker/uptime",
            "with space/ok",
            "ünïcødé/✓",
            "$share",    // no slash: not the reserved prefix
            "$shared/x", // different word
        ];
        for input in cases {
            let topic = TopicName::parse(input);
            assert!(topic.is_ok(), "{input:?} should be valid, got {topic:?}");
        }
    }

    #[test]
    fn invalid_names() {
        let cases = [
            ("", TopicError::Empty),
            ("a/+/b", TopicError::WildcardInName),
            ("a/#", TopicError::WildcardInName),
            ("#", TopicError::WildcardInName),
            ("a+b", TopicError::WildcardInName),
            ("a\0b", TopicError::NullCharacter),
            // Regression: found by `cargo fuzz` (topic target). A name like
            // this used to parse, but isn't a valid filter.
            ("$share/", TopicError::SharePrefixInName),
            ("$share/g/t", TopicError::SharePrefixInName),
        ];
        for (input, expected) in cases {
            assert_eq!(TopicName::parse(input), Err(expected), "input {input:?}");
        }
    }

    #[test]
    fn length_limit() {
        let max = "a".repeat(MAX_TOPIC_LEN);
        assert!(TopicName::parse(&max).is_ok());

        let too_long = "a".repeat(MAX_TOPIC_LEN + 1);
        assert_eq!(
            TopicName::parse(&too_long),
            Err(TopicError::TooLong {
                len: MAX_TOPIC_LEN + 1
            })
        );
    }

    #[test]
    fn levels_and_first_level() {
        let topic = TopicName::parse("a//b/").unwrap();
        assert_eq!(topic.levels().collect::<Vec<_>>(), ["a", "", "b", ""]);
        assert_eq!(topic.first_level(), "a");
        assert_eq!(TopicName::parse("/x").unwrap().first_level(), "");
    }

    #[test]
    fn system_topics() {
        assert!(TopicName::parse("$SYS/x").unwrap().is_system());
        assert!(!TopicName::parse("SYS/$x").unwrap().is_system());
    }

    #[test]
    fn from_str_and_display() {
        let topic: TopicName = "a/b".parse().unwrap();
        assert_eq!(topic.to_string(), "a/b");
        assert_eq!(topic.as_ref(), "a/b");
    }
}

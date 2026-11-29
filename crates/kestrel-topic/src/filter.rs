use alloc::{borrow::ToOwned, string::String};
use core::{fmt, str::FromStr};

use crate::{SEPARATOR, SHARE_PREFIX, TopicError, validate_common};

/// A validated MQTT topic filter (as used in SUBSCRIBE): may contain `+` and `#`.
///
/// Shared subscriptions (`$share/{group}/{filter}`, MQTT 5 section 4.8.2) are
/// recognised: [`share_group`](Self::share_group) returns the group and
/// [`filter`](Self::filter) the part used for matching.
///
/// ```
/// use kestrel_topic::TopicFilter;
///
/// let f = TopicFilter::parse("$share/workers/jobs/#")?;
/// assert_eq!(f.share_group(), Some("workers"));
/// assert_eq!(f.filter(), "jobs/#");
/// # Ok::<(), kestrel_topic::TopicError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TopicFilter {
    /// The full filter exactly as the client sent it.
    raw: String,
    /// Byte offset in `raw` where the matching filter starts.
    /// 0 for a normal filter; after `$share/{group}/` for a shared one.
    filter_start: usize,
}

impl TopicFilter {
    /// Validates `s` as a topic filter (MQTT 5 sections 4.7.1 and 4.8.2).
    ///
    /// Rules: non-empty, at most [`crate::MAX_TOPIC_LEN`] bytes, no U+0000;
    /// `+` and `#` must each occupy a whole level; `#` must be the last level.
    pub fn parse(s: &str) -> Result<Self, TopicError> {
        validate_common(s)?;

        // `strip_prefix` returns `Some(rest)` only if `s` starts with the prefix.
        let filter = match s.strip_prefix(SHARE_PREFIX) {
            Some(rest) => {
                let (group, filter) = rest
                    .split_once(SEPARATOR)
                    .ok_or(TopicError::InvalidSharedSubscription)?;
                if group.is_empty() || group.contains(['+', '#']) {
                    return Err(TopicError::InvalidSharedSubscription);
                }
                if filter.is_empty() {
                    return Err(TopicError::InvalidSharedSubscription);
                }
                filter
            }
            None => s,
        };

        validate_wildcards(filter)?;

        Ok(Self {
            raw: s.to_owned(),
            // `filter` is a suffix of `s`, so this cannot underflow.
            filter_start: s.len() - filter.len(),
        })
    }

    /// Returns the full filter, including any `$share/{group}/` prefix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the part of the filter used for matching (without `$share/{group}/`).
    #[must_use]
    pub fn filter(&self) -> &str {
        // `filter_start` was computed in `parse` and always lies on a char
        // boundary, so `get` never returns `None`. `get` instead of `[..]`
        // keeps this code panic-free by construction.
        self.raw.get(self.filter_start..).unwrap_or_default()
    }

    /// Returns the share group name for `$share/{group}/...` filters.
    #[must_use]
    pub fn share_group(&self) -> Option<&str> {
        if self.filter_start == 0 {
            return None;
        }
        // Group sits between the prefix and the '/' just before `filter_start`.
        self.raw.get(SHARE_PREFIX.len()..self.filter_start - 1)
    }

    /// True for `$share/...` filters.
    #[must_use]
    pub fn is_shared(&self) -> bool {
        self.filter_start != 0
    }

    /// Iterates over the levels of the matching filter.
    pub fn levels(&self) -> impl Iterator<Item = &str> {
        self.filter().split(SEPARATOR)
    }

    /// Returns the first level of the matching filter.
    #[must_use]
    pub fn first_level(&self) -> &str {
        self.levels().next().unwrap_or_default()
    }

    /// True if the filter contains `+` or `#`.
    #[must_use]
    pub fn has_wildcards(&self) -> bool {
        self.filter().contains(['+', '#'])
    }
}

/// Checks the `+` / `#` placement rules on a (non-shared) filter.
fn validate_wildcards(filter: &str) -> Result<(), TopicError> {
    // `peekable()` lets us ask "is there another level after this one?".
    let mut levels = filter.split(SEPARATOR).peekable();
    while let Some(level) = levels.next() {
        if level.contains('#') && (level != "#" || levels.peek().is_some()) {
            return Err(TopicError::InvalidMultiLevelWildcard);
        }
        if level.contains('+') && level != "+" {
            return Err(TopicError::InvalidSingleLevelWildcard);
        }
    }
    Ok(())
}

impl FromStr for TopicFilter {
    type Err = TopicError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for TopicFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for TopicFilter {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_filters() {
        let cases = [
            "a/b/c",
            "#",
            "+",
            "+/+",
            "/+",
            "a/#",
            "a/+/c",
            "+/tennis/#",
            "a//b",
            "$SYS/#",
            "$share", // no trailing '/', so this is a normal filter
            "$sharefoo/x",
        ];
        for input in cases {
            let filter = TopicFilter::parse(input);
            assert!(filter.is_ok(), "{input:?} should be valid, got {filter:?}");
            assert!(!filter.unwrap().is_shared(), "{input:?} is not shared");
        }
    }

    #[test]
    fn invalid_filters() {
        let cases = [
            ("", TopicError::Empty),
            ("a\0", TopicError::NullCharacter),
            ("a/#/b", TopicError::InvalidMultiLevelWildcard),
            ("a#", TopicError::InvalidMultiLevelWildcard),
            ("a/b#", TopicError::InvalidMultiLevelWildcard),
            ("##", TopicError::InvalidMultiLevelWildcard),
            ("#/", TopicError::InvalidMultiLevelWildcard),
            ("a+", TopicError::InvalidSingleLevelWildcard),
            ("a/+b/c", TopicError::InvalidSingleLevelWildcard),
            ("++", TopicError::InvalidSingleLevelWildcard),
        ];
        for (input, expected) in cases {
            assert_eq!(TopicFilter::parse(input), Err(expected), "input {input:?}");
        }
    }

    #[test]
    fn shared_subscriptions() {
        let f = TopicFilter::parse("$share/g1/a/+/c").unwrap();
        assert!(f.is_shared());
        assert_eq!(f.share_group(), Some("g1"));
        assert_eq!(f.filter(), "a/+/c");
        assert_eq!(f.as_str(), "$share/g1/a/+/c");
        assert_eq!(f.levels().collect::<Vec<_>>(), ["a", "+", "c"]);
        assert_eq!(f.first_level(), "a");

        let f = TopicFilter::parse("$share/g/#").unwrap();
        assert_eq!(f.filter(), "#");
    }

    #[test]
    fn invalid_shared_subscriptions() {
        let cases = [
            "$share/",       // no group, no filter
            "$share/group",  // no filter
            "$share/group/", // empty filter
            "$share//a",     // empty group
            "$share/g+/a",   // wildcard in group
            "$share/#/a",    // wildcard in group
        ];
        for input in cases {
            assert_eq!(
                TopicFilter::parse(input),
                Err(TopicError::InvalidSharedSubscription),
                "input {input:?}"
            );
        }
        // Group is fine, but the filter after it is not.
        assert_eq!(
            TopicFilter::parse("$share/g/a/#/b"),
            Err(TopicError::InvalidMultiLevelWildcard)
        );
    }

    #[test]
    fn conversions_and_accessors() {
        let f: TopicFilter = "a/+".parse().unwrap();
        assert_eq!(f.to_string(), "a/+");
        assert_eq!(f.as_ref(), "a/+");
        assert_eq!(f.share_group(), None);
        assert_eq!("".parse::<TopicFilter>(), Err(TopicError::Empty));
    }

    #[test]
    fn has_wildcards() {
        assert!(TopicFilter::parse("a/+").unwrap().has_wildcards());
        assert!(TopicFilter::parse("#").unwrap().has_wildcards());
        assert!(!TopicFilter::parse("a/b").unwrap().has_wildcards());
    }
}

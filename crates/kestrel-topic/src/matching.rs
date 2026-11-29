use crate::{TopicFilter, TopicName};

/// Returns true if `topic` matches `filter` (MQTT 5 section 4.7).
///
/// * `+` matches exactly one level (which may be empty).
/// * `#` matches the parent level and any number of child levels,
///   so `sport/#` matches `sport` too.
/// * Filters starting with a wildcard do not match topics starting with `$`
///   (section 4.7.2), so `#` never matches `$SYS/...`.
/// * For shared subscriptions only the part after `$share/{group}/` is used.
///
/// ```
/// use kestrel_topic::{TopicFilter, TopicName, matches};
///
/// let f = TopicFilter::parse("sport/#")?;
/// assert!(matches(&f, &TopicName::parse("sport")?));
/// assert!(matches(&f, &TopicName::parse("sport/tennis/player1")?));
/// assert!(!matches(&TopicFilter::parse("#")?, &TopicName::parse("$SYS/uptime")?));
/// # Ok::<(), kestrel_topic::TopicError>(())
/// ```
#[must_use]
pub fn matches(filter: &TopicFilter, topic: &TopicName) -> bool {
    if topic.is_system() && matches!(filter.first_level(), "+" | "#") {
        return false;
    }

    let mut topic_levels = topic.levels();
    for filter_level in filter.levels() {
        match filter_level {
            // `#` is always last (guaranteed by TopicFilter::parse) and
            // swallows whatever is left, including nothing.
            "#" => return true,
            // `+` needs exactly one level to exist, whatever its content.
            "+" => {
                if topic_levels.next().is_none() {
                    return false;
                }
            }
            // A literal level must be equal.
            literal => {
                if topic_levels.next() != Some(literal) {
                    return false;
                }
            }
        }
    }
    // Filter is exhausted: match only if the topic is exhausted too.
    topic_levels.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(filter: &str, topic: &str) -> bool {
        matches(
            &TopicFilter::parse(filter).unwrap(),
            &TopicName::parse(topic).unwrap(),
        )
    }

    #[test]
    fn match_table() {
        // (filter, topic, expected). Many examples come straight from the spec.
        let cases = [
            // exact
            ("a/b/c", "a/b/c", true),
            ("a/b/c", "a/b", false),
            ("a/b", "a/b/c", false),
            ("a/b/c", "a/b/d", false),
            ("A/b", "a/b", false), // case-sensitive
            // `#`
            ("#", "a", true),
            ("#", "a/b/c", true),
            ("#", "/", true),
            ("sport/#", "sport", true),
            ("sport/#", "sport/", true),
            ("sport/#", "sport/tennis/player1", true),
            ("sport/#", "sports", false),
            ("sport/tennis/#", "sport/tennis/player1/ranking", true),
            // `+`
            ("+", "a", true),
            ("+", "a/b", false),
            ("+", "/", false),
            ("+/+", "/", true),
            ("/+", "/finance", true),
            ("sport/+", "sport", false),
            ("sport/+", "sport/", true), // `+` matches an empty level
            ("sport/+/player1", "sport/tennis/player1", true),
            ("sport/+/player1", "sport/tennis/player2", false),
            ("+/+/+", "a/b/c", true),
            ("+/tennis/#", "sport/tennis/player1", true),
            // empty levels are real levels
            ("a//b", "a//b", true),
            ("a/+/b", "a//b", true),
            ("a/b", "a//b", false),
            // `$` topics
            ("#", "$SYS/uptime", false),
            ("+/uptime", "$SYS/uptime", false),
            ("$SYS/#", "$SYS/uptime", true),
            ("$SYS/+", "$SYS/uptime", true),
            ("a/#", "a/$x", true), // `$` rule only applies to the first level
            // shared subscriptions match on the inner filter
            ("$share/g/sport/#", "sport/tennis", true),
            ("$share/g/+", "a", true),
            // (A topic *named* "$share/..." can no longer exist: ADR-013.)
        ];
        for (filter, topic, expected) in cases {
            assert_eq!(
                check(filter, topic),
                expected,
                "filter {filter:?} vs topic {topic:?}"
            );
        }
    }
}

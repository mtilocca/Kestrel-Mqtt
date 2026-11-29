//! Property tests: instead of hand-picked inputs, proptest generates hundreds
//! of random ones and checks that a rule (a "property") always holds. When a
//! case fails, proptest shrinks it to the smallest input that still fails.

use kestrel_topic::{TopicFilter, TopicName, matches};
use proptest::prelude::*;

/// A list of 1..8 topic levels without wildcards, NUL or a leading `$`.
fn levels() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec("[a-zA-Z0-9 _-]{0,6}", 1..8)
        // A single empty level would join to "", which is not a valid topic.
        .prop_filter("topic must not be empty", |l| !l.join("/").is_empty())
}

proptest! {
    /// Roadmap Phase 0, step 7: replacing any level of a topic with `+`
    /// gives a filter that matches the topic.
    #[test]
    fn plus_replacement_always_matches(levels in levels(), idx in any::<prop::sample::Index>()) {
        let topic = TopicName::parse(&levels.join("/")).unwrap();

        let mut filter_levels = levels.clone();
        let i = idx.index(filter_levels.len());
        filter_levels[i] = "+".to_owned();
        let filter = TopicFilter::parse(&filter_levels.join("/")).unwrap();

        prop_assert!(matches(&filter, &topic), "{filter} should match {topic}");
    }

    /// Replacing any suffix of the levels with `#` gives a matching filter.
    #[test]
    fn hash_suffix_always_matches(levels in levels(), idx in any::<prop::sample::Index>()) {
        let topic = TopicName::parse(&levels.join("/")).unwrap();

        let keep = idx.index(levels.len());
        let mut filter_levels = levels[..keep].to_vec();
        filter_levels.push("#".to_owned());
        let filter = TopicFilter::parse(&filter_levels.join("/")).unwrap();

        prop_assert!(matches(&filter, &topic), "{filter} should match {topic}");
    }

    /// A topic name used as a filter matches itself.
    #[test]
    fn topic_matches_itself(levels in levels()) {
        let s = levels.join("/");
        let topic = TopicName::parse(&s).unwrap();
        let filter = TopicFilter::parse(&s).unwrap();
        prop_assert!(matches(&filter, &topic));
    }

    /// Parsing arbitrary strings never panics (a mini fuzz test).
    #[test]
    fn parse_never_panics(s in ".*") {
        let _ = TopicName::parse(&s);
        let _ = TopicFilter::parse(&s);
    }

    /// Every valid topic name is also a valid topic filter.
    ///
    /// Plain `".*"` almost never produces the interesting cases, so we glue a
    /// tricky prefix onto a random tail. (The original `".*"`-only version
    /// missed the `$share/` bug that `cargo fuzz` found in seconds.)
    #[test]
    fn valid_name_is_valid_filter(
        prefix in prop::sample::select(vec!["", "$", "$share", "$share/", "$share/g/", "$SYS/", "+", "#", "/"]),
        tail in ".{0,12}",
    ) {
        let s = format!("{prefix}{tail}");
        if TopicName::parse(&s).is_ok() {
            prop_assert!(TopicFilter::parse(&s).is_ok(), "{s:?} is a valid name but not a valid filter");
        }
    }
}

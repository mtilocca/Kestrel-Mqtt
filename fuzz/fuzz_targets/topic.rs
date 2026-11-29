//! Fuzz target: topic name / filter parsing and matching.
//!
//! Input is split at the first 0xFF byte into (filter, topic); 0xFF can't
//! appear in valid UTF-8, so it's a safe separator.
#![no_main]

use kestrel_topic::{TopicFilter, TopicName, matches};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut parts = data.splitn(2, |b| *b == 0xFF);
    let filter_bytes = parts.next().unwrap_or_default();
    let topic_bytes = parts.next().unwrap_or_default();
    let (Ok(filter_str), Ok(topic_str)) = (
        core::str::from_utf8(filter_bytes),
        core::str::from_utf8(topic_bytes),
    ) else {
        return;
    };

    let filter = TopicFilter::parse(filter_str);
    let topic = TopicName::parse(topic_str);

    if let Ok(t) = &topic {
        // A valid name re-parses to itself, is a valid filter, and that
        // filter matches the name (no wildcards → literal match).
        assert_eq!(TopicName::parse(t.as_str()).as_ref(), Ok(t));
        let as_filter = TopicFilter::parse(t.as_str()).expect("valid name must be a valid filter");
        assert!(matches(&as_filter, t), "{t} must match itself");
    }
    if let (Ok(f), Ok(t)) = (&filter, &topic) {
        let _ = matches(f, t); // must not panic
        // `#` matches every topic that doesn't start with '$'.
        if !t.is_system() {
            assert!(matches(&TopicFilter::parse("#").expect("valid"), t));
        }
    }
});

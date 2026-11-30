//! Retained messages: the last message published with RETAIN on each topic,
//! sent to new subscribers.
//!
//! Behind the [`RetainedStore`] trait so Phase 9 can add a disk-backed store
//! without touching the router (ADR-005). [`MemoryRetainedStore`] is the
//! in-memory one, bounded by message count and total bytes (docs/01 §6).

use std::collections::HashMap;
use std::sync::Arc;

use kestrel_topic::{TopicFilter, TopicName, matches};

use crate::types::Message;

/// What happened to a message given to [`RetainedStore::set`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainOutcome {
    /// Stored (new topic, or replaced the previous message).
    Stored,
    /// Empty payload: the topic's retained message was deleted (or there was none).
    Deleted,
    /// Over a limit. Not stored, and the topic's previous retained message
    /// was removed too, so new subscribers never get a stale value.
    Refused,
}

/// Storage for retained messages.
///
/// `Send`: the store lives inside the router task, which tokio may move
/// between threads.
pub trait RetainedStore: Send {
    /// Stores, replaces or (empty payload) deletes the retained message of
    /// `message.topic`.
    fn set(&mut self, message: Arc<Message>) -> RetainOutcome;

    /// Calls `f` for every retained message whose topic matches `filter`.
    fn for_each_matching(&self, filter: &TopicFilter, f: &mut dyn FnMut(&Arc<Message>));

    /// Number of retained messages.
    fn len(&self) -> usize;

    /// True if no message is retained.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes held (sum of `Message::size`).
    fn bytes(&self) -> usize;
}

/// In-memory retained store with count and byte limits.
#[derive(Debug)]
pub struct MemoryRetainedStore {
    messages: HashMap<TopicName, Arc<Message>>,
    bytes: usize,
    max_messages: usize,
    max_bytes: usize,
}

impl MemoryRetainedStore {
    /// An empty store with these limits.
    #[must_use]
    pub fn new(max_messages: usize, max_bytes: usize) -> Self {
        Self {
            messages: HashMap::new(),
            bytes: 0,
            max_messages,
            max_bytes,
        }
    }

    fn remove(&mut self, topic: &TopicName) {
        if let Some(old) = self.messages.remove(topic) {
            self.bytes = self.bytes.saturating_sub(old.size());
        }
    }
}

impl RetainedStore for MemoryRetainedStore {
    fn set(&mut self, message: Arc<Message>) -> RetainOutcome {
        // Take the old message out first: replacing frees its slot and bytes.
        self.remove(&message.topic);
        if message.payload.is_empty() {
            return RetainOutcome::Deleted;
        }
        let size = message.size();
        if self.messages.len() >= self.max_messages
            || self.bytes.saturating_add(size) > self.max_bytes
        {
            return RetainOutcome::Refused;
        }
        self.bytes = self.bytes.saturating_add(size);
        self.messages.insert(message.topic.clone(), message);
        RetainOutcome::Stored
    }

    fn for_each_matching(&self, filter: &TopicFilter, f: &mut dyn FnMut(&Arc<Message>)) {
        // A scan over at most `max_messages` (10,000) entries per SUBSCRIBE.
        // Fine for Phase 3; a tree index can come later if benchmarks
        // (Phase 7) say so.
        for message in self.messages.values() {
            if matches(filter, &message.topic) {
                f(message);
            }
        }
    }

    fn len(&self) -> usize {
        self.messages.len()
    }

    fn bytes(&self) -> usize {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::MessageProperties;
    use bytes::Bytes;
    use kestrel_codec::QoS;

    fn msg(topic: &str, payload: &str) -> Arc<Message> {
        Arc::new(Message {
            topic: TopicName::parse(topic).unwrap(),
            payload: Bytes::copy_from_slice(payload.as_bytes()),
            qos: QoS::AtMostOnce,
            retain: true,
            properties: MessageProperties::default(),
            origin: None,
        })
    }

    fn payloads(store: &MemoryRetainedStore, filter: &str) -> Vec<String> {
        let mut out = Vec::new();
        store.for_each_matching(&TopicFilter::parse(filter).unwrap(), &mut |m| {
            out.push(String::from_utf8(m.payload.to_vec()).unwrap());
        });
        out.sort();
        out
    }

    #[test]
    fn set_replace_delete() {
        let mut store = MemoryRetainedStore::new(10, usize::MAX);
        assert_eq!(store.set(msg("a/1", "x")), RetainOutcome::Stored);
        assert_eq!(store.set(msg("a/2", "y")), RetainOutcome::Stored);
        assert_eq!(store.set(msg("a/1", "z")), RetainOutcome::Stored);
        assert_eq!(payloads(&store, "a/+"), ["y", "z"]);
        assert_eq!(store.set(msg("a/1", "")), RetainOutcome::Deleted);
        assert_eq!(store.set(msg("nothing/here", "")), RetainOutcome::Deleted);
        assert_eq!(payloads(&store, "#"), ["y"]);
        assert_eq!(store.len(), 1);
        assert_eq!(store.bytes(), msg("a/2", "y").size());
    }

    #[test]
    fn count_limit_and_replacing_never_counts_twice() {
        let mut store = MemoryRetainedStore::new(2, usize::MAX);
        store.set(msg("a", "1"));
        store.set(msg("b", "1"));
        assert_eq!(
            store.set(msg("a", "2")),
            RetainOutcome::Stored,
            "replace fits"
        );
        assert_eq!(store.set(msg("c", "1")), RetainOutcome::Refused);
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn byte_limit_refusal_removes_the_stale_value() {
        let small = msg("t", "x").size();
        let mut store = MemoryRetainedStore::new(10, small + 10);
        assert_eq!(store.set(msg("t", "x")), RetainOutcome::Stored);
        assert_eq!(
            store.set(msg("t", &"y".repeat(100))),
            RetainOutcome::Refused
        );
        assert!(
            store.is_empty(),
            "the old value of `t` is not served any more"
        );
        assert_eq!(store.bytes(), 0);
    }

    #[test]
    fn dollar_topics_follow_the_wildcard_rule() {
        let mut store = MemoryRetainedStore::new(10, usize::MAX);
        store.set(msg("$SYS/uptime", "1"));
        store.set(msg("a", "2"));
        assert_eq!(payloads(&store, "#"), ["2"]);
        assert_eq!(payloads(&store, "$SYS/#"), ["1"]);
    }
}

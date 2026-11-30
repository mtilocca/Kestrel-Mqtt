//! Retained messages: the last message published with RETAIN on each topic,
//! sent to new subscribers.
//!
//! Behind the [`RetainedStore`] trait so Phase 9 can add a disk-backed store
//! without touching the router (ADR-005). [`MemoryRetainedStore`] is the
//! in-memory one, bounded by message count and total bytes (docs/01 §6).
//!
//! # A topic tree, not a flat map (ADR-030)
//!
//! A new subscription asks "which retained messages match this *filter*?".
//! With a flat map that means testing every stored topic: 10,000 tests per
//! filter, inside the single router task, so one client repeating SUBSCRIBE
//! could slow delivery down for everyone (measured: 0.2 ms → 383 ms).
//! Here topics are stored level by level, like the subscription tree but the
//! other way round: the *filter* walks the tree. A literal level follows one
//! branch, `+` follows every branch at that level, `#` takes the whole
//! subtree. The walk also stops as soon as the caller says "enough" (the
//! subscriber's outbox is full), and visits at most `max_visits` nodes per
//! filter, so the work per SUBSCRIBE is bounded whatever the filter.
//!
//! **Memory accounting.** Each stored message counts `Message::size()` plus
//! the tree nodes on its path ([`NODE_COST`] per level, plus the level's
//! bytes). The tree keeps the topic's levels as keys while the message keeps
//! its topic too, so a topic's bytes exist twice; both are counted against
//! `max_bytes`.

use std::sync::Arc;

use kestrel_topic::TopicFilter;

use crate::types::Message;

/// Estimated bytes of one tree node on a stored topic's path: the
/// `(Box<str>, Node)` slot in its parent's `Vec` (16 + 40 bytes) plus slack
/// for the allocator. The level's own bytes are counted separately.
pub const NODE_COST: usize = 96;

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

    /// Calls `f` for retained messages whose topic matches `filter`, until
    /// `f` returns `false` ("enough") or `max_visits` tree nodes have been
    /// looked at (which bounds the work for any filter).
    fn for_each_matching(
        &self,
        filter: &TopicFilter,
        max_visits: usize,
        f: &mut dyn FnMut(&Arc<Message>) -> bool,
    );

    /// Number of retained messages.
    fn len(&self) -> usize;

    /// True if no message is retained.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes held (messages plus tree nodes).
    fn bytes(&self) -> usize;
}

/// One level of the topic tree.
#[derive(Debug, Default)]
struct Node {
    /// Next levels, sorted by key for binary search (see `kestrel-topic`'s
    /// subscription tree for why a sorted `Vec` and not a map).
    children: Vec<(Box<str>, Node)>,
    /// The retained message of the topic ending here, if any.
    message: Option<Arc<Message>>,
}

impl Node {
    fn find(&self, level: &str) -> Result<usize, usize> {
        self.children
            .binary_search_by(|(key, _)| key.as_ref().cmp(level))
    }

    fn child(&self, level: &str) -> Option<&Node> {
        let index = self.find(level).ok()?;
        self.children.get(index).map(|(_, node)| node)
    }

    fn is_empty(&self) -> bool {
        self.message.is_none() && self.children.is_empty()
    }
}

// Iterative drop, as in the subscription tree: a deep topic must not
// overflow the stack when the store is dropped.
impl Drop for Node {
    fn drop(&mut self) {
        let mut stack: Vec<Node> = std::mem::take(&mut self.children)
            .into_iter()
            .map(|(_, child)| child)
            .collect();
        while let Some(mut node) = stack.pop() {
            stack.extend(
                std::mem::take(&mut node.children)
                    .into_iter()
                    .map(|(_, child)| child),
            );
        }
    }
}

/// Bytes one stored message costs: the message plus its path in the tree.
fn stored_cost(message: &Message) -> usize {
    let levels = message.topic.levels().count();
    message
        .size()
        .saturating_add(levels.saturating_mul(NODE_COST))
        .saturating_add(message.topic.as_str().len())
}

/// In-memory retained store with count and byte limits.
#[derive(Debug)]
pub struct MemoryRetainedStore {
    root: Node,
    len: usize,
    bytes: usize,
    max_messages: usize,
    max_bytes: usize,
}

impl MemoryRetainedStore {
    /// An empty store with these limits.
    #[must_use]
    pub fn new(max_messages: usize, max_bytes: usize) -> Self {
        Self {
            root: Node::default(),
            len: 0,
            bytes: 0,
            max_messages,
            max_bytes,
        }
    }

    /// Removes the message of `topic` (if any) and prunes empty nodes.
    fn remove(&mut self, message_topic: &kestrel_topic::TopicName) {
        let levels: Vec<&str> = message_topic.levels().collect();
        // 1. Take the message out.
        let mut node = &mut self.root;
        for level in &levels {
            let Ok(index) = node.find(level) else { return };
            let Some((_, next)) = node.children.get_mut(index) else {
                return;
            };
            node = next;
        }
        let Some(old) = node.message.take() else {
            return;
        };
        self.len = self.len.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(stored_cost(&old));

        // 2. Prune: find the shallowest node on the path that only leads to
        //    emptiness, then cut it from its parent. Depth is bounded by the
        //    topic level limit, and the walk is iterative anyway.
        let mut cut_at = None; // depth of the parent that loses a child
        let mut walk = &self.root;
        for (depth, level) in levels.iter().enumerate() {
            let Some(child) = walk.child(level) else {
                break;
            };
            let only_path = child.message.is_none() && child.children.len() <= 1;
            if !only_path {
                cut_at = None; // something worth keeping below here
            } else if cut_at.is_none() {
                cut_at = Some(depth);
            }
            walk = child;
        }
        if !walk.is_empty() {
            return; // the leaf still has children: nothing to prune
        }
        if let Some(depth) = cut_at {
            let mut parent = &mut self.root;
            for level in levels.iter().take(depth) {
                let Ok(index) = parent.find(level) else {
                    return;
                };
                let Some((_, next)) = parent.children.get_mut(index) else {
                    return;
                };
                parent = next;
            }
            if let Some(level) = levels.get(depth)
                && let Ok(index) = parent.find(level)
            {
                parent.children.remove(index);
                parent.children.shrink_to_fit();
            }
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
        let cost = stored_cost(&message);
        if self.len >= self.max_messages || self.bytes.saturating_add(cost) > self.max_bytes {
            return RetainOutcome::Refused;
        }
        let mut node = &mut self.root;
        for level in message.topic.levels() {
            let index = match node.find(level) {
                Ok(index) => index,
                Err(index) => {
                    node.children.reserve_exact(1);
                    node.children.insert(index, (level.into(), Node::default()));
                    index
                }
            };
            let Some((_, next)) = node.children.get_mut(index) else {
                return RetainOutcome::Refused; // can't happen: just found/inserted
            };
            node = next;
        }
        node.message = Some(message);
        self.len = self.len.saturating_add(1);
        self.bytes = self.bytes.saturating_add(cost);
        RetainOutcome::Stored
    }

    fn for_each_matching(
        &self,
        filter: &TopicFilter,
        max_visits: usize,
        f: &mut dyn FnMut(&Arc<Message>) -> bool,
    ) {
        let levels: Vec<&str> = filter.levels().collect();
        let mut visits = 0usize;
        // Explicit stack of (node, filter levels consumed): no recursion.
        let mut stack: Vec<(&Node, usize)> = vec![(&self.root, 0)];
        while let Some((node, depth)) = stack.pop() {
            visits = visits.saturating_add(1);
            if visits > max_visits {
                return;
            }
            let Some(&level) = levels.get(depth) else {
                // Filter fully consumed: the topic ending here matches.
                if let Some(message) = &node.message
                    && !f(message)
                {
                    return;
                }
                continue;
            };
            // `$` rule: a wildcard in the first level doesn't match topics
            // starting with `$` (e.g. `$SYS/...`).
            let skip_dollar = |key: &str| depth == 0 && key.starts_with('$');
            match level {
                "#" => {
                    // This level and everything below. `sport/#` also
                    // matches `sport` itself (the parent).
                    if depth > 0
                        && let Some(message) = &node.message
                        && !f(message)
                    {
                        return;
                    }
                    let mut below: Vec<&Node> = node
                        .children
                        .iter()
                        .filter(|(key, _)| !skip_dollar(key))
                        .map(|(_, child)| child)
                        .collect();
                    while let Some(n) = below.pop() {
                        visits = visits.saturating_add(1);
                        if visits > max_visits {
                            return;
                        }
                        if let Some(message) = &n.message
                            && !f(message)
                        {
                            return;
                        }
                        below.extend(n.children.iter().map(|(_, child)| child));
                    }
                }
                "+" => {
                    let next = depth.saturating_add(1);
                    for (key, child) in &node.children {
                        if !skip_dollar(key) {
                            stack.push((child, next));
                        }
                    }
                }
                literal => {
                    if let Some(child) = node.child(literal) {
                        stack.push((child, depth.saturating_add(1)));
                    }
                }
            }
        }
    }

    fn len(&self) -> usize {
        self.len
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
    use kestrel_topic::TopicName;

    fn msg(topic: &str, payload: &str) -> Arc<Message> {
        Arc::new(Message {
            topic: TopicName::parse(topic).unwrap(),
            payload: Bytes::copy_from_slice(payload.as_bytes()),
            qos: QoS::AtMostOnce,
            retain: true,
            properties: MessageProperties::default(),
            origin: None,
            published_at: tokio::time::Instant::now(),
        })
    }

    fn payloads(store: &MemoryRetainedStore, filter: &str) -> Vec<String> {
        let mut out = Vec::new();
        store.for_each_matching(&TopicFilter::parse(filter).unwrap(), usize::MAX, &mut |m| {
            out.push(String::from_utf8(m.payload.to_vec()).unwrap());
            true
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
        assert_eq!(store.bytes(), stored_cost(&msg("a/2", "y")));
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
        let small = stored_cost(&msg("t", "x"));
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

    #[test]
    fn wildcards_match_like_mqtt() {
        let mut store = MemoryRetainedStore::new(100, usize::MAX);
        for (topic, payload) in [
            ("sport", "0"),
            ("sport/tennis", "1"),
            ("sport/tennis/player1", "2"),
            ("sport/golf", "3"),
            ("news", "4"),
        ] {
            store.set(msg(topic, payload));
        }
        assert_eq!(payloads(&store, "sport/#"), ["0", "1", "2", "3"]); // parent too
        assert_eq!(payloads(&store, "sport/+"), ["1", "3"]);
        assert_eq!(payloads(&store, "+/tennis/+"), ["2"]);
        assert_eq!(payloads(&store, "sport/tennis"), ["1"]);
        assert_eq!(payloads(&store, "+"), ["0", "4"]);
        assert_eq!(payloads(&store, "nothing/#"), Vec::<String>::new());
    }

    #[test]
    fn walk_stops_when_told_and_at_the_visit_cap() {
        let mut store = MemoryRetainedStore::new(1000, usize::MAX);
        for i in 0..100 {
            store.set(msg(&format!("r/{i}"), "x"));
        }
        let filter = TopicFilter::parse("r/+").unwrap();
        let mut seen = 0;
        store.for_each_matching(&filter, usize::MAX, &mut |_| {
            seen += 1;
            seen < 10 // "enough" after 10
        });
        assert_eq!(seen, 10);

        let mut seen = 0;
        store.for_each_matching(&filter, 20, &mut |_| {
            seen += 1;
            true
        });
        assert!(seen < 20, "at most 20 nodes visited, got {seen} messages");
    }

    #[test]
    fn deleting_prunes_the_tree_and_keeps_siblings() {
        let mut store = MemoryRetainedStore::new(10, usize::MAX);
        store.set(msg("a/b/c", "1"));
        store.set(msg("a/b", "2"));
        store.set(msg("a/b/c", ""));
        assert_eq!(payloads(&store, "#"), ["2"]);
        store.set(msg("a/b", ""));
        assert!(store.is_empty());
        assert!(store.root.children.is_empty(), "every branch was pruned");
        assert_eq!(store.bytes(), 0);
    }

    #[test]
    fn deep_topics_dont_overflow_the_stack() {
        let deep = vec!["a"; 30_000].join("/");
        let mut store = MemoryRetainedStore::new(10, usize::MAX);
        store.set(msg(&deep, "x"));
        assert_eq!(payloads(&store, "#").len(), 1);
        drop(store); // iterative Drop
        let _ = TopicName::parse("t"); // keep the import used
    }
}

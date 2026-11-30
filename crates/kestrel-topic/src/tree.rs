//! A subscription tree ("trie"): find every filter that matches a topic
//! without testing each filter one by one.
//!
//! Filters are stored level by level. `sport/+/player1`, `sport/#` and
//! `sport/tennis/player1` share the `sport` node:
//!
//! ```text
//! (root)
//!  └─ "sport"           hash: [sport/#]
//!      ├─ "tennis"
//!      │   └─ "player1" values: [sport/tennis/player1]
//!      └─ +
//!          └─ "player1" values: [sport/+/player1]
//! ```
//!
//! Matching `sport/tennis/player1` walks only the branches that can match:
//! the literal child for the current level, the `+` child, and the `#`
//! values of every node on the way. The cost depends on the topic's depth
//! and the number of *matching* branches, not on how many filters exist.
//!
//! **No recursion.** Topics and filters can have thousands of levels
//! (`a/a/a/...` fits in 65,535 bytes). A recursive walk would use one stack
//! frame per level and could overflow the stack, which aborts the whole
//! broker. Every walk here uses an explicit `Vec` as its stack instead.
//!
//! **A sorted `Vec` per node, not a map.** This crate is `no_std` (ADR-014),
//! so `HashMap` (which lives in `std`: it needs OS randomness for its
//! DoS-resistant hashing) is out. A `BTreeMap` would work, but each map
//! allocates a whole B-tree node (~1.2 KB here) as soon as it holds one key,
//! and most nodes of a topic tree have exactly one child. A `Vec` sorted by
//! level, searched with `binary_search`, costs one element per child
//! (ADR-028). Lookups stay O(log n) and can't be slowed down by keys chosen
//! to collide.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::{TopicFilter, TopicName};

/// One level of a filter, as stored in the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step<'a> {
    Literal(&'a str),
    Plus,
}

/// One node: the filters that pass through this level.
#[derive(Debug)]
struct Node<K, V> {
    /// Literal next levels, e.g. `"tennis"`, sorted by level so lookups can
    /// binary-search. `Box<str>`: the level's bytes, without the spare
    /// capacity a `String` may carry.
    children: Vec<(Box<str>, Node<K, V>)>,
    /// The `+` next level. `Box`: a node can't contain itself directly (its
    /// size would be infinite), so the child lives on the heap.
    plus: Option<Box<Node<K, V>>>,
    /// Values of filters ending in `#` right after this node.
    hash: Values<K, V>,
    /// Values of filters ending exactly at this node.
    values: Values<K, V>,
}

// Written by hand: `#[derive(Default)]` would require `V: Default`, which a
// stored value doesn't need.
impl<K, V> Default for Node<K, V> {
    fn default() -> Self {
        Self {
            children: Vec::new(),
            plus: None,
            hash: Values::default(),
            values: Values::default(),
        }
    }
}

// Freeing a node frees its children, which free theirs... Rust's automatic
// drop glue does that recursively: one stack frame per level. A 30,000-level
// filter would overflow the stack (and abort the broker) just by being
// unsubscribed. So we free the children ourselves, with an explicit stack:
// each node is emptied before it is dropped, so its own drop does nothing deep.
impl<K, V> Drop for Node<K, V> {
    fn drop(&mut self) {
        let mut stack: Vec<Node<K, V>> = Vec::new();
        take_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            take_children(&mut node, &mut stack);
            // `node` is dropped here; it has no children left.
        }
    }
}

/// Moves `node`'s children onto `stack`, leaving `node` childless.
fn take_children<K, V>(node: &mut Node<K, V>, stack: &mut Vec<Node<K, V>>) {
    // `mem::take` swaps in an empty map and hands us the old one.
    stack.extend(
        core::mem::take(&mut node.children)
            .into_iter()
            .map(|(_, child)| child),
    );
    if let Some(plus) = node.plus.take() {
        stack.push(*plus); // `*` moves the node out of its Box
    }
}

impl<K, V> Node<K, V> {
    /// Where `level` is (`Ok(index)`) or would go (`Err(index)`) in the
    /// sorted `children`.
    fn find(&self, level: &str) -> Result<usize, usize> {
        self.children
            .binary_search_by(|(key, _)| key.as_ref().cmp(level))
    }

    fn literal(&self, level: &str) -> Option<&Node<K, V>> {
        let index = self.find(level).ok()?;
        self.children.get(index).map(|(_, node)| node)
    }

    fn child(&self, step: Step<'_>) -> Option<&Node<K, V>> {
        match step {
            Step::Literal(level) => self.literal(level),
            Step::Plus => self.plus.as_deref(),
        }
    }

    fn child_mut(&mut self, step: Step<'_>) -> Option<&mut Node<K, V>> {
        match step {
            Step::Literal(level) => {
                let index = self.find(level).ok()?;
                self.children.get_mut(index).map(|(_, node)| node)
            }
            Step::Plus => self.plus.as_deref_mut(),
        }
    }

    /// The literal child `level`, created (empty) if missing.
    fn literal_or_insert(&mut self, level: &str) -> &mut Node<K, V> {
        let index = match self.find(level) {
            Ok(index) => index,
            Err(index) => {
                // `reserve_exact(1)`: grow by exactly one slot. Plain `insert`
                // would round the first allocation up to 4 slots, and most
                // nodes only ever get one child.
                self.children.reserve_exact(1);
                self.children.insert(index, (level.into(), Node::default()));
                index
            }
        };
        // `index` is in bounds: found, or just inserted there.
        &mut self.children[index].1
    }

    fn remove_child(&mut self, step: Step<'_>) {
        match step {
            Step::Literal(level) => {
                if let Ok(index) = self.find(level) {
                    self.children.remove(index);
                    // Give back spare slots: a node that lost children
                    // shouldn't keep their memory.
                    self.children.shrink_to_fit();
                }
            }
            Step::Plus => self.plus = None,
        }
    }

    /// Nothing stored here and no children.
    fn is_empty(&self) -> bool {
        self.values.is_empty()
            && self.hash.is_empty()
            && self.children.is_empty()
            && self.plus.is_none()
    }

    /// Number of children, literal and `+`.
    fn child_count(&self) -> usize {
        self.children
            .len()
            .saturating_add(usize::from(self.plus.is_some()))
    }
}

/// Splits a filter into its steps and whether it ends with `#`.
/// For shared subscriptions only the part after `$share/{group}/` is used.
/// Up to this many values a node keeps them in a plain `Vec`; beyond it, in
/// a `BTreeMap` (see [`Values`]).
const SMALL_VALUES: usize = 16;

/// The values stored under one filter, each with its key (e.g. the
/// subscriber), so one can be removed without scanning the others.
///
/// Most filters have a handful of subscribers: a small `Vec` of
/// `(key, value)` pairs is the cheapest and fastest for those. But a filter
/// can have tens of thousands (900 clients × 100 shared groups on the same
/// topic, all stored under that topic's node). Removing one from a `Vec` by
/// scanning costs O(n), and doing that for every subscriber when they all
/// disconnect costs O(n²) in the single router task: the Phase 4 security
/// audit froze routing for 8.5 s that way (finding C7). So past
/// [`SMALL_VALUES`] entries the node switches to a `BTreeMap`: insert and
/// remove in O(log n). (`BTreeMap`, not `HashMap`: this crate is `no_std`.)
#[derive(Debug)]
enum Values<K, V> {
    Small(Vec<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for Values<K, V> {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}

impl<K, V> Values<K, V> {
    fn is_empty(&self) -> bool {
        match self {
            Self::Small(list) => list.is_empty(),
            Self::Large(map) => map.is_empty(),
        }
    }

    /// Calls `f` for every value (order unspecified).
    fn for_each(&self, f: &mut impl FnMut(&V)) {
        match self {
            Self::Small(list) => list.iter().for_each(|(_, v)| f(v)),
            Self::Large(map) => map.values().for_each(f),
        }
    }
}

impl<K: Ord, V> Values<K, V> {
    /// Stores `value` under `key`; returns the value it replaced, if any.
    fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self {
            Self::Small(list) => {
                if let Some(slot) = list.iter_mut().find(|(k, _)| *k == key) {
                    return Some(core::mem::replace(&mut slot.1, value));
                }
                if list.len() < SMALL_VALUES {
                    list.push((key, value));
                    return None;
                }
                // Grow into a map: move the pairs over.
                let mut map: BTreeMap<K, V> = core::mem::take(list).into_iter().collect();
                map.insert(key, value);
                *self = Self::Large(map);
                None
            }
            Self::Large(map) => map.insert(key, value),
        }
    }

    /// Removes and returns the value stored under `key`.
    fn remove(&mut self, key: &K) -> Option<V> {
        match self {
            Self::Small(list) => {
                let index = list.iter().position(|(k, _)| k == key)?;
                // `swap_remove` is O(1); the order of values doesn't matter.
                let (_, value) = list.swap_remove(index);
                if list.is_empty() {
                    list.shrink_to_fit();
                }
                Some(value)
            }
            Self::Large(map) => {
                let value = map.remove(key)?;
                // Shrunk well below the threshold: back to a small `Vec`,
                // which also gives the map's nodes back.
                if map.len() <= SMALL_VALUES / 2 {
                    *self = Self::Small(core::mem::take(map).into_iter().collect());
                }
                Some(value)
            }
        }
    }
}

fn steps(filter: &TopicFilter) -> (Vec<Step<'_>>, bool) {
    let mut steps: Vec<Step<'_>> = filter
        .levels()
        .map(|level| match level {
            "+" => Step::Plus,
            other => Step::Literal(other),
        })
        .collect();
    // `#` is always the last level (TopicFilter::parse guarantees it).
    let ends_with_hash = steps.last() == Some(&Step::Literal("#"));
    if ends_with_hash {
        steps.pop();
    }
    (steps, ends_with_hash)
}

/// Topic filters mapped to values, with fast "which filters match this
/// topic?" lookups.
///
/// The same filter may hold several values (one per subscriber, typically).
/// For shared subscriptions (`$share/g/f`) only `f` is stored; callers decide
/// whether to accept them at all.
///
/// ```
/// use kestrel_topic::{SubscriptionTree, TopicFilter, TopicName};
///
/// let mut tree = SubscriptionTree::new();
/// // key: the subscriber; value: what to deliver with (here the same).
/// tree.insert(&TopicFilter::parse("sport/+/player1")?, "alice", "alice");
/// tree.insert(&TopicFilter::parse("sport/#")?, "bob", "bob");
/// tree.insert(&TopicFilter::parse("news/#")?, "carol", "carol");
///
/// let mut found = Vec::new();
/// tree.for_each_match(&TopicName::parse("sport/tennis/player1")?, |v| found.push(*v));
/// found.sort();
/// assert_eq!(found, ["alice", "bob"]);
/// # Ok::<(), kestrel_topic::TopicError>(())
/// ```
#[derive(Debug)]
pub struct SubscriptionTree<K, V> {
    root: Node<K, V>,
    len: usize,
    /// Nodes below the root. Shared prefixes count once: `a/b` and `a/c`
    /// are three nodes (`a`, `b`, `c`). Lets the owner budget real memory.
    nodes: usize,
}

impl<K, V> Default for SubscriptionTree<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SubscriptionTree<K, V> {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: Node::default(),
            len: 0,
            nodes: 0,
        }
    }

    /// Number of nodes in the tree (excluding the root). Each node costs a
    /// roughly fixed amount of memory plus its level's bytes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes
    }

    /// Number of stored values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if nothing is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Stores `value` under `filter` and `key` (e.g. the subscriber). A
    /// value already stored under the same filter and key is replaced and
    /// returned.
    pub fn insert(&mut self, filter: &TopicFilter, key: K, value: V) -> Option<V>
    where
        K: Ord,
    {
        let (steps, ends_with_hash) = steps(filter);
        // Walk down, creating nodes as needed. Iterative: `node` is a mutable
        // reference that moves one level deeper per step.
        let mut node = &mut self.root;
        for step in steps {
            if node.child(step).is_none() {
                self.nodes = self.nodes.saturating_add(1);
            }
            node = match step {
                Step::Literal(level) => node.literal_or_insert(level),
                Step::Plus => node.plus.get_or_insert_with(Box::default),
            };
        }
        let list = if ends_with_hash {
            &mut node.hash
        } else {
            &mut node.values
        };
        let replaced = list.insert(key, value);
        if replaced.is_none() {
            self.len = self.len.saturating_add(1);
        }
        replaced
    }

    /// Removes and returns the value stored under exactly `filter` and
    /// `key`. Empty branches are pruned, so the tree doesn't keep nodes for
    /// filters nobody uses any more. O(depth + log n).
    pub fn remove(&mut self, filter: &TopicFilter, key: &K) -> Option<V>
    where
        K: Ord,
    {
        let (steps, ends_with_hash) = steps(filter);

        // 1. Walk down to the node and take the value out.
        let mut node = &mut self.root;
        for &step in &steps {
            node = node.child_mut(step)?;
        }
        let list = if ends_with_hash {
            &mut node.hash
        } else {
            &mut node.values
        };
        let removed = list.remove(key)?;
        self.len = self.len.saturating_sub(1);

        // 2. Find the highest node on the path that can be deleted: every
        //    node from there down holds nothing except the path itself.
        //    Collect the path first (shared references), then decide.
        let mut path: Vec<&Node<K, V>> = Vec::with_capacity(steps.len().saturating_add(1));
        let mut walk = &self.root;
        path.push(walk);
        for &step in &steps {
            match walk.child(step) {
                Some(next) => {
                    walk = next;
                    path.push(walk);
                }
                None => return Some(removed), // can't happen: we just walked it
            }
        }
        // `prune_from` = depth of the first deletable node (the root, depth 0,
        // is never deleted). Walk upwards from the leaf.
        let mut prune_from = None;
        for depth in (1..path.len()).rev() {
            let Some(node) = path.get(depth) else { break };
            let is_leaf = depth == steps.len();
            let only_path = if is_leaf {
                node.is_empty()
            } else {
                node.values.is_empty() && node.hash.is_empty() && node.child_count() == 1
            };
            if only_path {
                prune_from = Some(depth);
            } else {
                break;
            }
        }

        // 3. Delete that node from its parent (one more walk, mutable).
        if let Some(depth) = prune_from {
            let mut parent = &mut self.root;
            for &step in steps.iter().take(depth.saturating_sub(1)) {
                match parent.child_mut(step) {
                    Some(next) => parent = next,
                    None => return Some(removed),
                }
            }
            if let Some(&step) = steps.get(depth.saturating_sub(1)) {
                parent.remove_child(step);
                // The removed branch is a single path from `depth` to the
                // leaf (that's what made it deletable).
                let removed_nodes = steps.len().saturating_add(1).saturating_sub(depth);
                self.nodes = self.nodes.saturating_sub(removed_nodes);
            }
        }
        Some(removed)
    }

    /// Calls `f` for every value whose filter matches `topic`.
    ///
    /// A value stored under several matching filters is visited once per
    /// filter. Follows MQTT rules: `+` matches one level, `#` matches the
    /// parent level and everything below, and a topic starting with `$`
    /// (e.g. `$SYS/...`) is not matched by a filter starting with `+` or `#`.
    pub fn for_each_match(&self, topic: &TopicName, mut f: impl FnMut(&V)) {
        let levels: Vec<&str> = topic.levels().collect();
        let system = topic.is_system();

        // Explicit stack of (node, number of topic levels consumed so far):
        // a depth-first walk without recursion.
        let mut stack: Vec<(&Node<K, V>, usize)> = alloc::vec![(&self.root, 0)];
        while let Some((node, depth)) = stack.pop() {
            // `$` rule: wildcards in the first level don't match `$` topics.
            let wildcards_allowed = !(depth == 0 && system);

            // `#` here matches this level and everything below it.
            if wildcards_allowed {
                node.hash.for_each(&mut f);
            }
            let Some(level) = levels.get(depth) else {
                // Topic fully consumed: filters ending here match exactly.
                node.values.for_each(&mut f);
                continue;
            };
            let next = depth.saturating_add(1);
            if let Some(child) = node.literal(level) {
                stack.push((child, next));
            }
            if wildcards_allowed && let Some(plus) = node.plus.as_deref() {
                stack.push((plus, next));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matches;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    fn f(s: &str) -> TopicFilter {
        TopicFilter::parse(s).unwrap()
    }

    fn t(s: &str) -> TopicName {
        TopicName::parse(s).unwrap()
    }

    fn found(tree: &SubscriptionTree<u32, u32>, topic: &str) -> Vec<u32> {
        let mut out = Vec::new();
        tree.for_each_match(&t(topic), |v| out.push(*v));
        out.sort_unstable();
        out
    }

    #[test]
    fn spec_examples() {
        let mut tree = SubscriptionTree::new();
        let filters = [
            "sport/tennis/player1", // 0
            "sport/#",              // 1
            "sport/+",              // 2
            "+/+",                  // 3
            "/+",                   // 4
            "#",                    // 5
            "$SYS/#",               // 6
            "+/monitor/Clients",    // 7
            "sport/tennis/+",       // 8
        ];
        for (i, filter) in (0u32..).zip(filters) {
            tree.insert(&f(filter), i, i);
        }
        assert_eq!(found(&tree, "sport/tennis/player1"), [0, 1, 5, 8]);
        assert_eq!(found(&tree, "sport"), [1, 5]); // `#` matches the parent
        assert_eq!(found(&tree, "sport/"), [1, 2, 3, 5]);
        assert_eq!(found(&tree, "/finance"), [3, 4, 5]);
        assert_eq!(found(&tree, "$SYS/monitor/Clients"), [6]); // no `+`/`#` at first level
        assert_eq!(found(&tree, "other"), [5]);
        assert_eq!(tree.len(), 9);
    }

    #[test]
    fn remove_prunes_and_keeps_others() {
        let mut tree = SubscriptionTree::new();
        tree.insert(&f("a/b/c"), 1, 1);
        tree.insert(&f("a/b/c"), 2, 2);
        tree.insert(&f("a/+/c"), 3, 3);
        tree.insert(&f("a/#"), 4, 4);

        assert_eq!(tree.remove(&f("a/b/c"), &2), Some(2));
        assert_eq!(tree.remove(&f("a/b/c"), &2), None);
        assert_eq!(tree.remove(&f("x/y"), &1), None);
        assert_eq!(found(&tree, "a/b/c"), [1, 3, 4]);

        for (filter, v) in [("a/b/c", 1), ("a/+/c", 3), ("a/#", 4)] {
            assert_eq!(tree.remove(&f(filter), &v), Some(v));
        }
        assert!(tree.is_empty());
        assert!(tree.root.is_empty(), "every branch was pruned");
        assert_eq!(tree.node_count(), 0);
    }

    #[test]
    fn node_count_shares_prefixes() {
        let mut tree = SubscriptionTree::new();
        tree.insert(&f("a/b"), 1, 1);
        tree.insert(&f("a/c"), 2, 2);
        tree.insert(&f("a/b"), 3, 3); // same filter: no new node
        tree.insert(&f("a/+/#"), 4, 4);
        assert_eq!(tree.node_count(), 4, "a, b, c, +");
        tree.remove(&f("a/c"), &2);
        assert_eq!(tree.node_count(), 3);
        tree.remove(&f("a/+/#"), &4);
        tree.remove(&f("a/b"), &1);
        assert_eq!(tree.node_count(), 2, "a/b still holds a value");
        tree.remove(&f("a/b"), &3);
        assert_eq!(tree.node_count(), 0);
    }

    #[test]
    fn pruning_stops_at_shared_nodes() {
        let mut tree = SubscriptionTree::new();
        tree.insert(&f("a/b/c/d"), 1, 1);
        tree.insert(&f("a/b"), 2, 2);
        tree.remove(&f("a/b/c/d"), &1);
        // `a/b` holds a value, so only `c/d` below it was removed.
        let b = tree.root.literal("a").unwrap().literal("b").unwrap();
        assert!(b.children.is_empty());
        let mut values = Vec::new();
        b.values.for_each(&mut |v| values.push(*v));
        assert_eq!(values, [2]);
    }

    /// Many subscribers on one filter (e.g. shared groups): the node switches
    /// to a map past `SMALL_VALUES`, back to a `Vec` when it shrinks, and
    /// every insert/remove/match still sees exactly the right values.
    #[test]
    fn many_values_on_one_node() {
        let mut tree = SubscriptionTree::new();
        let n = 1000u32;
        for i in 0..n {
            assert_eq!(tree.insert(&f("a"), i, i), None);
        }
        assert!(matches!(
            tree.root.literal("a").map(|node| &node.values),
            Some(Values::Large(_))
        ));
        assert_eq!(tree.insert(&f("a"), 7, 70), Some(7), "same key replaces");
        assert_eq!(tree.len(), n as usize);
        for i in (0..n).filter(|i| i % 3 != 0) {
            assert_eq!(tree.remove(&f("a"), &i), Some(if i == 7 { 70 } else { i }));
        }
        let expected: Vec<u32> = (0..n).filter(|i| i % 3 == 0).collect();
        assert_eq!(found(&tree, "a"), expected);
        for i in (0..n).filter(|i| i % 3 == 0) {
            assert!(tree.remove(&f("a"), &i).is_some());
        }
        assert!(tree.is_empty());
        assert_eq!(tree.node_count(), 0);
    }

    #[test]
    fn deep_topics_dont_overflow_the_stack() {
        // 30,000 levels: a recursive walk could overflow a 2 MiB stack.
        let deep = vec!["a"; 30_000].join("/");
        let mut tree = SubscriptionTree::new();
        tree.insert(&f(&deep), 1, 1);
        tree.insert(&f("#"), 2, 2);
        assert_eq!(found(&tree, &deep), [1, 2]);
        assert_eq!(tree.remove(&f(&deep), &1), Some(1));
        assert_eq!(tree.len(), 1);
    }

    #[test]
    fn shared_filters_store_the_inner_filter() {
        let mut tree = SubscriptionTree::new();
        tree.insert(&f("$share/g/jobs/#"), 1, 1);
        assert_eq!(found(&tree, "jobs/1"), [1]);
    }

    // Small alphabets so random filters and topics often overlap.
    fn level() -> impl Strategy<Value = String> {
        prop::sample::select(vec!["a", "b", "c", "", "$x"]).prop_map(String::from)
    }

    fn filter_strategy() -> impl Strategy<Value = TopicFilter> {
        (
            prop::collection::vec(prop_oneof![3 => level(), 1 => Just("+".to_string())], 1..5),
            any::<bool>(),
        )
            .prop_filter_map("valid filter", |(levels, hash)| {
                let mut s = levels.join("/");
                if hash {
                    s.push_str("/#");
                }
                if s == "/#" || s.is_empty() {
                    s = "#".into();
                }
                TopicFilter::parse(&s).ok()
            })
    }

    fn topic_strategy() -> impl Strategy<Value = TopicName> {
        prop::collection::vec(level(), 1..6).prop_filter_map("valid topic", |levels| {
            TopicName::parse(&levels.join("/")).ok()
        })
    }

    proptest! {
        /// The tree finds exactly the filters brute-force `matches()` finds.
        #[test]
        fn tree_agrees_with_matches(
            filters in prop::collection::vec(filter_strategy(), 0..30),
            topics in prop::collection::vec(topic_strategy(), 1..10),
        ) {
            let mut tree = SubscriptionTree::new();
            for (i, filter) in (0u32..).zip(&filters) {
                tree.insert(filter, i, i);
            }
            for topic in &topics {
                let mut from_tree = Vec::new();
                tree.for_each_match(topic, |v| from_tree.push(*v));
                from_tree.sort_unstable();
                let brute: Vec<u32> = (0u32..)
                    .zip(&filters)
                    .filter(|(_, filter)| matches(filter, topic))
                    .map(|(i, _)| i)
                    .collect();
                prop_assert_eq!(from_tree, brute, "topic {}", topic);
            }
        }

        /// Removing everything leaves an empty tree with no nodes left.
        #[test]
        fn remove_all_prunes_everything(
            filters in prop::collection::vec(filter_strategy(), 0..30),
        ) {
            let mut tree = SubscriptionTree::new();
            for (i, filter) in (0u32..).zip(&filters) {
                tree.insert(filter, i, i);
            }
            // Remove in a different order than inserted.
            let mut order: BTreeSet<(String, u32)> = BTreeSet::new();
            for (i, filter) in (0u32..).zip(&filters) {
                order.insert((filter.as_str().to_string(), i));
            }
            for (filter, i) in order {
                let removed = tree.remove(&TopicFilter::parse(&filter).unwrap(), &i);
                prop_assert_eq!(removed, Some(i));
            }
            prop_assert!(tree.is_empty());
            prop_assert!(tree.root.is_empty());
        }
    }
}

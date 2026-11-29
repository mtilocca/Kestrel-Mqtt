//! Client identifiers for clients that connect with an empty one.
//!
//! MQTT 5 lets a client send a zero-length Client Identifier; the server then
//! picks a unique one and returns it as Assigned Client Identifier.
//!
//! Format: `kestrel-{pid}-{start}-{n}` (hex), where `start` is the process
//! start time and `n` a counter. Unique within one broker process, and very
//! unlikely to repeat across restarts. Not secret and not unguessable: it is
//! an identifier, not a credential. (Phase 4 persistent sessions may want a
//! random component; revisit then.)

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Counter shared by all connection tasks. Atomic, so tasks running on
/// different threads can increment it without a lock.
static NEXT: AtomicU64 = AtomicU64::new(0);

/// Computed once, the first time an id is needed.
static PREFIX: OnceLock<String> = OnceLock::new();

/// Returns a new, unique client identifier.
pub(crate) fn assign() -> String {
    let prefix = PREFIX.get_or_init(|| {
        let start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        format!("kestrel-{:x}-{start:x}", std::process::id())
    });
    // `Relaxed`: we only need each call to get a different number, not any
    // ordering with other memory operations.
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{n:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_short() {
        let a = assign();
        let b = assign();
        assert_ne!(a, b);
        assert!(a.starts_with("kestrel-"));
        assert!(a.len() <= 64, "{a} is short enough for any client");
    }
}

//! Client identifiers for clients that connect with an empty one.
//!
//! MQTT 5 lets a client send a zero-length Client Identifier; the server then
//! picks a unique one and returns it as Assigned Client Identifier.
//!
//! **Unguessable, on purpose (ADR-039).** A client id is also the key to its
//! persistent session: whoever connects with it (Clean Start 0) resumes that
//! session, its subscriptions and its queued messages. The first version
//! used `kestrel-{pid}-{start}-{counter}`: an attacker who got one assigned id
//! could compute the previous and the next one, read another client's queued
//! messages, or plant a session for the next client (Phase 4 security audit,
//! finding C1, reproduced). Now the id carries 128 bits from the operating
//! system's random number generator, so it can't be guessed.
//!
//! Format: `kestrel-` + 32 hex digits (40 characters). Until Phase 6 binds
//! sessions to an authenticated identity, the id itself is the only secret
//! protecting a persistent session; after that it's just an identifier.

/// Returns a new, unguessable client identifier, or `None` if the operating
/// system can't provide randomness (then the CONNECT is refused rather than
/// handing out a predictable id).
pub(crate) fn assign() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    let mut id = String::with_capacity(8 + 32);
    id.push_str("kestrel-");
    for byte in bytes {
        // `write!` to a String can't fail; format each byte as two hex digits.
        use std::fmt::Write as _;
        let _ = write!(id, "{byte:02x}");
    }
    Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique_random_and_short() {
        let ids: HashSet<String> = (0..1000).map(|_| assign().unwrap()).collect();
        assert_eq!(ids.len(), 1000, "no repeats");
        for id in &ids {
            assert!(id.starts_with("kestrel-"));
            assert_eq!(id.len(), 40, "{id}: prefix + 128 bits in hex");
            assert!(id[8..].chars().all(|c| c.is_ascii_hexdigit()));
        }
    }

    /// The old ids were `prefix-counter`: knowing one gave the next. Now two
    /// consecutive ids share nothing beyond the fixed prefix.
    #[test]
    fn consecutive_ids_are_unrelated() {
        let a = assign().unwrap();
        let b = assign().unwrap();
        let common = a[8..]
            .chars()
            .zip(b[8..].chars())
            .take_while(|(x, y)| x == y)
            .count();
        assert!(common < 8, "{a} vs {b}");
    }
}

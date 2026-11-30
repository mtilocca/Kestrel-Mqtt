//! Per-address limits: connection counts, connection rate, and the backoff
//! after failed logins (ADR-053, ADR-066).
//!
//! All three are keyed by [`ip_key`]: an IPv4 address as is, an IPv6
//! address by its **/64 network**. One IPv6 host usually owns a whole /64
//! (SLAAC, privacy addresses), so counting single IPv6 addresses would let
//! it spread over 2^64 "different" peers.
//!
//! Every map here is bounded: entries disappear when their count drops to
//! zero or their window has passed, and when a map is full of live entries
//! a new key is simply not tracked (the global limits still apply). An
//! attacker with many addresses can't make the broker's memory grow.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// The key a peer is counted under: IPv4 as is (also when written as an
/// IPv4-mapped IPv6 address, `::ffff:1.2.3.4`), IPv6 by its /64 prefix.
#[must_use]
pub fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            // Keep the top 64 bits (the network), zero the interface id.
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        },
    }
}

/// `lock()` fails only if another thread panicked while holding the lock
/// ("poisoned"). These maps stay consistent either way (each update is one
/// step), so we take the data back instead of spreading the panic.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Connection counts per address
// ---------------------------------------------------------------------------

/// Open connections per [`ip_key`], for `max_connections_per_ip`.
///
/// A plain `Mutex<HashMap>`: touched twice per connection (accept and
/// close), never on the message path. The map only holds keys with at least
/// one open connection, so its size is bounded by `max_connections`.
#[derive(Debug)]
pub(crate) struct IpSlots {
    max: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

/// One connection's claim on its address's count; gives it back when dropped.
#[derive(Debug)]
pub(crate) struct IpSlot {
    slots: Arc<IpSlots>,
    key: IpAddr,
}

impl IpSlots {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            max,
            counts: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlot> {
        let key = ip_key(ip);
        let mut counts = lock(&self.counts);
        let count = counts.entry(key).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(IpSlot {
            slots: Arc::clone(self),
            key,
        })
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        lock(&self.counts).len()
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut counts = lock(&self.slots.counts);
        if let Some(count) = counts.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Connection rate per address
// ---------------------------------------------------------------------------

/// "At most `max` new connections per `period`", e.g. `20/10s`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionRate {
    /// Connections allowed in one period.
    pub max: u32,
    /// The period.
    pub per: Duration,
}

/// Counts new connections per [`ip_key`] in fixed windows of
/// [`ConnectionRate::per`]. Checked at accept, before the TLS handshake, so
/// a peer reconnecting in a loop costs us almost nothing.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    rate: ConnectionRate,
    windows: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimiter {
    /// Addresses tracked at once. Past it (only with a flood from many
    /// addresses), new ones aren't rate limited; the other limits still apply.
    const MAX_TRACKED: usize = 16 * 1024;

    pub(crate) fn new(rate: ConnectionRate) -> Self {
        Self {
            rate,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// May `ip` open another connection now? Counts it if yes.
    pub(crate) fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let key = ip_key(ip);
        let per = self.rate.per;
        let mut windows = lock(&self.windows);
        if windows.len() >= Self::MAX_TRACKED && !windows.contains_key(&key) {
            windows.retain(|_, (start, _)| now.duration_since(*start) < per);
            if windows.len() >= Self::MAX_TRACKED {
                return true;
            }
        }
        let (start, count) = windows.entry(key).or_insert((now, 0));
        if now.duration_since(*start) >= per {
            *start = now; // a new window
            *count = 0;
        }
        if *count >= self.rate.max {
            return false;
        }
        *count += 1;
        true
    }
}

// ---------------------------------------------------------------------------
// Backoff after failed logins
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Failures {
    count: u32,
    blocked_until: Instant,
}

/// After each failed login, the key (an address or a username) is blocked
/// for `base`, then 2 × `base`, 4 × … up to `max`. While blocked, a login
/// attempt is refused at once (CONNACK 0x9F) **without** checking the
/// password, so an attacker gets no answer about any guess and the broker
/// spends no Argon2 time on it. A success forgets the key; so does a quiet
/// period (10 × `max` after the block ended).
#[derive(Debug)]
pub(crate) struct FailureBackoff<K> {
    base: Duration,
    max: Duration,
    entries: Mutex<HashMap<K, Failures>>,
}

impl<K: Hash + Eq + Clone> FailureBackoff<K> {
    const MAX_TRACKED: usize = 16 * 1024;

    pub(crate) fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max: max.max(base),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn forget_after(&self) -> Duration {
        self.max.saturating_mul(10)
    }

    /// Still blocked? (`Some(remaining)`)
    pub(crate) fn blocked(&self, key: &K, now: Instant) -> Option<Duration> {
        let entries = lock(&self.entries);
        let failures = entries.get(key)?;
        (now < failures.blocked_until).then(|| failures.blocked_until - now)
    }

    /// Records a failed login; returns how long the key is blocked now.
    pub(crate) fn failure(&self, key: &K, now: Instant) -> Duration {
        let forget = self.forget_after();
        let mut entries = lock(&self.entries);
        if entries.len() >= Self::MAX_TRACKED && !entries.contains_key(key) {
            entries.retain(|_, f| now < f.blocked_until + forget);
            if entries.len() >= Self::MAX_TRACKED {
                return Duration::ZERO; // full of live entries: not tracked
            }
        }
        let failures = entries.entry(key.clone()).or_insert(Failures {
            count: 0,
            blocked_until: now,
        });
        if now >= failures.blocked_until + forget {
            failures.count = 0; // quiet long enough: start over
        }
        failures.count = failures.count.saturating_add(1);
        // base × 2^(count - 1), computed without overflow: past 2^20 the cap
        // has long been reached anyway.
        let doublings = failures.count.saturating_sub(1).min(20);
        let delay = self.base.saturating_mul(1 << doublings).min(self.max);
        failures.blocked_until = now + delay;
        delay
    }

    /// A successful login: forget the key.
    pub(crate) fn success(&self, key: &K) {
        lock(&self.entries).remove(key);
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        lock(&self.entries).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_counts_per_64_and_mapped_v4_as_v4() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::7".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b), "same /64");
        assert_ne!(ip_key(a), ip_key(other), "different /64");
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        assert_eq!(ip_key(mapped), IpAddr::from([10, 1, 2, 3]));
        assert_eq!(ip_key([10, 1, 2, 3].into()), IpAddr::from([10, 1, 2, 3]));
    }

    #[test]
    fn ip_slots_count_per_64() {
        let slots = Arc::new(IpSlots::new(2));
        let one = slots.try_acquire("2001:db8::1".parse().unwrap()).unwrap();
        let _two = slots.try_acquire("2001:db8::2".parse().unwrap()).unwrap();
        assert!(
            slots.try_acquire("2001:db8::3".parse().unwrap()).is_none(),
            "a third address in the same /64 is over the limit"
        );
        assert!(
            slots
                .try_acquire("2001:db8:0:1::1".parse().unwrap())
                .is_some()
        );
        drop(one);
        assert!(slots.try_acquire("2001:db8::9".parse().unwrap()).is_some());
    }

    #[test]
    fn ip_slots_count_and_release() {
        let slots = Arc::new(IpSlots::new(2));
        let a: IpAddr = [10, 0, 0, 1].into();
        let b: IpAddr = [10, 0, 0, 2].into();
        let first = slots.try_acquire(a).unwrap();
        let _second = slots.try_acquire(a).unwrap();
        assert!(
            slots.try_acquire(a).is_none(),
            "third from the same IP refused"
        );
        assert!(slots.try_acquire(b).is_some(), "other IPs unaffected");
        drop(first);
        assert!(
            slots.try_acquire(a).is_some(),
            "a closed connection frees its slot"
        );
    }

    #[test]
    fn ip_slots_map_shrinks_back() {
        let slots = Arc::new(IpSlots::new(1));
        drop(slots.try_acquire([192, 168, 1, 9].into()).unwrap());
        assert_eq!(
            slots.tracked(),
            0,
            "no entry left for an IP with no connections"
        );
    }

    #[test]
    fn rate_limit_per_window() {
        let limiter = RateLimiter::new(ConnectionRate {
            max: 3,
            per: Duration::from_secs(10),
        });
        let ip: IpAddr = [10, 0, 0, 1].into();
        let t0 = Instant::now();
        assert!((0..3).all(|_| limiter.allow(ip, t0)));
        assert!(
            !limiter.allow(ip, t0 + Duration::from_secs(9)),
            "4th in the window"
        );
        assert!(
            limiter.allow([10, 0, 0, 2].into(), t0),
            "other address unaffected"
        );
        assert!(
            limiter.allow(ip, t0 + Duration::from_secs(10)),
            "new window"
        );
    }

    #[test]
    fn backoff_doubles_up_to_the_cap_and_resets_on_success() {
        let backoff = FailureBackoff::new(Duration::from_secs(1), Duration::from_secs(8));
        let t0 = Instant::now();
        let key = "alice".to_owned();
        assert_eq!(backoff.blocked(&key, t0), None);
        let delays: Vec<u64> = (0..6)
            .map(|_| backoff.failure(&key, t0).as_secs())
            .collect();
        assert_eq!(delays, [1, 2, 4, 8, 8, 8]);
        assert!(backoff.blocked(&key, t0 + Duration::from_secs(7)).is_some());
        assert!(backoff.blocked(&key, t0 + Duration::from_secs(8)).is_none());
        backoff.success(&key);
        assert_eq!(backoff.failure(&key, t0).as_secs(), 1, "success forgot it");
        // A long quiet period forgets it too.
        let later = t0 + Duration::from_secs(1 + 80);
        assert_eq!(backoff.failure(&key, later).as_secs(), 1);
    }

    #[test]
    fn backoff_map_is_bounded() {
        let backoff = FailureBackoff::new(Duration::from_secs(1), Duration::from_secs(1));
        let t0 = Instant::now();
        for n in 0..FailureBackoff::<u32>::MAX_TRACKED {
            backoff.failure(&u32::try_from(n).unwrap(), t0);
        }
        assert_eq!(
            backoff.failure(&u32::MAX, t0),
            Duration::ZERO,
            "full: not tracked"
        );
        assert_eq!(backoff.tracked(), FailureBackoff::<u32>::MAX_TRACKED);
        // After the forget period, old entries make room.
        assert_eq!(
            backoff.failure(&u32::MAX, t0 + Duration::from_secs(12)),
            Duration::from_secs(1)
        );
        assert_eq!(backoff.tracked(), 1);
    }
}

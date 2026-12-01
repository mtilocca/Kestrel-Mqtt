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

use std::collections::{HashMap, HashSet};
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
// Backoff after failed logins (ADR-068)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Failures {
    count: u32,
    blocked_until: Instant,
    last: Instant,
}

/// Failures are counted per key (an address, a username, or both together).
/// Below `threshold` failures nothing is blocked; from then on each failure
/// blocks the key for `base`, 2 × `base`, 4 × … up to `max`. A key is
/// forgotten once its block is over and it has been quiet for
/// [`COUNT_WINDOW`] (so "10 failures" means roughly "10 in a minute").
#[derive(Debug)]
pub(crate) struct FailureBackoff<K> {
    threshold: u32,
    base: Duration,
    max: Duration,
    entries: Mutex<HashMap<K, Failures>>,
}

/// How long a key's failures are remembered after its last one.
const COUNT_WINDOW: Duration = Duration::from_secs(60);

impl<K: Hash + Eq + Clone> FailureBackoff<K> {
    const MAX_TRACKED: usize = 16 * 1024;

    pub(crate) fn new(threshold: u32, base: Duration, max: Duration) -> Self {
        Self {
            threshold: threshold.max(1),
            base,
            max: max.max(base),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn forgotten(f: &Failures, now: Instant) -> bool {
        now >= f.blocked_until.max(f.last + COUNT_WINDOW)
    }

    /// Still blocked? (`Some(remaining)`)
    pub(crate) fn blocked(&self, key: &K, now: Instant) -> Option<Duration> {
        let entries = lock(&self.entries);
        let failures = entries.get(key)?;
        (now < failures.blocked_until).then(|| failures.blocked_until - now)
    }

    /// Counts a failure; returns how long the key is blocked now (zero
    /// below the threshold, or when the map is full of live entries).
    pub(crate) fn failure(&self, key: &K, now: Instant) -> Duration {
        let mut entries = lock(&self.entries);
        if entries.len() >= Self::MAX_TRACKED && !entries.contains_key(key) {
            entries.retain(|_, f| !Self::forgotten(f, now));
            if entries.len() >= Self::MAX_TRACKED {
                return Duration::ZERO; // full of live entries: not tracked
            }
        }
        let failures = entries.entry(key.clone()).or_insert(Failures {
            count: 0,
            blocked_until: now,
            last: now,
        });
        if Self::forgotten(failures, now) {
            failures.count = 0; // quiet long enough: start over
        }
        failures.count = failures.count.saturating_add(1);
        failures.last = now;
        if failures.count < self.threshold {
            return Duration::ZERO;
        }
        // base × 2^(count - threshold), without overflow: past 2^20 the cap
        // has long been reached anyway.
        let doublings = (failures.count - self.threshold).min(20);
        let delay = self.base.saturating_mul(1 << doublings).min(self.max);
        failures.blocked_until = now + delay;
        delay
    }

    /// Takes back one counted failure (an attempt counted in advance that
    /// turned out to be a success).
    pub(crate) fn forgive(&self, key: &K) {
        let mut entries = lock(&self.entries);
        if let Some(failures) = entries.get_mut(key) {
            failures.count = failures.count.saturating_sub(1);
            if failures.count == 0 {
                entries.remove(key);
            }
        }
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

/// Failures before a block starts, per key kind (ADR-068).
/// * (address, username): a few typos are fine; a script guessing one
///   user's password from one address is slowed down from the 3rd failure.
/// * username, from any address: from the 5th failure, that user's logins
///   are throttled everywhere (a distributed guess).
/// * address, any username: from the 10th failure within a minute, a coarse
///   throttle for the whole address (one host spraying many usernames).
const PAIR_THRESHOLD: u32 = 3;
const USER_THRESHOLD: u32 = 5;
const ADDRESS_THRESHOLD: u32 = 10;

/// Why a login wasn't even checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// What is blocked: "user from this address", "user", "address", or a
    /// check already running for this user from this address.
    pub why: &'static str,
    /// Until the block ends (zero for "already running").
    pub remaining: Duration,
}

/// Decides whether a password login may be checked, and keeps the counts.
///
/// **Race-free (M1).** [`admit`](Self::admit) counts the attempt as a
/// failure *before* the password is hashed and marks it "in flight":
/// * a second attempt for the same user from the same address while the
///   first is being checked is refused at once;
/// * parallel attempts for one user from many addresses, or for many users
///   from one address, see the counts of the ones before them, so at most
///   `USER_THRESHOLD` / `ADDRESS_THRESHOLD` of them are ever hashed;
/// * a connection dropped mid-check still counts as a failure.
///
/// A success gives the counted failure back.
#[derive(Debug)]
pub(crate) struct LoginLimiter {
    pair: FailureBackoff<(Option<IpAddr>, String)>,
    user: FailureBackoff<String>,
    address: FailureBackoff<IpAddr>,
    /// (address, user) pairs being checked right now. Bounded by the
    /// connections in a handshake (`max_handshaking`).
    in_flight: Mutex<HashSet<(Option<IpAddr>, String)>>,
}

/// One admitted login attempt. Dropping it ends the "in flight" mark;
/// [`succeeded`](Self::succeeded) also gives back its counted failure.
#[derive(Debug)]
pub(crate) struct Attempt<'a> {
    limiter: &'a LoginLimiter,
    key: (Option<IpAddr>, String),
}

impl LoginLimiter {
    pub(crate) fn new(base: Duration, max: Duration) -> Self {
        Self {
            pair: FailureBackoff::new(PAIR_THRESHOLD, base, max),
            user: FailureBackoff::new(USER_THRESHOLD, base, max),
            address: FailureBackoff::new(ADDRESS_THRESHOLD, base, max),
            in_flight: Mutex::new(HashSet::new()),
        }
    }

    /// May this login be checked now? If yes, it is already counted.
    pub(crate) fn admit(
        &self,
        ip: Option<IpAddr>,
        user: &str,
        now: Instant,
    ) -> Result<Attempt<'_>, Refusal> {
        let ip = ip.map(ip_key);
        let key = (ip, user.to_owned());
        // One lock around check-and-mark: two attempts can't both pass.
        let mut in_flight = lock(&self.in_flight);
        if in_flight.contains(&key) {
            return Err(Refusal {
                why: "a check for this user from this address is running",
                remaining: Duration::ZERO,
            });
        }
        let blocked = [
            ("user from this address", self.pair.blocked(&key, now)),
            ("user", self.user.blocked(&key.1, now)),
            ("address", ip.and_then(|a| self.address.blocked(&a, now))),
        ];
        if let Some((why, Some(remaining))) = blocked.into_iter().find(|(_, b)| b.is_some()) {
            return Err(Refusal { why, remaining });
        }
        // Count it now (a pending failure); `succeeded` takes it back.
        self.pair.failure(&key, now);
        self.user.failure(&key.1, now);
        if let Some(a) = ip {
            self.address.failure(&a, now);
        }
        in_flight.insert(key.clone());
        Ok(Attempt { limiter: self, key })
    }
}

impl Attempt<'_> {
    /// The password was right: forget this user's failures here and
    /// everywhere, and take back the one counted for the address.
    pub(crate) fn succeeded(self) {
        self.limiter.pair.success(&self.key);
        self.limiter.user.success(&self.key.1);
        if let Some(a) = self.key.0 {
            self.limiter.address.forgive(&a);
        }
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        lock(&self.limiter.in_flight).remove(&self.key);
    }
}

/// "At most one INFO line per key per period, the rest at debug": keeps an
/// attacker from flooding the log. Bounded like the maps above.
#[derive(Debug)]
pub(crate) struct LogEvery<K> {
    period: Duration,
    last: Mutex<HashMap<K, Instant>>,
}

impl<K: Hash + Eq + Clone> LogEvery<K> {
    const MAX: usize = 1024;

    pub(crate) fn new(period: Duration) -> Self {
        Self {
            period,
            last: Mutex::new(HashMap::new()),
        }
    }

    /// `true` = log this one at INFO.
    pub(crate) fn due(&self, key: &K, now: Instant) -> bool {
        let mut last = lock(&self.last);
        if let Some(at) = last.get(key)
            && now.duration_since(*at) < self.period
        {
            return false;
        }
        if last.len() >= Self::MAX && !last.contains_key(key) {
            let period = self.period;
            last.retain(|_, at| now.duration_since(*at) < period);
            if last.len() >= Self::MAX {
                return false;
            }
        }
        last.insert(key.clone(), now);
        true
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
    fn backoff_starts_at_the_threshold_doubles_and_caps() {
        let backoff = FailureBackoff::new(3, Duration::from_secs(1), Duration::from_secs(8));
        let t0 = Instant::now();
        let key = "alice".to_owned();
        assert_eq!(backoff.blocked(&key, t0), None);
        let delays: Vec<u64> = (0..7)
            .map(|_| backoff.failure(&key, t0).as_secs())
            .collect();
        assert_eq!(delays, [0, 0, 1, 2, 4, 8, 8], "nothing below the threshold");
        assert!(backoff.blocked(&key, t0 + Duration::from_secs(7)).is_some());
        assert!(backoff.blocked(&key, t0 + Duration::from_secs(8)).is_none());
        backoff.success(&key);
        assert_eq!(backoff.tracked(), 0, "success forgot it");
        // Failures more than a minute apart don't add up.
        let t1 = t0 + Duration::from_secs(100);
        backoff.failure(&key, t1);
        backoff.failure(&key, t1 + Duration::from_secs(30));
        assert_eq!(
            backoff.failure(&key, t1 + Duration::from_secs(120)),
            Duration::ZERO
        );
        // `forgive` takes back exactly one.
        backoff.forgive(&key);
        assert_eq!(backoff.tracked(), 0);
    }

    #[test]
    fn backoff_map_is_bounded() {
        let backoff = FailureBackoff::new(1, Duration::from_secs(1), Duration::from_secs(1));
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
        // Once quiet for the counting window, old entries make room.
        assert_eq!(
            backoff.failure(&u32::MAX, t0 + Duration::from_secs(61)),
            Duration::from_secs(1)
        );
        assert_eq!(backoff.tracked(), 1);
    }

    fn limiter() -> LoginLimiter {
        LoginLimiter::new(Duration::from_secs(1), Duration::from_secs(60))
    }

    const IP_A: [u8; 4] = [10, 0, 0, 1];
    const IP_B: [u8; 4] = [10, 0, 0, 2];

    /// F1: one failure blocks nobody, a typo can be corrected at once.
    #[test]
    fn one_failure_blocks_nothing() {
        let l = limiter();
        let t0 = Instant::now();
        drop(l.admit(Some(IP_A.into()), "alice", t0).unwrap()); // a wrong password
        assert!(l.admit(Some(IP_A.into()), "bob", t0).is_ok(), "other users");
        let retry = l.admit(Some(IP_A.into()), "alice", t0).unwrap();
        retry.succeeded();
        assert!(l.admit(Some(IP_A.into()), "alice", t0).is_ok());
    }

    #[test]
    fn thresholds_per_pair_user_and_address() {
        let l = limiter();
        let t0 = Instant::now();
        // 3 failures for alice from A: alice from A is blocked, alice from B
        // and bob from A are not.
        for _ in 0..3 {
            drop(l.admit(Some(IP_A.into()), "alice", t0).unwrap());
        }
        assert_eq!(
            l.admit(Some(IP_A.into()), "alice", t0).unwrap_err().why,
            "user from this address"
        );
        assert!(l.admit(Some(IP_B.into()), "alice", t0).is_ok()); // 4th for alice
        assert!(l.admit(Some(IP_A.into()), "bob", t0).is_ok());
        // 5th failure for alice anywhere: alice is throttled everywhere.
        drop(l.admit(Some([10, 0, 0, 3].into()), "alice", t0).unwrap());
        assert_eq!(
            l.admit(Some([10, 0, 0, 4].into()), "alice", t0)
                .unwrap_err()
                .why,
            "user"
        );
        // An address spraying usernames: coarse throttle at the 10th.
        let l = limiter();
        for n in 0..10 {
            drop(l.admit(Some(IP_B.into()), &format!("u{n}"), t0).unwrap());
        }
        assert_eq!(
            l.admit(Some(IP_B.into()), "z", t0).unwrap_err().why,
            "address"
        );
        assert!(
            l.admit(Some(IP_A.into()), "z", t0).is_ok(),
            "only that address"
        );
        // ...and it ends.
        assert!(
            l.admit(Some(IP_B.into()), "z", t0 + Duration::from_secs(2))
                .is_ok()
        );
    }

    /// M1: parallel guesses can't slip past the counts.
    #[test]
    fn parallel_attempts_are_bounded() {
        let l = limiter();
        let t0 = Instant::now();
        // 15 at once for one user from one address: one is checked.
        let same: Vec<_> = (0..15)
            .filter_map(|_| l.admit(Some(IP_A.into()), "alice", t0).ok())
            .collect();
        assert_eq!(same.len(), 1);
        drop(same);
        // 15 at once for one user from 15 addresses: at most 5 (minus the 1
        // above) before the per-user throttle.
        let spread: Vec<_> = (0..15u8)
            .filter_map(|n| l.admit(Some([10, 1, 0, n].into()), "alice", t0).ok())
            .collect();
        assert_eq!(spread.len(), 4);
    }

    #[test]
    fn log_every_is_rate_limited_and_bounded() {
        let log = LogEvery::new(Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(log.due(&"a", t0));
        assert!(!log.due(&"a", t0 + Duration::from_secs(9)));
        assert!(log.due(&"b", t0));
        assert!(log.due(&"a", t0 + Duration::from_secs(10)));
    }
}

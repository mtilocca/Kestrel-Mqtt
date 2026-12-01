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

    /// Completed failures counted for the key (0 once forgotten), and how
    /// long it is still blocked, if it is.
    pub(crate) fn state(&self, key: &K, now: Instant) -> (u32, Option<Duration>) {
        let entries = lock(&self.entries);
        match entries.get(key) {
            Some(f) if !Self::forgotten(f, now) => (
                f.count,
                (now < f.blocked_until).then(|| f.blocked_until - now),
            ),
            _ => (0, None),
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

/// Why a login wasn't even checked: earlier attempts really failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// What is throttled: "this user from this address", "this user" or
    /// "this address".
    pub what: &'static str,
    /// Failed attempts counted for it (in the counting window).
    pub failures: u32,
    /// Until the block ends.
    pub remaining: Duration,
}

type PairKey = (Option<IpAddr>, String);

/// Attempts being checked right now, per key. Entries go away at zero, so
/// the maps are bounded by the connections in a handshake.
#[derive(Debug, Default)]
struct Pending {
    pair: HashMap<PairKey, u32>,
    user: HashMap<String, u32>,
    address: HashMap<IpAddr, u32>,
}

fn pending_of<K: Hash + Eq>(map: &HashMap<K, u32>, key: &K) -> u32 {
    map.get(key).copied().unwrap_or(0)
}

fn add_pending<K: Hash + Eq + Clone>(map: &mut HashMap<K, u32>, key: &K) {
    *map.entry(key.clone()).or_insert(0) += 1;
}

fn remove_pending<K: Hash + Eq>(map: &mut HashMap<K, u32>, key: &K) {
    if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

/// Decides whether a password login may be checked, and keeps the counts.
///
/// **Race-free (M1), without refusing honest logins (ADR-068).** An
/// attempt being checked counts as a *pending failure*: a new attempt is
/// checked at once only while "completed failures + pending attempts" stay
/// below each key's threshold, so even if every pending one turns out
/// wrong, no key overshoots. Otherwise the new attempt **waits** (bounded
/// by the connection's CONNECT deadline) until an earlier one finishes:
/// * if the earlier ones were right, their pending counts go away and the
///   waiting login is checked: 10 simultaneous correct logins of one user
///   from one address all succeed, a few at a time;
/// * if they were wrong, their failures are recorded, the key is blocked,
///   and the waiting login is refused without hashing: 15 simultaneous
///   wrong guesses cost at most `PAIR_THRESHOLD` Argon2 runs.
///
/// Only completed failures refuse a login, so the refusal is always true.
/// A connection dropped mid-check counts as a failure.
#[derive(Debug)]
pub(crate) struct LoginLimiter {
    pair: FailureBackoff<PairKey>,
    user: FailureBackoff<String>,
    address: FailureBackoff<IpAddr>,
    pending: Mutex<Pending>,
    /// Woken whenever an attempt finishes.
    finished: tokio::sync::Notify,
}

/// One admitted login attempt. [`finish`](Self::finish) records its result;
/// dropped without it (the connection gave up), it counts as a failure.
#[derive(Debug)]
pub(crate) struct Attempt<'a> {
    limiter: &'a LoginLimiter,
    key: PairKey,
    succeeded: bool,
}

impl LoginLimiter {
    pub(crate) fn new(base: Duration, max: Duration) -> Self {
        Self {
            pair: FailureBackoff::new(PAIR_THRESHOLD, base, max),
            user: FailureBackoff::new(USER_THRESHOLD, base, max),
            address: FailureBackoff::new(ADDRESS_THRESHOLD, base, max),
            pending: Mutex::new(Pending::default()),
            finished: tokio::sync::Notify::new(),
        }
    }

    /// Room for one more pending attempt on a key with `failures` completed
    /// failures and `pending` running ones? Below the threshold: as many as
    /// keep the total under it. At or past it (its block is over): one at a
    /// time, whose failure blocks it again for twice as long.
    fn room(threshold: u32, failures: u32, pending: u32) -> bool {
        let allowed = if failures >= threshold {
            1
        } else {
            threshold - failures
        };
        pending < allowed
    }

    /// Waits until this login may be checked (counted as pending), or
    /// refuses it because earlier attempts failed. The caller bounds the
    /// wait (the authentication runs inside the CONNECT deadline).
    pub(crate) async fn admit(
        &self,
        ip: Option<IpAddr>,
        user: &str,
    ) -> Result<Attempt<'_>, Refusal> {
        let ip = ip.map(ip_key);
        let key = (ip, user.to_owned());
        loop {
            // Register for the wake-up *before* checking, so an attempt
            // finishing in between can't be missed.
            let notified = self.finished.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let now = Instant::now();
                let mut pending = lock(&self.pending);
                let pair = self.pair.state(&key, now);
                let user = self.user.state(&key.1, now);
                let address = ip.map(|a| self.address.state(&a, now));
                for (what, state) in [
                    ("this user from this address", Some(pair)),
                    ("this user", Some(user)),
                    ("this address", address),
                ] {
                    if let Some((failures, Some(remaining))) = state {
                        return Err(Refusal {
                            what,
                            failures,
                            remaining,
                        });
                    }
                }
                let fits = Self::room(PAIR_THRESHOLD, pair.0, pending_of(&pending.pair, &key))
                    && Self::room(USER_THRESHOLD, user.0, pending_of(&pending.user, &key.1))
                    && ip.zip(address).is_none_or(|(a, (failures, _))| {
                        Self::room(
                            ADDRESS_THRESHOLD,
                            failures,
                            pending_of(&pending.address, &a),
                        )
                    });
                if fits {
                    add_pending(&mut pending.pair, &key);
                    add_pending(&mut pending.user, &key.1);
                    if let Some(a) = ip {
                        add_pending(&mut pending.address, &a);
                    }
                    return Ok(Attempt {
                        limiter: self,
                        key,
                        succeeded: false,
                    });
                }
            }
            notified.await; // an earlier attempt finished: look again
        }
    }
}

impl Attempt<'_> {
    /// Records the result: a success forgets this user's failures (here and
    /// everywhere; the address keeps its own), a failure counts everywhere.
    pub(crate) fn finish(mut self, ok: bool) {
        self.succeeded = ok;
        // Drop does the rest.
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let limiter = self.limiter;
        let now = Instant::now();
        {
            let mut pending = lock(&limiter.pending);
            if self.succeeded {
                limiter.pair.success(&self.key);
                limiter.user.success(&self.key.1);
            } else {
                limiter.pair.failure(&self.key, now);
                limiter.user.failure(&self.key.1, now);
                if let Some(a) = self.key.0 {
                    limiter.address.failure(&a, now);
                }
            }
            remove_pending(&mut pending.pair, &self.key);
            remove_pending(&mut pending.user, &self.key.1);
            if let Some(a) = self.key.0 {
                remove_pending(&mut pending.address, &a);
            }
        }
        limiter.finished.notify_waiters();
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
        assert_eq!(backoff.state(&key, t0), (0, None));
        let delays: Vec<u64> = (0..7)
            .map(|_| backoff.failure(&key, t0).as_secs())
            .collect();
        assert_eq!(delays, [0, 0, 1, 2, 4, 8, 8], "nothing below the threshold");
        assert_eq!(
            backoff.state(&key, t0 + Duration::from_secs(7)),
            (7, Some(Duration::from_secs(1)))
        );
        assert_eq!(backoff.state(&key, t0 + Duration::from_secs(8)), (7, None));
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
        assert_eq!(backoff.state(&key, t1 + Duration::from_secs(120)).0, 1);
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

    async fn fail(l: &LoginLimiter, ip: [u8; 4], user: &str) {
        l.admit(Some(ip.into()), user).await.unwrap().finish(false);
    }

    /// F1: one failure blocks nobody, a typo can be corrected at once.
    #[tokio::test]
    async fn one_failure_blocks_nothing() {
        let l = limiter();
        fail(&l, IP_A, "alice").await; // a wrong password
        assert!(
            l.admit(Some(IP_A.into()), "bob").await.is_ok(),
            "other users"
        );
        l.admit(Some(IP_A.into()), "alice")
            .await
            .unwrap()
            .finish(true);
        assert!(l.admit(Some(IP_A.into()), "alice").await.is_ok());
    }

    #[tokio::test]
    async fn thresholds_per_pair_user_and_address() {
        let l = limiter();
        // 3 failures for alice from A: alice from A is blocked, alice from B
        // and bob from A are not.
        for _ in 0..3 {
            fail(&l, IP_A, "alice").await;
        }
        let refusal = l.admit(Some(IP_A.into()), "alice").await.unwrap_err();
        assert_eq!(refusal.what, "this user from this address");
        assert_eq!(refusal.failures, 3);
        fail(&l, IP_B, "alice").await; // 4th for alice
        assert!(l.admit(Some(IP_A.into()), "bob").await.is_ok());
        // 5th failure for alice anywhere: alice is throttled everywhere.
        fail(&l, [10, 0, 0, 3], "alice").await;
        let refusal = l
            .admit(Some([10, 0, 0, 4].into()), "alice")
            .await
            .unwrap_err();
        assert_eq!((refusal.what, refusal.failures), ("this user", 5));
        // An address spraying usernames: coarse throttle at the 10th.
        let l = limiter();
        for n in 0..10 {
            fail(&l, IP_B, &format!("u{n}")).await;
        }
        assert_eq!(
            l.admit(Some(IP_B.into()), "z").await.unwrap_err().what,
            "this address"
        );
        assert!(
            l.admit(Some(IP_A.into()), "z").await.is_ok(),
            "only that address"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn after_the_block_one_attempt_at_a_time() {
        let l = limiter();
        for _ in 0..3 {
            fail(&l, IP_A, "alice").await;
        }
        tokio::time::advance(Duration::from_secs(2)).await; // 1 s block over
        let one = l.admit(Some(IP_A.into()), "alice").await.unwrap();
        let second = tokio::time::timeout(
            Duration::from_millis(10),
            l.admit(Some(IP_A.into()), "alice"),
        )
        .await;
        assert!(second.is_err(), "a second one waits for the first");
        one.finish(false); // blocked again, now for 2 s
        assert_eq!(
            l.admit(Some(IP_A.into()), "alice")
                .await
                .unwrap_err()
                .remaining,
            Duration::from_secs(2)
        );
    }

    /// M1 without refusing honest logins: over the threshold, new attempts
    /// wait for the pending ones; their results decide.
    #[tokio::test]
    async fn pending_attempts_make_the_rest_wait() {
        let l = limiter();
        let ip = Some(IP_A.into());
        let pending: Vec<_> = [
            l.admit(ip, "alice").await.unwrap(),
            l.admit(ip, "alice").await.unwrap(),
            l.admit(ip, "alice").await.unwrap(),
        ]
        .into();
        // A 4th waits (3 pending could all be failures).
        let waiting = tokio::time::timeout(Duration::from_millis(20), l.admit(ip, "alice")).await;
        assert!(waiting.is_err(), "the 4th waits");

        // Right passwords: the waiting login goes ahead.
        let mut pending = pending.into_iter();
        let fourth = l.admit(ip, "alice");
        tokio::pin!(fourth);
        assert!(futures_poll_pending(fourth.as_mut()).await);
        pending.next().unwrap().finish(true);
        let fourth = fourth.await.unwrap();
        // Wrong passwords: once the threshold is really reached, refused.
        for attempt in pending {
            attempt.finish(false);
        }
        fourth.finish(false);
        assert_eq!(
            l.admit(ip, "alice").await.unwrap_err().what,
            "this user from this address"
        );
    }

    /// `true` if the future isn't ready after a short wait.
    async fn futures_poll_pending<F: std::future::Future>(f: std::pin::Pin<&mut F>) -> bool {
        tokio::time::timeout(Duration::from_millis(20), f)
            .await
            .is_err()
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

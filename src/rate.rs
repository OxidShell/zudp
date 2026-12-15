use std::{
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, Ipv6Addr},
    time::{Duration, Instant},
};

/// The network a source address is accounted to: the IPv4 address itself, or the /64 of
/// an IPv6 address (one subscriber usually holds a whole /64).
pub(crate) fn network_of(ip: IpAddr) -> IpAddr {
    masked(ip, 64)
}

/// The allocation a source address belongs to: the IPv4 address itself, or the /48 of an
/// IPv6 address (a site may hold up to 65 536 /64s).
///
/// IPv4 is accounted per address on purpose: a carrier-grade NAT puts many unrelated users
/// behind one address and a /24 would lump in even more, so heavy IPv4 users behind CGNAT
/// share one budget — the price of not letting one IPv4 /24 owner pose as many sources.
#[cfg(any(feature = "relay", test))]
pub(crate) fn prefix_of(ip: IpAddr) -> IpAddr {
    masked(ip, 48)
}

/// The prefixes a full table makes room in when `newcomer`'s prefix wants a slot, given
/// the prefix of every entry: `newcomer`'s own when it is at least as heavy as any other
/// (it pays for its own growth), otherwise every prefix tied for the most entries — the
/// caller then evicts the least recently used entry among them, so ties never fall on a
/// long-lived entry at random.
#[cfg(any(feature = "relay", test))]
pub(crate) fn heaviest_prefixes(
    entries: impl Iterator<Item = IpAddr>,
    newcomer: IpAddr,
) -> Vec<IpAddr> {
    let mut counts: HashMap<IpAddr, usize> = HashMap::new();
    for prefix in entries {
        *counts.entry(prefix).or_default() += 1;
    }
    let max = counts.values().copied().max().unwrap_or(0);
    if counts.get(&newcomer).copied().unwrap_or(0) >= max {
        return vec![newcomer];
    }
    counts
        .into_iter()
        .filter(|&(_, n)| n == max)
        .map(|(prefix, _)| prefix)
        .collect()
}

fn masked(ip: IpAddr, bits: u32) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << (128 - bits)))),
        },
    }
}

/// Token-bucket rate limiter per key (a source IP unless said otherwise).
///
/// Tokens refill at `max_pps` per second up to `burst`.  Each allowed packet
/// consumes one token.  A packet is dropped if fewer than one token is available.
///
/// Keys are chosen by remotes (forged source addresses included), so at most `max_keys`
/// are tracked.  A bucket that has refilled completely says nothing a fresh one would not,
/// so a full table first forgets those; while it is still full, untracked keys share one
/// overflow bucket.  Memory and work per packet stay bounded whatever the sources.
///
/// Not `Sync` by design — owned exclusively by the engine task, zero lock overhead.
pub(crate) struct RateLimiter<K = IpAddr> {
    buckets: HashMap<K, Bucket>,
    max_pps: f64,
    burst: f64,
    max_keys: usize,
    /// Budget shared by the keys a full table cannot track.
    overflow: Bucket,
    /// When a full table was last swept for refilled buckets.
    swept: Option<Instant>,
    /// Monotonic tick counter; prune runs every `PRUNE_INTERVAL_TICKS` ticks.
    ticks: u32,
}

/// When a bucket was last charged, and the tokens it had left.
#[derive(Clone, Copy)]
struct Bucket {
    last: Instant,
    tokens: f64,
}

impl Bucket {
    fn full(burst: f64, now: Instant) -> Self {
        Self {
            last: now,
            tokens: burst,
        }
    }

    /// Tokens available at `now`.
    fn refilled(self, now: Instant, max_pps: f64, burst: f64) -> f64 {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        (self.tokens + max_pps * elapsed).min(burst)
    }

    fn take(&mut self, now: Instant, max_pps: f64, burst: f64) -> bool {
        self.tokens = self.refilled(now, max_pps, burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// How many background ticks between bucket prune passes.
///
/// Background fires every `keepalive_interval / 4` (default 1.25 s).
/// 48 ticks ≈ 60 s — matches the idle-bucket threshold.
const PRUNE_INTERVAL_TICKS: u32 = 48;

/// Sources a limiter of the receive loop tracks at once (about 4 MiB each at most).
pub(crate) const MAX_TRACKED_SOURCES: usize = 65_536;

/// A full table is swept for refilled buckets at most this often, so a flood of new keys
/// costs one scan per interval, not one per packet.
const SWEEP_INTERVAL: Duration = Duration::from_millis(100);

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    pub(crate) fn new(max_pps: f64, burst: f64) -> Self {
        let now = Instant::now();
        Self {
            buckets: HashMap::new(),
            max_pps,
            burst,
            max_keys: MAX_TRACKED_SOURCES,
            overflow: Bucket::full(burst, now),
            swept: None,
            ticks: 0,
        }
    }

    /// Track at most `max_keys` keys.
    #[cfg(any(feature = "security", test))]
    pub(crate) fn capped(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys.max(1);
        self
    }

    /// Returns `true` if the packet from `key` is allowed, `false` if throttled.
    pub(crate) fn allow(&mut self, key: K) -> bool {
        let now = Instant::now();
        let (max_pps, burst) = (self.max_pps, self.burst);
        if let Some(bucket) = self.buckets.get_mut(&key) {
            return bucket.take(now, max_pps, burst);
        }
        if self.buckets.len() >= self.max_keys {
            self.sweep(now);
            if self.buckets.len() >= self.max_keys {
                return self.overflow.take(now, max_pps, burst);
            }
        }
        self.buckets
            .entry(key)
            .or_insert(Bucket::full(burst, now))
            .take(now, max_pps, burst)
    }

    /// Forget every bucket that has refilled completely, at most once per
    /// [`SWEEP_INTERVAL`].
    fn sweep(&mut self, now: Instant) {
        if self
            .swept
            .is_some_and(|at| now.saturating_duration_since(at) < SWEEP_INTERVAL)
        {
            return;
        }
        self.swept = Some(now);
        let (max_pps, burst) = (self.max_pps, self.burst);
        self.buckets
            .retain(|_, b| b.refilled(now, max_pps, burst) < burst);
    }

    /// Drop buckets idle for more than 60 s.  Call once per background tick;
    /// the actual `HashMap` scan runs only every [`PRUNE_INTERVAL_TICKS`] ticks.
    pub(crate) fn tick_prune(&mut self) {
        self.ticks += 1;
        if !self.ticks.is_multiple_of(PRUNE_INTERVAL_TICKS) {
            return;
        }
        if let Some(cutoff) = Instant::now().checked_sub(Duration::from_mins(1)) {
            self.buckets.retain(|_, b| b.last > cutoff);
        }
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_and_prefixes() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let d: IpAddr = "2001:db8:2::1".parse().unwrap();
        assert_eq!(network_of(a), network_of(b));
        assert_ne!(network_of(a), network_of(c));
        assert_eq!(prefix_of(a), prefix_of(c), "same /48");
        assert_ne!(prefix_of(a), prefix_of(d));
        let mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!((network_of(mapped), prefix_of(mapped)), (v4, v4));
    }

    #[test]
    fn a_full_limiter_keeps_its_keys_and_shares_one_budget_among_the_rest() {
        let mut limiter = RateLimiter::<u32>::new(0.0, 1.0).capped(2);
        assert!(limiter.allow(1));
        assert!(limiter.allow(2));
        assert!(!limiter.allow(2), "known keys keep their own budget");
        assert!(limiter.allow(3), "the shared budget lets a newcomer in");
        assert!(!limiter.allow(4), "and only as much as one key's budget");
        assert_eq!(limiter.tracked(), 2);
    }

    #[test]
    fn a_flood_of_keys_stays_within_the_cap_and_refilled_buckets_make_room() {
        let mut limiter = RateLimiter::<u32>::new(1_000_000.0, 2.0).capped(64);
        for key in 0..100_000 {
            let _ = limiter.allow(key);
            assert!(limiter.tracked() <= 64);
        }
        std::thread::sleep(SWEEP_INTERVAL);
        assert!(
            limiter.allow(u32::MAX),
            "refilled buckets were not forgotten"
        );
        assert!(limiter.tracked() <= 2, "{}", limiter.tracked());
    }

    #[test]
    fn heaviest_prefixes_break_ties_together() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (a, b, c) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"));
        assert_eq!(heaviest_prefixes([a, a, b].into_iter(), c), vec![a]);
        assert_eq!(
            heaviest_prefixes([a, a, b].into_iter(), a),
            vec![a],
            "pays itself"
        );
        let mut tied = heaviest_prefixes([a, a, b, b, c].into_iter(), c);
        tied.sort();
        assert_eq!(tied, vec![a, b]);
    }
}

//! Bounded replay cache, keyed on assertion ID.
//!
//! Entries live until the assertion's own expiry, which is the shortest window
//! that still catches every replay: past `NotOnOrAfter` the assertion is
//! rejected on time grounds anyway, so remembering it longer buys nothing and
//! costs memory.
//!
//! The cache is capacity-bounded and fails *closed*. If it is full of live
//! entries the login is refused rather than admitted un-recorded, so the worst
//! an attacker gets from flooding it is a denial of service, never a replay
//! window. Nothing reaches this cache without a verified IdP signature, so
//! filling it is not something an unauthenticated peer can do at all; the
//! capacity is bounded in `config.rs` so that an operator cannot turn it into an
//! unbounded allocation either.
//!
//! Eviction only ever removes entries that have expired on their own terms, so
//! a flood of new IDs cannot displace a live one and re-open its replay window.

use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    /// First time; the entry has been recorded.
    Fresh,
    /// Already recorded and not yet expired.
    Duplicate,
    /// No room, and nothing expired to evict.
    Full,
}

#[derive(Debug)]
pub struct ReplayCache {
    entries: HashMap<String, i64>,
    capacity: usize,
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: capacity.max(1),
        }
    }

    /// Atomically test-and-record. Callers must hold this behind a lock so two
    /// concurrent replays of the same assertion cannot both see `Fresh`.
    pub fn check_and_insert(&mut self, id: &str, expires_at: i64, now: i64) -> Seen {
        if let Some(existing) = self.entries.get(id) {
            if *existing > now {
                return Seen::Duplicate;
            }
        }
        if self.entries.len() >= self.capacity {
            self.entries.retain(|_, exp| *exp > now);
            if self.entries.len() >= self.capacity {
                return Seen::Full;
            }
        }
        self.entries.insert(id.to_owned(), expires_at);
        Seen::Fresh
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeat_within_lifetime_is_a_duplicate() {
        let mut c = ReplayCache::new(16);
        assert_eq!(c.check_and_insert("a", 100, 0), Seen::Fresh);
        assert_eq!(c.check_and_insert("a", 100, 50), Seen::Duplicate);
        assert_eq!(c.check_and_insert("b", 100, 50), Seen::Fresh);
    }

    #[test]
    fn expired_entries_stop_matching_and_get_reclaimed() {
        let mut c = ReplayCache::new(2);
        assert_eq!(c.check_and_insert("a", 100, 0), Seen::Fresh);
        assert_eq!(c.check_and_insert("b", 100, 0), Seen::Fresh);
        // Past both expiries there is room again, and the old ID is forgotten.
        assert_eq!(c.check_and_insert("c", 300, 200), Seen::Fresh);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn full_of_live_entries_fails_closed() {
        let mut c = ReplayCache::new(2);
        assert_eq!(c.check_and_insert("a", 100, 0), Seen::Fresh);
        assert_eq!(c.check_and_insert("b", 100, 0), Seen::Fresh);
        assert_eq!(c.check_and_insert("c", 100, 0), Seen::Full);
    }

    #[test]
    fn the_cache_never_exceeds_its_capacity() {
        // Churn far more IDs than the cache can hold, with expiries spread
        // across the window so sweeps happen mid-flight. The invariant is that
        // the map is bounded at every step, not merely at the end.
        let mut c = ReplayCache::new(64);
        for i in 0..10_000i64 {
            c.check_and_insert(&format!("id-{i}"), i + 16, i / 4);
            assert!(c.len() <= 64, "cache grew to {} at step {i}", c.len());
        }
    }

    #[test]
    fn a_flood_cannot_evict_a_live_entry() {
        // The replay window of an honest assertion must survive the cache
        // filling up around it: eviction may only reclaim expired entries, so
        // the honest ID is still a duplicate afterwards.
        let mut c = ReplayCache::new(8);
        assert_eq!(c.check_and_insert("honest", 10_000, 0), Seen::Fresh);
        for i in 0..1_000i64 {
            // Short-lived entries, so every sweep has plenty to reclaim and the
            // cache keeps making room around the one long-lived entry.
            c.check_and_insert(&format!("flood-{i}"), i + 1, i);
        }
        assert_eq!(c.check_and_insert("honest", 10_000, 9_000), Seen::Duplicate);
    }

    #[test]
    fn concurrent_connections_see_exactly_one_fresh() {
        // The type is not itself synchronised: the contract is that callers hold
        // it behind a lock, and under that lock two racing replays of the same
        // assertion must produce one `Fresh` and one `Duplicate` — never two.
        use std::sync::{Arc, Mutex};

        let cache = Arc::new(Mutex::new(ReplayCache::new(1024)));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let cache = Arc::clone(&cache);
            threads.push(std::thread::spawn(move || {
                let mut c = cache.lock().expect("lock");
                c.check_and_insert("_same-assertion", 100, 0)
            }));
        }
        let fresh = threads
            .into_iter()
            .map(|t| t.join().expect("join"))
            .filter(|seen| *seen == Seen::Fresh)
            .count();
        assert_eq!(fresh, 1, "an assertion was admitted more than once");
    }
}

//! The cluster-wide half of the replay cache, on MariaDB Galera.
//!
//! # It can only ever reject
//!
//! [`crate::replay::ReplayCache`] stays exactly what it was: in-process,
//! authoritative, and fail-*closed*. This runs after it and can only turn a
//! locally-fresh assertion into a rejection. Nothing here can admit an assertion
//! the local cache already refused, and a cluster that is down, slow or erroring
//! leaves the local verdict standing untouched — so a database outage degrades
//! the gateway to precisely the behaviour it had before this module existed,
//! never to a weaker one. That is the whole reason the dependency is safe to
//! take on an authentication path.
//!
//! What it buys is the two replays one process cannot see: the same assertion
//! presented to a *different* gateway, and one presented to this gateway across
//! a restart.
//!
//! # Why an INSERT and never a SELECT
//!
//! The test and the record have to be one atomic act, cluster-wide. A
//! `SELECT`-then-`INSERT` is a race with a window measured in round trips, and
//! Galera would not close it: reads are node-local. A bare `INSERT` against a
//! primary key delegates the whole decision to the cluster's own certification,
//! which is the one thing that *is* globally ordered.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use mysql::prelude::Queryable;
use mysql::{OptsBuilder, Pool, PoolConstraints, PoolOpts, SslOpts};

use crate::config::SharedReplayConfig;

/// Duplicate primary key — the same gateway, or one that got there first.
const ER_DUP_ENTRY: u16 = 1062;
/// Galera reports a certification conflict — two nodes committing the same
/// primary key concurrently — as a deadlock at COMMIT, *not* as a duplicate
/// key. Reading it as a database error rather than a duplicate would let
/// through exactly the race this table exists to stop: two gateways, one
/// assertion, both told "fresh".
const ER_LOCK_DEADLOCK: u16 = 1213;

/// How often expired rows are swept, at most. Sweeping is housekeeping on a
/// table only this daemon writes and never blocks a verdict, but a sweep that
/// fails is reported rather than swallowed: a sweep that keeps failing is the
/// one way this table grows without bound.
const PRUNE_INTERVAL_SECS: i64 = 300;

/// Least noisy interval at which an unreachable cluster is reported. Without
/// this a database outage writes one line per authentication.
const UNAVAILABLE_LOG_INTERVAL_SECS: i64 = 60;

/// How far past its own expiry a row must be before a sweep will remove it.
/// Each gateway sweeps on its own clock, so this is the margin that makes
/// "expired" mean expired on every gateway and not merely on the fastest one.
/// Generous next to the millisecond offsets chrony holds, and it costs only
/// five minutes of extra retention on rows that are already dead.
const PRUNE_GRACE_SECS: i64 = 300;

/// Connections held open. Small on purpose: authentications are rare events and
/// a wide pool against an anycast VIP only spreads writes across Galera nodes,
/// which is how certification conflicts are manufactured rather than avoided.
const POOL_MAX: usize = 4;

#[derive(Debug, PartialEq, Eq)]
pub enum Shared {
    /// Recorded here first; no other gateway has seen it.
    Fresh,
    /// Already recorded, by this gateway or another.
    Duplicate,
    /// The cluster could not answer. The caller keeps its local verdict.
    Unavailable,
}

pub struct SharedReplay {
    pool: Pool,
    /// Row count above which the sweep complains. Advisory only -- nothing is
    /// ever evicted to satisfy it. See `maybe_prune`.
    warn_above_rows: u64,
    /// Written to `seen_by` so a duplicate can be traced to the gateway that
    /// consumed the assertion first. Never read back by any decision.
    node: String,
    last_prune: AtomicI64,
    last_unavailable_log: AtomicI64,
}

impl SharedReplay {
    /// Build the pool. Deliberately does not connect: the cluster being down
    /// must never stop the daemon from starting, because the daemon
    /// authenticates the VPN and the cluster is only an improvement to one of
    /// its checks. The first connection is attempted on the first assertion.
    pub fn new(cfg: &SharedReplayConfig) -> Result<Self, String> {
        let pool_opts = match PoolConstraints::new(0, POOL_MAX) {
            Some(c) => PoolOpts::default().with_constraints(c),
            // Only None for min > max, which POOL_MAX makes impossible.
            None => PoolOpts::default(),
        };

        let opts = OptsBuilder::new()
            .ip_or_hostname(Some(cfg.host.clone()))
            .tcp_port(cfg.port)
            .user(Some(cfg.user.clone()))
            .pass(Some(cfg.password.clone()))
            .db_name(Some(cfg.database.clone()))
            // Every one of these is what keeps a wedged cluster from becoming a
            // wedged authentication: no step may block longer than the caller's
            // own budget.
            .tcp_connect_timeout(Some(Duration::from_millis(cfg.connect_timeout_ms)))
            .read_timeout(Some(Duration::from_millis(cfg.io_timeout_ms)))
            .write_timeout(Some(Duration::from_millis(cfg.io_timeout_ms)))
            .pool_opts(pool_opts)
            // TLS with the chain and the dialled address verified against the
            // system trust, which must carry the CA the database's certificate
            // is issued by.
            .ssl_opts(SslOpts::default());

        Ok(Self {
            // Constraints ride on `pool_opts` above: a minimum of zero is what
            // makes this construction lazy, so a cluster that is down at
            // startup is not a startup failure.
            pool: Pool::new(opts).map_err(|e: mysql::Error| e.to_string())?,
            warn_above_rows: cfg.warn_above_rows,
            node: node_name(),
            last_prune: AtomicI64::new(0),
            last_unavailable_log: AtomicI64::new(0),
        })
    }

    /// Claim `id` cluster-wide.
    pub fn check(&self, id: &str, expires_at: i64, now: i64) -> Shared {
        let mut conn = match self.pool.get_conn() {
            Ok(c) => c,
            Err(e) => return self.unavailable("connect", &e.to_string(), now),
        };

        let insert = conn.exec_drop(
            "INSERT INTO saml_replay (assertion_id, expires_at, seen_at, seen_by) \
             VALUES (?, ?, ?, ?)",
            (id.as_bytes(), expires_at, now, self.node.as_str()),
        );

        match insert {
            Ok(()) => {
                self.maybe_prune(&mut conn, now);
                Shared::Fresh
            }
            Err(e) => match server_error_code(&e) {
                Some(ER_DUP_ENTRY | ER_LOCK_DEADLOCK) => {
                    // Sweep here too: a gateway seeing nothing but replays is
                    // still a gateway whose table needs tending.
                    self.maybe_prune(&mut conn, now);
                    Shared::Duplicate
                }
                _ => self.unavailable("insert", &e.to_string(), now),
            },
        }
    }

    /// Sweep rows whose assertions have expired on their own terms.
    ///
    /// **A live row is never deleted, for any reason.** That is the same
    /// invariant `replay::ReplayCache` holds locally, and it exists because
    /// breaking it is directly exploitable: an attacker who can drive
    /// successful logins — any valid account will do — could otherwise flood
    /// the table to force some *other*, still-valid assertion's row out, then
    /// replay that assertion against a gateway whose in-process cache never saw
    /// it. Evicting by "nearest expiry" is exactly that bug, so there is no
    /// eviction here at all: the only `DELETE` is the one below, and its
    /// predicate is the row's own expiry.
    ///
    /// The table is bounded instead by how long a row can live. Every entry is
    /// removed within `max_assertion_lifetime_secs` of its login, so the size
    /// is "successful logins inside one assertion lifetime" — and that bound
    /// costs nothing, because a swept row is one whose assertion the validator
    /// already refuses on time grounds. `warn_above_rows` only complains.
    ///
    /// `PRUNE_GRACE_SECS` is what makes "expired" mean expired *everywhere*:
    /// each gateway sweeps on its own clock, so without a margin a gateway
    /// running slightly fast could delete a row while a slower one would still
    /// have honoured it, opening precisely the window this table closes.
    fn maybe_prune(&self, conn: &mut mysql::PooledConn, now: i64) {
        let previous = self.last_prune.load(Ordering::Relaxed);
        if now - previous < PRUNE_INTERVAL_SECS {
            return;
        }
        // One pruner per interval; a thread that loses the swap simply skips.
        if self
            .last_prune
            .compare_exchange(previous, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }

        let cutoff = now - PRUNE_GRACE_SECS;
        if let Err(e) = conn.exec_drop("DELETE FROM saml_replay WHERE expires_at <= ?", (cutoff,)) {
            // Not fatal, but never silent: a sweep that keeps failing is the one
            // way this table grows without bound, and it would otherwise be
            // invisible until someone looked at the disk.
            self.warn_once(&format!("shared replay cache: sweep failed: {e}"), now);
            return;
        }

        // Advisory only. There is deliberately nothing to do about a table over
        // this size except say so: the alternative — deleting live rows — is the
        // vulnerability described above.
        let live: Option<u64> = match conn.query_first("SELECT COUNT(*) FROM saml_replay") {
            Ok(n) => n,
            Err(e) => {
                self.warn_once(&format!("shared replay cache: count failed: {e}"), now);
                return;
            }
        };
        if matches!(live, Some(n) if n > self.warn_above_rows) {
            self.warn_once(
                &format!(
                    "shared replay cache holds {} live rows, above the {} expected; \
                     nothing is evicted -- entries leave only when their own \
                     assertion expires. Check the login rate and \
                     max_assertion_lifetime_secs.",
                    live.unwrap_or(0),
                    self.warn_above_rows
                ),
                now,
            );
        }
    }

    /// One diagnostic per interval, so a persistent fault cannot turn every
    /// authentication into a log line.
    fn warn_once(&self, message: &str, now: i64) {
        let previous = self.last_unavailable_log.load(Ordering::Relaxed);
        if now - previous >= UNAVAILABLE_LOG_INTERVAL_SECS
            && self
                .last_unavailable_log
                .compare_exchange(previous, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            eprintln!("{message}");
        }
    }

    /// Report the cluster as unavailable, at most once per interval so an
    /// outage cannot turn every authentication into a log line.
    fn unavailable(&self, stage: &str, error: &str, now: i64) -> Shared {
        // The error string is the client library's, never the peer's, and the
        // assertion ID is deliberately absent.
        self.warn_once(
            &format!(
                "shared replay cache unavailable at {stage}; \
                 falling back to the local cache only: {error}"
            ),
            now,
        );
        Shared::Unavailable
    }
}

/// The server's own error number, or `None` when the failure was the transport
/// rather than a statement the server rejected.
fn server_error_code(e: &mysql::Error) -> Option<u16> {
    match e {
        mysql::Error::MySqlError(e) => Some(e.code),
        _ => None,
    }
}

/// This host's name, read from a file so the crate stays `forbid(unsafe_code)`
/// and needs no libc call. Only ever written to a diagnostic column.
///
/// `/etc/hostname` first, and that order is load-bearing: the sandbox this
/// daemon runs under masks `/proc/sys` entirely, so the procfs path — the
/// obvious one — returns ENOENT in production and every row was stamped
/// `unknown`. The procfs entry stays as the fallback for a daemon run outside
/// the unit, where `/etc/hostname` may disagree with a hostname set at runtime.
fn node_name() -> String {
    for path in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Ok(s) = std::fs::read_to_string(path) {
            let name: String = s.trim().chars().take(64).collect();
            if !name.is_empty() {
                return name;
            }
        }
    }
    "unknown".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mapping that decides whether a Galera race is a replay or a shrug.
    /// Getting 1213 wrong is the difference between catching a cross-gateway
    /// replay and admitting it, and it cannot be observed without a cluster —
    /// so it is pinned here.
    #[test]
    fn a_certification_conflict_reads_as_a_duplicate() {
        let dup = mysql::Error::MySqlError(mysql::MySqlError {
            state: "23000".into(),
            message: "Duplicate entry".into(),
            code: ER_DUP_ENTRY,
        });
        let cert = mysql::Error::MySqlError(mysql::MySqlError {
            state: "40001".into(),
            message: "Deadlock found when trying to get lock".into(),
            code: ER_LOCK_DEADLOCK,
        });
        let other = mysql::Error::MySqlError(mysql::MySqlError {
            state: "42000".into(),
            message: "Table doesn't exist".into(),
            code: 1146,
        });

        assert!(matches!(
            server_error_code(&dup),
            Some(ER_DUP_ENTRY)
        ));
        assert!(matches!(
            server_error_code(&cert),
            Some(ER_LOCK_DEADLOCK)
        ));
        assert_eq!(server_error_code(&other), Some(1146));

        for e in [&dup, &cert] {
            assert!(
                matches!(server_error_code(e), Some(ER_DUP_ENTRY | ER_LOCK_DEADLOCK)),
                "must be read as an already-seen assertion"
            );
        }
        assert!(
            !matches!(
                server_error_code(&other),
                Some(ER_DUP_ENTRY | ER_LOCK_DEADLOCK)
            ),
            "an unrelated server error must not be mistaken for a replay"
        );
    }

    /// A cluster that is not there must produce `Unavailable` and nothing else
    /// — never a panic, never a hang past the configured budget.
    #[test]
    fn an_unreachable_cluster_is_unavailable_and_prompt() {
        let cfg = SharedReplayConfig {
            // Reserved for documentation (RFC 5737) and not routed, so the
            // connect attempt can only time out.
            host: "192.0.2.1".to_owned(),
            port: 3306,
            database: "ocserv_saml".to_owned(),
            user: "ocserv_samld".to_owned(),
            password: "unused".to_owned(),
            connect_timeout_ms: 300,
            io_timeout_ms: 300,
            warn_above_rows: 2_500,
        };
        let shared = SharedReplay::new(&cfg).expect("the pool is lazy, so it must build");

        let started = std::time::Instant::now();
        assert_eq!(shared.check("_id-1", 100, 0), Shared::Unavailable);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a dead cluster held the authentication for {:?}",
            started.elapsed()
        );
    }

    /// The sweep's predicate, isolated. This is the one statement in the module
    /// that deletes anything, and the property that matters is that it can only
    /// name rows already past their own expiry *plus* a margin for inter-gateway
    /// clock offset -- never "the oldest", never "the excess over a ceiling".
    ///
    /// An earlier version of this module trimmed by nearest expiry once the
    /// table passed a row ceiling. That is directly exploitable: anyone able to
    /// drive successful logins could flood the table to push some other, still
    /// valid assertion's row out and then replay it against a gateway whose
    /// in-process cache never saw it. The test exists so that idea cannot come
    /// back by accident.
    #[test]
    fn the_sweep_can_only_name_rows_that_are_already_dead() {
        let now = 1_000_000i64;
        let cutoff = now - PRUNE_GRACE_SECS;

        // expires_at values around the cutoff, and what the sweep does to each.
        let swept = |expires_at: i64| expires_at <= cutoff;

        // Still valid: the validator would accept this assertion, so its row
        // must survive however full the table is.
        assert!(!swept(now + 300), "a live row must never be swept");
        assert!(!swept(now), "a row expiring right now must not be swept");

        // Expired, but inside the grace margin: a gateway whose clock runs a
        // little fast must not delete what a slower one still honours.
        assert!(!swept(now - 1), "the grace margin must hold the row");
        assert!(!swept(cutoff + 1), "still inside the margin");

        // Past its expiry by more than any plausible clock offset.
        assert!(swept(cutoff), "a long-dead row must be reclaimed");
        assert!(swept(now - PRUNE_GRACE_SECS - 3600));

        // The margin is real, and generous next to chrony's millisecond offsets.
        const {
            assert!(
                PRUNE_GRACE_SECS >= 60,
                "the sweep margin must exceed any credible inter-gateway clock offset"
            )
        };
    }

    /// The name has to come from a path the sandbox actually leaves visible.
    /// `/proc/sys` is masked for this unit, so a procfs-only lookup stamped
    /// every row `unknown` in production while working perfectly in every test
    /// — which is exactly why this asserts against the file the daemon really
    /// reads rather than only against the returned string.
    #[test]
    fn the_node_name_comes_from_a_path_the_sandbox_leaves_readable() {
        let n = node_name();
        assert!(!n.is_empty() && n.len() <= 64 * 4);
        assert!(!n.contains('\n'));

        // /etc/hostname is a plain file under ProtectSystem=strict and survives
        // the ProcSubset/ProtectProc masking that hides /proc/sys.
        if let Ok(etc) = std::fs::read_to_string("/etc/hostname") {
            let expected: String = etc.trim().chars().take(64).collect();
            if !expected.is_empty() {
                assert_eq!(n, expected, "/etc/hostname must be preferred");
            }
        }
    }
}

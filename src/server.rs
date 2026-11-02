//! The unix-socket server of PROTOCOL.md: 4-byte big-endian length, then UTF-8
//! JSON, one request per connection, 1 MiB hard cap, read timeout, fail closed.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::Reject;
use crate::proto::{
    LogoutReply, Reply, Request, SealReply, StartReply, OP_LOGOUT, OP_SEAL_TOKEN, OP_START, OP_VALIDATE,
    PROTOCOL_VERSION,
};
use crate::validate::Validator;

/// Hard frame cap, both directions. Not configurable: it is part of the
/// contract with the ocserv shim.
pub const MAX_FRAME: usize = 1024 * 1024;

/// How much of a frame is read at a time, and how much is allocated up front.
/// The length prefix is a *claim*: the body buffer grows with the bytes that
/// actually arrive, so a peer that declares 1 MiB and then dribbles costs
/// 16 KiB for the length of the read timeout instead of 1 MiB.
const READ_CHUNK: usize = 16 * 1024;

/// Ceiling on the connection deadline. `Instant + Duration` panics on overflow,
/// and the deadline is the one place a caller-supplied `Duration` reaches that
/// addition; the config rejects anything this large, and clamping here makes the
/// panic unreachable even for a direct caller of [`Server::bind`].
const MAX_TIMEOUT: Duration = Duration::from_secs(300);

/// How long to wait before accepting again after a resource-exhaustion error.
/// Long enough that the loop is not a busy spin, short enough that the daemon is
/// serving again the moment descriptors free up.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Which operations a socket serves. Authentication is decided by who can
/// reach the socket: the main one is 0600, so only its owner and root -- the
/// ocserv process that authenticates -- can connect, while the seal socket is
/// 0660 for the ocserv group, whose internet-facing workers must never be able
/// to ask for a verdict or spend an assertion's replay entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    All,
    SealOnly,
}

impl Scope {
    fn mode(self) -> u32 {
        match self {
            Self::All => 0o600,
            Self::SealOnly => 0o660,
        }
    }

    fn permits(self, op: &str) -> bool {
        self == Self::All || op == OP_SEAL_TOKEN
    }
}

pub struct Server {
    listeners: Vec<(UnixListener, Scope)>,
    read_timeout: Duration,
    max_connections: usize,
}

impl Server {
    /// Bind the main socket at `path`, mode 0600, serving every operation.
    ///
    /// The socket is bound inside a fresh 0700 directory, chmod'ed there and
    /// then renamed into place. `mkdir` applies its mode atomically and umask
    /// can only make it stricter, so the socket is never reachable — at any
    /// path, for any instant — with a wider mode than its own.
    pub fn bind(path: &Path, read_timeout: Duration, max_connections: usize) -> io::Result<Self> {
        Ok(Self {
            listeners: vec![(bind_socket(path, Scope::All)?, Scope::All)],
            read_timeout: read_timeout.min(MAX_TIMEOUT),
            max_connections: max_connections.max(1),
        })
    }

    /// Also bind a socket at `path` serving only `seal_sso_token`, mode 0660,
    /// its group the process's own, which the unit sets to `ocserv`.
    pub fn bind_seal(mut self, path: &Path) -> io::Result<Self> {
        let listener = bind_socket(path, Scope::SealOnly)?;
        self.listeners.push((listener, Scope::SealOnly));
        Ok(self)
    }

    /// Serve for ever. Only an unrecoverable accept error, on any socket,
    /// returns. The connection limit is shared by all of them.
    pub fn serve(self, validator: Arc<Validator>) -> io::Result<()> {
        let live = Arc::new(AtomicUsize::new(0));
        let (done, failed) = std::sync::mpsc::channel();
        for (listener, scope) in self.listeners {
            let validator = Arc::clone(&validator);
            let live = Arc::clone(&live);
            let done = done.clone();
            let (timeout, max) = (self.read_timeout, self.max_connections);
            std::thread::Builder::new()
                .name("samld-accept".into())
                .spawn(move || {
                    let _ = done.send(accept_loop(
                        &listener, scope, &validator, &live, timeout, max,
                    ));
                })?;
        }
        drop(done);
        // Every loop holds a sender, so this only returns once one has failed.
        failed
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("no socket to serve")))
    }
}

fn bind_socket(path: &Path, scope: Scope) -> io::Result<UnixListener> {
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if !md.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        std::fs::remove_file(path)?;
    }
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path names no file",
        ));
    }

    let staging_dir = private_staging_dir(path.parent().unwrap_or(Path::new("")))?;
    let staging = staging_dir.join("s");
    let bound = bind_staged(&staging, path, scope.mode());
    // Cleaned up whether or not the rename happened, so a failed bind leaves
    // nothing behind for the next start to trip over.
    let _ = std::fs::remove_file(&staging);
    let _ = std::fs::remove_dir(&staging_dir);
    bound
}

fn accept_loop(
    listener: &UnixListener,
    scope: Scope,
    validator: &Arc<Validator>,
    live: &Arc<AtomicUsize>,
    timeout: Duration,
    max_connections: usize,
) -> io::Result<()> {
    loop {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) => match accept_backoff(&e) {
                Some(pause) => {
                    if !pause.is_zero() {
                        std::thread::sleep(pause);
                    }
                    continue;
                }
                None => return Err(e),
            },
        };
        // Over the limit: close at once rather than queue. Fail closed.
        let Some(slot) = ConnSlot::acquire(live, max_connections) else {
            drop(stream);
            continue;
        };

        let validator = Arc::clone(validator);
        // Thread per connection: a panic anywhere in validation kills only
        // this connection, and the shim reads a closed socket as an
        // authentication failure. That is the fail-closed behaviour we want,
        // which is why the release profile unwinds rather than aborts. The
        // slot is released by `ConnSlot`'s `Drop`, which also runs while
        // unwinding — and if the spawn itself fails, the closure that owns
        // the slot is dropped with the error.
        let _ = std::thread::Builder::new()
            .name("samld-conn".into())
            .spawn(move || {
                let _slot = slot;
                handle(stream, &validator, timeout, scope);
            });
    }
}

/// Bind inside the private staging directory, set the mode, publish.
fn bind_staged(staging: &Path, path: &Path, mode: u32) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(staging)?;
    std::fs::set_permissions(staging, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(staging, path)?;
    Ok(listener)
}

/// A fresh directory no other user can enter, alongside the published socket so
/// the rename out of it stays within one filesystem.
fn private_staging_dir(parent: &Path) -> io::Result<PathBuf> {
    // Per-call, so concurrently bound sockets in one process never collide.
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = parent.join(format!(
        ".ocserv-samld-{}-{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    // Only reachable if a previous run with this pid died mid-bind.
    let _ = std::fs::remove_dir_all(&dir);
    // mode() on DirBuilder is masked by the process umask, and the unit sets
    // UMask=0117 so the published socket lands 0660. 0o700 & !0o117 is 0o600 --
    // a directory with no execute bit, which cannot be entered, so the bind
    // inside it fails EACCES. Create it, then set the mode explicitly: chmod is
    // not umask-masked. Tightening is not automatically safe.
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

/// One live connection, released on `Drop` — including while unwinding, so a
/// panic on the request path cannot permanently shrink the connection budget.
struct ConnSlot(Arc<AtomicUsize>);

impl ConnSlot {
    /// Claim a slot, or `None` if the daemon is already at `max`. The claim is a
    /// single `fetch_add`, so no burst of accepts can overshoot the limit.
    fn acquire(live: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        if live.fetch_add(1, Ordering::AcqRel) >= max {
            live.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self(Arc::clone(live)))
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How to treat an `accept()` failure: `None` is fatal, otherwise retry after
/// the returned pause.
///
/// Descriptor and memory exhaustion are explicitly *not* fatal. Letting them
/// return would hand an attacker a way to stop the daemon by exhausting the
/// process's fd budget, which is exactly the outage the connection limit exists
/// to prevent; they only need a pause so the retry is not a busy spin.
fn accept_backoff(e: &io::Error) -> Option<Duration> {
    // Linux errno values. `io::ErrorKind` has no stable variant for any of them,
    // and this daemon speaks only AF_UNIX on Linux.
    const EMFILE: i32 = 24;
    const ENFILE: i32 = 23;
    const ENOMEM: i32 = 12;
    const ENOBUFS: i32 = 105;

    if matches!(e.raw_os_error(), Some(EMFILE | ENFILE | ENOMEM | ENOBUFS)) {
        return Some(ACCEPT_BACKOFF);
    }
    match e.kind() {
        // Per-connection failures: the next accept is unaffected.
        io::ErrorKind::Interrupted
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::WouldBlock => Some(Duration::ZERO),
        _ => None,
    }
}

fn handle(stream: UnixStream, validator: &Validator, timeout: Duration, scope: Scope) {
    let started = Instant::now();
    // Absolute, not per-read: a peer that dribbles a byte at a time is dropped
    // at the timeout however many times it manages to make progress.
    let deadline = started + timeout;

    let mut len_buf = [0u8; 4];
    if read_exact_by(&stream, &mut len_buf, deadline).is_err() {
        log_drop(&mut io::stderr(), "incomplete_length_prefix");
        return;
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    // An over-long frame is closed immediately with no reply, per the contract —
    // and before a byte of it is read or allocated for. A zero-length one is not
    // over-long: it is an empty request, and the contract wants every request
    // that arrives intact answered `ok:false`.
    if len > MAX_FRAME {
        log_drop(&mut io::stderr(), "oversized_frame");
        return;
    }

    let mut body = Vec::new();
    if read_body(&stream, len, deadline, &mut body).is_err() {
        log_drop(&mut io::stderr(), "incomplete_frame");
        return;
    }

    // Each operation is answered in its own shape, so a reply can never be read
    // as another operation's: whatever is wrong with a request whose `op` can be
    // read -- the version, a missing field or one of another operation, a
    // socket that does not serve it -- is answered in that operation's shape.
    // Only a request that is not JSON at all gets the `validate` shape.
    let Ok(request) = serde_json::from_slice::<Request>(&body) else {
        let reply = Reply::failed(Reject::Malformed);
        log_verdict(&mut io::stderr(), &reply, "-", started.elapsed());
        let _ = write_frame(&stream, &reply, deadline);
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    };
    let ip = sanitize_ip(request.client_ip.as_deref());
    let well_formed = request.v == PROTOCOL_VERSION && request.fields_match_op();
    let permitted = scope.permits(&request.op);

    match request.op.as_str() {
        OP_SEAL_TOKEN => {
            let reply = if well_formed {
                seal_token(&request)
            } else {
                SealReply::failed("malformed")
            };
            log_seal(&mut io::stderr(), &reply, &ip, started.elapsed());
            let _ = write_frame(&stream, &reply, deadline);
        }
        OP_START => {
            let reply = match request.relay_state.as_deref() {
                _ if !permitted => StartReply::failed("forbidden"),
                Some(relay_state) if well_formed => {
                    match crate::authn::start(validator.config(), relay_state) {
                        Ok(start) => StartReply::ok(start.url, start.request_id),
                        Err(e) => StartReply::failed(e.token()),
                    }
                }
                _ => StartReply::failed("malformed"),
            };
            log_start(&mut io::stderr(), &reply, &ip, started.elapsed());
            let _ = write_frame(&stream, &reply, deadline);
        }
        OP_LOGOUT => {
            let reply = match request.logout_hint.as_deref() {
                _ if !permitted => LogoutReply::failed("forbidden"),
                Some(hint) if well_formed => {
                    match crate::logout::logout(validator.config(), hint) {
                        Ok(url) => LogoutReply::ok(url),
                        Err(e) => LogoutReply::failed(e.token()),
                    }
                }
                _ => LogoutReply::failed("malformed"),
            };
            log_logout(&mut io::stderr(), &reply, &ip, started.elapsed());
            let _ = write_frame(&stream, &reply, deadline);
        }
        _ => {
            let reply = match request.saml_response.as_deref() {
                _ if request.op == OP_VALIDATE && !permitted => Reply::failed(Reject::Forbidden),
                Some(assertion) if well_formed && request.op == OP_VALIDATE => Reply::from_verdict(
                    validator.validate_answer(assertion, request.in_response_to.as_deref()),
                ),
                _ => Reply::failed(Reject::Malformed),
            };
            log_verdict(&mut io::stderr(), &reply, &ip, started.elapsed());
            let _ = write_frame(&stream, &reply, deadline);
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// Seal a session token to the client's own key for the external-browser flow.
/// Carries no authentication decision: the token has already been issued by
/// ocserv, and this only puts it in an envelope that browser cannot read.
fn seal_token(request: &Request) -> SealReply {
    let (Some(token), Some(key_b64)) = (request.token.as_deref(), request.client_key.as_deref())
    else {
        return SealReply::failed("malformed");
    };
    // base64url on the wire: the shim carries this key through a URL and a
    // cookie, where standard base64's '+' does not survive form-decoding.
    let normalised: String = key_b64
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let Ok(der) = crate::b64::decode(&normalised) else {
        return SealReply::failed("bad_client_key");
    };
    match crate::ecies::seal(token, &der, None) {
        Ok(blob) => SealReply::ok(crate::b64::encode(&blob)),
        Err(e) => SealReply::failed(e.token()),
    }
}

/// Same discipline as log_verdict. The URL and the request ID are not secret,
/// but they are not logged either: neither helps an operator, and the URL is
/// long enough to drown the line.
fn log_start(out: &mut impl Write, reply: &StartReply, client_ip: &str, elapsed: Duration) {
    let _ = writeln!(
        out,
        "op=start verdict={} error={} client_ip={} elapsed_ms={}",
        if reply.ok { "ok" } else { "fail" },
        reply.error.unwrap_or("-"),
        client_ip,
        elapsed.as_millis()
    );
}

/// Same discipline as log_start: never the hint, which names the user.
fn log_logout(out: &mut impl Write, reply: &LogoutReply, client_ip: &str, elapsed: Duration) {
    let _ = writeln!(
        out,
        "op=logout verdict={} error={} client_ip={} elapsed_ms={}",
        if reply.ok { "ok" } else { "fail" },
        reply.error.unwrap_or("-"),
        client_ip,
        elapsed.as_millis()
    );
}

/// Same discipline as log_verdict: verdict, stable token, peer IP, duration.
/// Never the token being sealed and never the client's key.
fn log_seal(out: &mut impl Write, reply: &SealReply, client_ip: &str, elapsed: Duration) {
    let _ = writeln!(
        out,
        "op=seal_sso_token verdict={} error={} client_ip={} elapsed_ms={}",
        if reply.ok { "ok" } else { "fail" },
        reply.error.unwrap_or("-"),
        client_ip,
        elapsed.as_millis()
    );
}

/// One line per served connection: the verdict, the stable error token, the
/// peer's re-rendered IP and how long it took. Never the assertion, never the
/// username, never anything the peer sent verbatim.
fn log_verdict(out: &mut impl Write, reply: &Reply, client_ip: &str, elapsed: Duration) {
    // Errors are dropped rather than propagated: `eprintln!` panics when stderr
    // fails, and stderr here is a journald socket that can break under us. A
    // lost log line must not take down an authentication.
    let _ = writeln!(
        out,
        "verdict={} error={} client_ip={} elapsed_ms={}",
        if reply.ok { "ok" } else { "fail" },
        reply.error.unwrap_or("-"),
        client_ip,
        elapsed.as_millis()
    );
}

/// A connection dropped before it produced a verdict. The reason is one of a
/// fixed set of tokens, so a framing attack leaves a trace without any of the
/// peer's bytes reaching the log.
fn log_drop(out: &mut impl Write, reason: &'static str) {
    let _ = writeln!(out, "verdict=drop reason={reason}");
}

/// Re-render the peer's `client_ip` from a parsed `IpAddr`, so nothing the peer
/// controls — newlines above all — can reach a log line.
fn sanitize_ip(value: Option<&str>) -> String {
    value
        .filter(|v| v.len() <= 64)
        .and_then(|v| v.parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "-".to_owned())
}

/// Read exactly `len` bytes into `body`, allocating for the bytes that have
/// arrived rather than for the length the peer claimed.
///
/// `body` belongs to the caller so that a partial read is observable, which is
/// what lets the tests assert the allocation bound on a lying length prefix.
fn read_body(
    stream: &UnixStream,
    len: usize,
    deadline: Instant,
    body: &mut Vec<u8>,
) -> io::Result<()> {
    body.reserve(len.min(READ_CHUNK));
    let mut chunk = [0u8; READ_CHUNK];
    while body.len() < len {
        let want = (len - body.len()).min(chunk.len());
        let n = read_some(stream, &mut chunk[..want], deadline)?;
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

/// One `read` against the wall-clock deadline. Never returns `Ok(0)`.
fn read_some(mut stream: &UnixStream, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "read deadline"));
        }
        stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed")),
            Ok(n) => return Ok(n),
            // `SO_RCVTIMEO` expiry surfaces as EAGAIN, and a signal as EINTR.
            // Both go back round so the deadline check above is the single place
            // that decides the connection is over.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

/// `read_exact` against the same deadline, so a peer that dribbles bytes cannot
/// hold a thread past the configured timeout.
fn read_exact_by(stream: &UnixStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        filled += read_some(stream, &mut buf[filled..], deadline)?;
    }
    Ok(())
}

fn write_frame<R: serde::Serialize>(
    mut stream: &UnixStream,
    reply: &R,
    deadline: Instant,
) -> io::Result<()> {
    let body = serde_json::to_vec(reply)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reply too large",
        ));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    stream.set_write_timeout(Some(remaining.max(Duration::from_millis(1))))?;
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reply too large"))?;
    // A peer that vanished mid-write yields EPIPE (the runtime ignores SIGPIPE)
    // or a partial write past the deadline; either way the caller drops the
    // connection and the shim reads that as an authentication failure.
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_sanitization_strips_anything_that_is_not_an_address() {
        assert_eq!(sanitize_ip(Some("203.0.113.7")), "203.0.113.7");
        assert_eq!(sanitize_ip(Some("2001:db8::1")), "2001:db8::1");
        assert_eq!(sanitize_ip(Some("203.0.113.7\nverdict=ok")), "-");
        assert_eq!(sanitize_ip(Some("../../etc/passwd")), "-");
        assert_eq!(sanitize_ip(None), "-");
    }

    /// A writer that fails the way a journald socket does when journald
    /// restarts. `eprintln!` would panic here; the log helpers must not.
    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "gone"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "gone"))
        }
    }

    #[test]
    fn a_broken_log_sink_does_not_kill_the_connection() {
        log_verdict(
            &mut Broken,
            &Reply::ok("alice@example.com".into(), None),
            "203.0.113.7",
            Duration::from_millis(3),
        );
        log_drop(&mut Broken, "oversized_frame");
    }

    #[test]
    fn the_log_line_carries_no_username_and_no_assertion() {
        let mut out = Vec::new();
        log_verdict(
            &mut out,
            &Reply::ok("alice@example.com".into(), None),
            "203.0.113.7",
            Duration::from_millis(3),
        );
        let line = String::from_utf8(out).expect("utf-8");
        assert_eq!(
            line.trim(),
            "verdict=ok error=- client_ip=203.0.113.7 elapsed_ms=3"
        );
        assert!(!line.contains("alice"), "username reached the log: {line}");

        let mut out = Vec::new();
        log_verdict(
            &mut out,
            &Reply::failed(Reject::SignatureInvalid),
            "-",
            Duration::ZERO,
        );
        assert_eq!(
            String::from_utf8(out).expect("utf-8").trim(),
            "verdict=fail error=signature_invalid client_ip=- elapsed_ms=0"
        );
    }

    #[test]
    fn a_lying_length_prefix_allocates_for_what_arrived() {
        let (mut peer, ours) = UnixStream::pair().expect("socketpair");
        peer.write_all(b"hello").expect("write");
        // The peer declares a full frame and then stops writing; the read must
        // time out having allocated for five bytes, not for a megabyte.
        let mut body = Vec::new();
        let err = read_body(
            &ours,
            MAX_FRAME,
            Instant::now() + Duration::from_millis(200),
            &mut body,
        )
        .expect_err("must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(body.len(), 5);
        assert!(
            body.capacity() <= READ_CHUNK,
            "declared {MAX_FRAME} bytes, {} arrived, allocated {}",
            body.len(),
            body.capacity()
        );
    }

    #[test]
    fn a_truncated_frame_is_an_error_not_a_short_body() {
        let (mut peer, ours) = UnixStream::pair().expect("socketpair");
        peer.write_all(b"{}").expect("write");
        drop(peer);
        let mut body = Vec::new();
        read_body(&ours, 64, Instant::now() + Duration::from_secs(5), &mut body)
            .expect_err("a peer that closed mid-frame must not read as a short body");
        // The kind is the platform's to choose — Linux reports the peer's EOF as
        // UnexpectedEof, macOS surfaces EINVAL from the socket layer — and the
        // caller does not branch on it (any error logs `incomplete_frame`). The
        // contract this defends is that the read does not SUCCEED with fewer
        // bytes than the frame declared.
        assert!(
            body.len() < 64,
            "a truncated frame was accepted as a {}-byte body",
            body.len()
        );
    }

    #[test]
    fn a_zero_length_body_reads_without_touching_the_socket() {
        let (_peer, ours) = UnixStream::pair().expect("socketpair");
        let mut body = Vec::new();
        read_body(&ours, 0, Instant::now() + Duration::from_secs(5), &mut body).expect("empty");
        assert!(body.is_empty());
    }

    #[test]
    fn descriptor_exhaustion_is_survivable_but_a_real_error_is_fatal() {
        // EMFILE: the daemon must back off and keep accepting, not exit.
        assert_eq!(
            accept_backoff(&io::Error::from_raw_os_error(24)),
            Some(ACCEPT_BACKOFF)
        );
        assert_eq!(
            accept_backoff(&io::Error::from_raw_os_error(23)),
            Some(ACCEPT_BACKOFF)
        );
        assert_eq!(
            accept_backoff(&io::Error::from(io::ErrorKind::ConnectionAborted)),
            Some(Duration::ZERO)
        );
        // EINVAL on the listening socket is not something to spin on.
        assert_eq!(accept_backoff(&io::Error::from_raw_os_error(22)), None);
    }

    #[test]
    fn a_panicking_connection_returns_its_slot() {
        let live = Arc::new(AtomicUsize::new(0));
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        // More panics than there are slots: without a release that runs while
        // unwinding, the budget is gone after the second one.
        for _ in 0..4 {
            let live = Arc::clone(&live);
            let _ = std::thread::spawn(move || {
                let _slot = ConnSlot::acquire(&live, 2).expect("a slot must be free");
                panic!("validation blew up");
            })
            .join();
        }
        std::panic::set_hook(previous);
        assert_eq!(live.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn the_connection_limit_holds_and_is_not_overshot() {
        let live = Arc::new(AtomicUsize::new(0));
        let held: Vec<_> = (0..3)
            .map(|_| ConnSlot::acquire(&live, 3).expect("slot"))
            .collect();
        assert!(ConnSlot::acquire(&live, 3).is_none());
        assert_eq!(live.load(Ordering::Relaxed), 3);
        drop(held);
        assert_eq!(live.load(Ordering::Relaxed), 0);
        assert!(ConnSlot::acquire(&live, 3).is_some());
    }

    #[test]
    fn the_staging_directory_is_private_before_anything_is_bound_in_it() {
        let dir = private_staging_dir(&std::env::temp_dir()).expect("staging dir");
        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "a socket bound in here would be reachable by others: {mode:o}"
        );
        std::fs::remove_dir(&dir).expect("cleanup");
    }

}

//! The socket protocol: framing, the 1 MiB cap, the read timeout, and the
//! "one request per connection, fail closed" rules.

mod common;

use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use ocserv_samld::server::MAX_FRAME;
use ocserv_samld::{Server, Validator};

/// The XML of the SAMLRequest in an HTTP-Redirect binding URL.
fn inflate_request(url: &str) -> String {
    let encoded = url.split_once("SAMLRequest=").expect("a request").1;
    let mut decoded = Vec::new();
    let bytes = encoded.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            decoded.push(u8::from_str_radix(&encoded[i + 1..i + 3], 16).expect("hex"));
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let deflated = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        std::str::from_utf8(&decoded).expect("ascii"),
    )
    .expect("base64");
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(deflated.as_slice())
        .read_to_string(&mut xml)
        .expect("deflate");
    xml
}

/// Start a daemon on a private socket and return its path.
fn start(timeout: Duration) -> PathBuf {
    start_with(timeout, 8)
}

fn start_with(timeout: Duration, max_connections: usize) -> PathBuf {
    start_serving(timeout, max_connections, validator())
}

fn start_serving(timeout: Duration, max_connections: usize, validator: Validator) -> PathBuf {
    let path = socket_path();
    let server = Server::bind(&path, timeout, max_connections).expect("bind");
    std::thread::spawn(move || {
        let _ = server.serve(Arc::new(validator));
    });
    path
}

fn socket_path() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    std::env::temp_dir().join(format!(
        "ocserv-samld-test-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A daemon with both sockets; returns (main, seal).
fn start_with_seal_socket() -> (PathBuf, PathBuf) {
    let (main, seal) = (socket_path(), socket_path());
    let server = Server::bind(&main, Duration::from_secs(5), 8)
        .expect("bind")
        .bind_seal(&seal)
        .expect("bind seal");
    let validator =
        validator_with(config_toml(r#"idp_sso_url = "https://idp.example.com/sso""#));
    std::thread::spawn(move || {
        let _ = server.serve(Arc::new(validator));
    });
    (main, seal)
}

fn send_frame(path: &Path, body: &[u8]) -> Option<String> {
    let mut stream = UnixStream::connect(path).expect("connect");
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .expect("write length");
    stream.write_all(body).expect("write body");
    stream.flush().expect("flush");
    read_reply(&mut stream)
}

/// `None` means the daemon closed without replying.
fn read_reply(stream: &mut UnixStream) -> Option<String> {
    // Best-effort: on macOS `setsockopt(SO_RCVTIMEO)` returns EINVAL once the
    // peer has closed, where Linux accepts it. Every caller here reads a socket
    // that has already hung up, so a timeout that cannot be set costs nothing —
    // the read returns EOF immediately. Expecting it made the framing and
    // deadline tests fail on a Mac for reasons that had nothing to do with the
    // daemon.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut len = [0u8; 4];
    if stream.read_exact(&mut len).is_err() {
        return None;
    }
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut body).ok()?;
    Some(String::from_utf8(body).expect("utf-8 reply"))
}

fn request(saml_response_b64: &str, client_ip: &str) -> Vec<u8> {
    serde_json::json!({
        "v": 1,
        "op": "validate",
        "saml_response": saml_response_b64,
        "client_ip": client_ip,
    })
    .to_string()
    .into_bytes()
}

#[test]
fn a_valid_request_gets_the_documented_reply() {
    let path = start(Duration::from_secs(5));
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    let reply = send_frame(&path, &request(&b64(&xml), "203.0.113.7")).expect("reply");
    assert_eq!(
        reply,
        r#"{"v":1,"ok":true,"username":"alice@example.com","error":null}"#
    );
}

#[test]
fn a_rejected_assertion_gets_a_token_and_no_username() {
    let path = start(Duration::from_secs(5));
    let xml = Fixture::valid().signed_response_xml(Idp::attacker());
    let reply = send_frame(&path, &request(&b64(&xml), "203.0.113.7")).expect("reply");
    assert_eq!(
        reply,
        r#"{"v":1,"ok":false,"username":null,"error":"signature_invalid"}"#
    );
}

#[test]
fn the_connection_serves_exactly_one_request() {
    let path = start(Duration::from_secs(5));
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    let body = request(&b64(&xml), "203.0.113.7");

    let mut stream = UnixStream::connect(&path).expect("connect");
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .expect("write");
    stream.write_all(&body).expect("write");
    assert!(read_reply(&mut stream).is_some());
    // A second request on the same connection is never answered.
    let _ = stream.write_all(&(body.len() as u32).to_be_bytes());
    let _ = stream.write_all(&body);
    assert_eq!(read_reply(&mut stream), None);
}

#[test]
fn an_oversized_frame_is_dropped_without_a_reply() {
    let path = start(Duration::from_secs(5));
    let mut stream = UnixStream::connect(&path).expect("connect");
    // Declare more than the cap; the daemon must close before reading a byte of
    // it, so we never even send the body.
    stream
        .write_all(&((MAX_FRAME + 1) as u32).to_be_bytes())
        .expect("write length");
    stream.flush().expect("flush");
    assert_eq!(read_reply(&mut stream), None);
}

#[test]
fn a_zero_length_frame_gets_a_malformed_reply() {
    // A frame that arrives intact is always answered, however empty; only an
    // over-long one is dropped silently.
    let path = start(Duration::from_secs(5));
    assert_eq!(
        send_frame(&path, b"").as_deref(),
        Some(r#"{"v":1,"ok":false,"username":null,"error":"malformed"}"#)
    );
}

#[test]
fn a_client_that_stalls_mid_frame_is_dropped() {
    let path = start(Duration::from_millis(300));
    let mut stream = UnixStream::connect(&path).expect("connect");
    // Promise 4096 bytes, send one, then stall.
    stream.write_all(&4096u32.to_be_bytes()).expect("write");
    stream.write_all(b"{").expect("write");
    stream.flush().expect("flush");
    assert_eq!(read_reply(&mut stream), None);
}

#[test]
fn malformed_and_misversioned_requests_are_refused() {
    let path = start(Duration::from_secs(5));
    let malformed = r#"{"v":1,"ok":false,"username":null,"error":"malformed"}"#;

    for body in [
        b"not json".to_vec(),
        br#"{"v":2,"op":"validate","saml_response":"eA=="}"#.to_vec(),
        br#"{"v":1,"op":"no_such_op","saml_response":"eA=="}"#.to_vec(),
        br#"{"v":1,"op":"validate"}"#.to_vec(),
        br#"{"v":1,"op":"validate","saml_response":"eA==","surprise":true}"#.to_vec(),
    ] {
        assert_eq!(
            send_frame(&path, &body).as_deref(),
            Some(malformed),
            "body {:?}",
            String::from_utf8_lossy(&body)
        );
    }
}

#[test]
fn a_started_login_validates_only_the_response_to_its_request() {
    let path = start_serving(
        Duration::from_secs(5),
        8,
        validator_with(config_toml(r#"idp_sso_url = "https://idp.example.com/sso""#)),
    );
    let reply = send_frame(&path, br#"{"v":1,"op":"start","relay_state":"00ab"}"#)
        .expect("a start reply");
    let reply: serde_json::Value = serde_json::from_str(&reply).expect("json");
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(reply["url"]
        .as_str()
        .expect("url")
        .starts_with("https://idp.example.com/sso?SAMLRequest="));
    let request_id = reply["request_id"].as_str().expect("request_id").to_owned();

    let mut answer = Fixture::valid();
    answer.scd_in_response_to = Some(request_id.clone());
    answer.response_in_response_to = Some(request_id.clone());
    let saml_response = b64(&answer.signed_response_xml(Idp::good()));

    let validate = |in_response_to: &str| {
        serde_json::json!({
            "v": 1, "op": "validate",
            "saml_response": saml_response,
            "in_response_to": in_response_to,
        })
        .to_string()
        .into_bytes()
    };
    // The wrong request first: a rejection does not burn the assertion ID.
    assert_eq!(
        send_frame(&path, &validate("_ffffffffffffffffffffffffffffffffffffffff")).as_deref(),
        Some(r#"{"v":1,"ok":false,"username":null,"error":"request_mismatch"}"#)
    );
    assert_eq!(
        send_frame(&path, &validate(&request_id)).as_deref(),
        Some(r#"{"v":1,"ok":true,"username":"alice@example.com","error":null}"#)
    );
}

#[test]
fn a_start_is_refused_in_its_own_shape() {
    let unconfigured = start(Duration::from_secs(5));
    assert_eq!(
        send_frame(&unconfigured, br#"{"v":1,"op":"start","relay_state":"00ab"}"#).as_deref(),
        Some(r#"{"v":1,"ok":false,"url":null,"request_id":null,"error":"not_configured"}"#)
    );

    let path = start_serving(
        Duration::from_secs(5),
        8,
        validator_with(config_toml(r#"idp_sso_url = "https://idp.example.com/sso""#)),
    );
    let malformed = r#"{"v":1,"ok":false,"url":null,"request_id":null,"error":"malformed"}"#;
    for body in [
        br#"{"v":1,"op":"start"}"#.to_vec(),
        br#"{"v":1,"op":"start","relay_state":"00ab","saml_response":"eA=="}"#.to_vec(),
    ] {
        assert_eq!(send_frame(&path, &body).as_deref(), Some(malformed));
    }
    assert_eq!(
        send_frame(&path, br#"{"v":1,"op":"start","relay_state":"a&b=c"}"#).as_deref(),
        Some(r#"{"v":1,"ok":false,"url":null,"request_id":null,"error":"bad_relay_state"}"#)
    );
}

#[test]
fn a_login_gives_a_hint_that_signs_its_session_out_at_the_idp() {
    let path = start_serving(
        Duration::from_secs(5),
        8,
        validator_with(config_toml(r#"idp_slo_url = "https://idp.example.com/slo""#)),
    );
    let mut fixture = Fixture::valid();
    fixture.session_indexes = vec!["idx-1".to_owned()];
    // in canonical (attribute) order, as the fixture is signed as built
    fixture.name_id_qualifiers = concat!(
        r#" NameQualifier="https://idp.example.com""#,
        r#" SPNameQualifier="https://vpn.example.com/sp""#
    )
    .to_owned();
    let reply = send_frame(
        &path,
        &request(&b64(&fixture.signed_response_xml(Idp::good())), "203.0.113.7"),
    )
    .expect("a validate reply");
    let reply: serde_json::Value = serde_json::from_str(&reply).expect("json");
    assert_eq!(reply["ok"], true, "{reply}");
    let hint = reply["logout_hint"].as_str().expect("a logout hint").to_owned();

    let logout = serde_json::json!({ "v": 1, "op": "logout", "logout_hint": hint })
        .to_string()
        .into_bytes();
    let reply = send_frame(&path, &logout).expect("a logout reply");
    let reply: serde_json::Value = serde_json::from_str(&reply).expect("json");
    assert_eq!(reply["ok"], true, "{reply}");
    let url = reply["url"].as_str().expect("url");
    assert!(url.starts_with("https://idp.example.com/slo?SAMLRequest="));
    // the request names the session the assertion opened, as it named it
    let xml = inflate_request(url);
    assert!(
        xml.contains(concat!(
            r#"<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent""#,
            r#" NameQualifier="https://idp.example.com""#,
            r#" SPNameQualifier="https://vpn.example.com/sp">alice@example.com</saml:NameID>"#,
        )),
        "{xml}"
    );
    assert!(xml.contains("<samlp:SessionIndex>idx-1</samlp:SessionIndex>"), "{xml}");

    // a login whose assertion names no session, or two, gives no hint
    let mut two = Fixture::valid().with_id("_assertion-3");
    two.session_indexes = vec!["idx-1".to_owned(), "idx-2".to_owned()];
    for fixture in [Fixture::valid().with_id("_assertion-2"), two] {
        let reply = send_frame(
            &path,
            &request(&b64(&fixture.signed_response_xml(Idp::good())), "203.0.113.7"),
        )
        .expect("a validate reply");
        assert!(reply.contains(r#""ok":true"#), "{reply}");
        assert!(!reply.contains("logout_hint"), "{reply}");
    }
}

#[test]
fn without_an_slo_url_a_login_gives_no_hint() {
    let path = start(Duration::from_secs(5));
    let mut fixture = Fixture::valid();
    fixture.session_indexes = vec!["idx-1".to_owned()];
    assert_eq!(
        send_frame(
            &path,
            &request(&b64(&fixture.signed_response_xml(Idp::good())), "203.0.113.7")
        )
        .as_deref(),
        Some(r#"{"v":1,"ok":true,"username":"alice@example.com","error":null}"#)
    );
}

#[test]
fn a_logout_is_refused_in_its_own_shape() {
    let unconfigured = start(Duration::from_secs(5));
    assert_eq!(
        send_frame(&unconfigured, br#"{"v":1,"op":"logout","logout_hint":"YQ.Zg...cw"}"#).as_deref(),
        Some(r#"{"v":1,"ok":false,"url":null,"error":"not_configured"}"#)
    );

    let path = start_serving(
        Duration::from_secs(5),
        8,
        validator_with(config_toml(r#"idp_slo_url = "https://idp.example.com/slo""#)),
    );
    let malformed = r#"{"v":1,"ok":false,"url":null,"error":"malformed"}"#;
    for body in [
        br#"{"v":1,"op":"logout"}"#.to_vec(),
        br#"{"v":2,"op":"logout","logout_hint":"YQ.Zg...cw"}"#.to_vec(),
        br#"{"v":1,"op":"logout","logout_hint":"YQ.Zg...cw","relay_state":"00ab"}"#.to_vec(),
    ] {
        assert_eq!(send_frame(&path, &body).as_deref(), Some(malformed));
    }
    assert_eq!(
        send_frame(&path, br#"{"v":1,"op":"logout","logout_hint":"a<b"}"#).as_deref(),
        Some(r#"{"v":1,"ok":false,"url":null,"error":"bad_hint"}"#)
    );
}

#[test]
fn the_main_socket_is_owner_only_and_the_seal_socket_group_too() {
    use std::os::unix::fs::PermissionsExt;
    let (main, seal) = start_with_seal_socket();
    let mode = |p: &PathBuf| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode(&main), 0o600, "the main socket must be 0600");
    assert_eq!(mode(&seal), 0o660, "the seal socket must be 0660");
}

#[test]
fn the_seal_socket_serves_sealing_and_nothing_else() {
    let (main, seal) = start_with_seal_socket();
    let saml_response = b64(&Fixture::valid().signed_response_xml(Idp::good()));

    // Refused in each operation's own shape, without spending the assertion.
    assert_eq!(
        send_frame(&seal, &request(&saml_response, "203.0.113.7")).as_deref(),
        Some(r#"{"v":1,"ok":false,"username":null,"error":"forbidden"}"#)
    );
    assert_eq!(
        send_frame(&seal, br#"{"v":1,"op":"start","relay_state":"00ab"}"#).as_deref(),
        Some(r#"{"v":1,"ok":false,"url":null,"request_id":null,"error":"forbidden"}"#)
    );
    assert_eq!(
        send_frame(&seal, br#"{"v":1,"op":"logout","logout_hint":"YQ.Zg...cw"}"#).as_deref(),
        Some(r#"{"v":1,"ok":false,"url":null,"error":"forbidden"}"#)
    );
    // Sealing is served: a bad key is refused for what it is.
    assert_eq!(
        send_frame(&seal, br#"{"v":1,"op":"seal_sso_token","token":"abc","client_key":"AA"}"#)
            .as_deref(),
        Some(r#"{"v":1,"ok":false,"blob":null,"error":"bad_client_key"}"#)
    );
    // The assertion refused on the seal socket is still good on the main one.
    assert_eq!(
        send_frame(&main, &request(&saml_response, "203.0.113.7")).as_deref(),
        Some(r#"{"v":1,"ok":true,"username":"alice@example.com","error":null}"#)
    );
}

#[test]
fn a_request_whose_op_can_be_read_is_answered_in_that_ops_shape() {
    let (main, _) = start_with_seal_socket();
    let start_malformed = r#"{"v":1,"ok":false,"url":null,"request_id":null,"error":"malformed"}"#;
    assert_eq!(
        send_frame(&main, br#"{"v":2,"op":"start","relay_state":"00ab"}"#).as_deref(),
        Some(start_malformed)
    );
    assert_eq!(
        send_frame(&main, br#"{"v":2,"op":"seal_sso_token","token":"a","client_key":"AA"}"#)
            .as_deref(),
        Some(r#"{"v":1,"ok":false,"blob":null,"error":"malformed"}"#)
    );
}

#[test]
fn a_degenerate_request_id_binds_nothing() {
    let path = start(Duration::from_secs(5));
    let mut fixture = Fixture::valid();
    fixture.scd_in_response_to = Some(String::new());
    fixture.response_in_response_to = Some(String::new());
    let body = serde_json::json!({
        "v": 1, "op": "validate",
        "saml_response": b64(&fixture.signed_response_xml(Idp::good())),
        "in_response_to": "",
    })
    .to_string();
    assert_eq!(
        send_frame(&path, body.as_bytes()).as_deref(),
        Some(r#"{"v":1,"ok":false,"username":null,"error":"malformed"}"#)
    );
}

#[test]
fn binding_publishes_the_socket_and_leaves_nothing_else_behind() {
    // The socket is published by renaming it out of a private directory, so that
    // it is never world-connectable at any path. Once bind returns, that
    // directory must be gone rather than left sitting in /run.
    let dir = std::env::temp_dir().join(format!("samld-bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("s.sock");

    let server = Server::bind(&path, Duration::from_secs(5), 1).expect("bind");
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("readdir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries,
        vec!["s.sock".to_owned()],
        "staging residue left behind"
    );

    drop(server);
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn a_length_prefix_that_understates_the_body_ignores_the_tail() {
    // Ten bytes are claimed and a whole valid request follows. Only the ten
    // bytes are a frame; the tail must never be parsed as a second request.
    let path = start(Duration::from_secs(5));
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    let body = request(&b64(&xml), "203.0.113.7");

    let mut stream = UnixStream::connect(&path).expect("connect");
    stream.write_all(&10u32.to_be_bytes()).expect("write");
    stream.write_all(&body).expect("write");
    stream.flush().expect("flush");
    assert_eq!(
        read_reply(&mut stream).as_deref(),
        Some(r#"{"v":1,"ok":false,"username":null,"error":"malformed"}"#)
    );
    assert_eq!(read_reply(&mut stream), None, "the tail was answered too");
}

#[test]
fn a_client_that_dribbles_is_dropped_at_the_absolute_deadline() {
    // One byte every 50 ms keeps a per-read timeout alive for ever. The deadline
    // is absolute, so the connection dies at the timeout regardless of progress.
    let path = start(Duration::from_millis(300));
    let mut stream = UnixStream::connect(&path).expect("connect");
    stream.write_all(&4096u32.to_be_bytes()).expect("write");
    let started = std::time::Instant::now();
    for _ in 0..60 {
        if stream
            .write_all(b"{")
            .and_then(|()| stream.flush())
            .is_err()
        {
            break; // the daemon closed on us, which is the point
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(read_reply(&mut stream), None);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the deadline is per-read, not absolute: held for {:?}",
        started.elapsed()
    );
}

#[test]
fn an_absurd_configured_timeout_does_not_wedge_the_daemon() {
    // `Instant + Duration` panics on overflow, and the deadline is where a
    // caller-supplied timeout reaches that addition. A panicking connection
    // thread would also have leaked its slot, so the daemon would then have
    // refused everything after `max_connections` of these.
    let path = start_with(Duration::from_secs(u64::MAX), 2);
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    for i in 0..6 {
        let reply = send_frame(&path, &request(&b64(&xml), "203.0.113.7"));
        // Only the first is fresh; the rest are replays of the same assertion.
        let expected = if i == 0 {
            r#"{"v":1,"ok":true,"username":"alice@example.com","error":null}"#
        } else {
            r#"{"v":1,"ok":false,"username":null,"error":"replayed"}"#
        };
        assert_eq!(
            reply.as_deref(),
            Some(expected),
            "request {i} went unanswered"
        );
    }
}

#[test]
fn connections_beyond_the_limit_are_closed_and_the_slots_come_back() {
    // Fill the limit with peers that say nothing, confirm the next one is closed
    // rather than queued, then confirm the daemon serves normally again once the
    // stalled ones have timed out. That last step is what proves a slot is
    // released on every exit path.
    let path = start_with(Duration::from_millis(1500), 2);
    let held: Vec<UnixStream> = (0..2)
        .map(|_| UnixStream::connect(&path).expect("connect"))
        .collect();
    // Give the daemon a moment to accept both before probing the limit.
    std::thread::sleep(Duration::from_millis(100));

    let mut over = UnixStream::connect(&path).expect("connect");
    let mut byte = [0u8; 1];
    over.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    assert_eq!(
        over.read(&mut byte).ok(),
        Some(0),
        "a connection past the limit must be closed, not served"
    );

    drop(held);
    std::thread::sleep(Duration::from_millis(500));
    let xml = Fixture::valid().signed_response_xml(Idp::good());
    assert!(
        send_frame(&path, &request(&b64(&xml), "203.0.113.7")).is_some(),
        "the connection budget was never returned"
    );
}

/// The shipped systemd unit sets `UMask=0117` so the published socket lands
/// 0660 for the `ocserv` group. A `DirBuilder::mode()` is masked by that, which
/// turns the daemon's private staging directory into 0600 — no execute bit, so
/// nothing can be bound inside it and the daemon dies with EACCES before it
/// ever listens. That is not a theoretical mode nit: it stopped the daemon
/// starting under its own unit on a real gateway, while starting fine by hand
/// under the default 0022. Run the real binary under the unit's umask.
// Linux-only: the check reads /proc/self/status, which macOS does not have. The
// test is worth keeping verbatim — it is what caught the daemon failing to start
// under its own unit on a real gateway — and it runs wherever the daemon runs.
#[test]
#[cfg(target_os = "linux")]
fn the_daemon_starts_under_the_units_umask() {
    use std::io::Read;
    use std::process::{Command, Stdio};

    let dir = std::env::temp_dir().join(format!("samld-umask-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    let sock = dir.join("s.sock");
    let seal = dir.join("seal.sock");
    let cfg = dir.join("config.toml");
    let cert = dir.join("idp.pem");
    // Any parseable cert: startup must reach bind() before it is ever used.
    std::fs::write(&cert, &common::Idp::good().cert_pem).expect("cert");
    std::fs::write(
        &cfg,
        format!(
            "socket_path = \"{}\"\nseal_socket_path = \"{}\"\n\
             sp_entity_id = \"https://sp.example.com/meta\"\n\
             acs_url = \"https://sp.example.com/acs\"\nidp_cert = \"{}\"\n",
            sock.display(),
            seal.display(),
            cert.display()
        ),
    )
    .expect("config");

    // The daemon refuses to run as root by design, and `cargo test` is often
    // root on a build host, so drop to `nobody` in that case. The workdir has
    // to be writable by it for the bind, which is the whole point of the test.
    let as_root = std::fs::metadata("/proc/self").map(|_| euid_is_zero()).unwrap_or(false);
    let launch = if as_root {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("workdir");
        format!(
            "umask 0117; exec setpriv --reuid=nobody --regid=$(id -g nobody) --clear-groups '{}' --config '{}'",
            env!("CARGO_BIN_EXE_ocserv-samld"),
            cfg.display()
        )
    } else {
        format!(
            "umask 0117; exec '{}' --config '{}'",
            env!("CARGO_BIN_EXE_ocserv-samld"),
            cfg.display()
        )
    };
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(launch)
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    let mut listening = false;
    for _ in 0..100 {
        if sock.exists() && seal.exists() {
            listening = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = child.kill();
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let _ = child.wait();
    std::fs::remove_dir_all(&dir).ok();

    assert!(
        listening,
        "daemon never bound its sockets under UMask=0117 — it cannot start \
         under its own systemd unit. stderr: {}",
        err.trim()
    );
}


#[cfg(target_os = "linux")]
fn euid_is_zero() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(|v| v == "0"))
        })
        .unwrap_or(false)
}

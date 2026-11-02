//! HOW TO RUN
//!
//!   ocserv-samld [--config /etc/ocserv-samld/config.toml] [--check-config]
//!
//! Under systemd, with `User=ocserv-samld` and `Group=ocserv`: the main socket
//! is `0600`, reachable by the root ocserv process alone, and the optional seal
//! socket `ocserv-samld:ocserv 0660`. See `../README.md` for the unit and the
//! sandbox settings.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ocserv_samld::{Config, Server, Validator};

const DEFAULT_CONFIG: &str = "/etc/ocserv-samld/config.toml";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ocserv-samld: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut config_path = PathBuf::from(DEFAULT_CONFIG);
    let mut check_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                config_path = args
                    .next()
                    .ok_or_else(|| "--config needs a path".to_owned())?
                    .into();
            }
            "--check-config" => check_only = true,
            "--help" | "-h" => {
                println!("usage: ocserv-samld [--config PATH] [--check-config]");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    // The daemon holds no privilege it needs, and root is a privilege it does
    // not need. Refusing here means a misconfigured unit fails loudly at
    // startup instead of quietly running the XML parser as root.
    let (uid, euid) = self_uids()?;
    if uid == 0 || euid == 0 {
        return Err("refusing to run as root".to_owned());
    }

    let config = Config::load(&config_path).map_err(|e| e.to_string())?;
    let validator = Validator::from_config(config).map_err(|e| e.to_string())?;

    if check_only {
        println!("configuration OK");
        return Ok(());
    }

    let socket_path = validator.config().socket_path.clone();
    let timeout = Duration::from_secs(validator.config().read_timeout_secs);
    let max_connections = validator.config().max_connections;

    let mut server = Server::bind(&socket_path, timeout, max_connections)
        .map_err(|e| format!("bind {}: {e}", socket_path.display()))?;
    eprintln!("listening on {}", socket_path.display());
    if let Some(seal_path) = validator.config().seal_socket_path.clone() {
        server = server
            .bind_seal(&seal_path)
            .map_err(|e| format!("bind {}: {e}", seal_path.display()))?;
        eprintln!("sealing tokens only on {}", seal_path.display());
    }

    server
        .serve(Arc::new(validator))
        .map_err(|e| format!("accept: {e}"))
}

/// Real and effective uid, read from procfs so the daemon needs no libc call
/// and the crate stays `forbid(unsafe_code)`.
fn self_uids() -> Result<(u32, u32), String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("/proc/self/status: {e}"))?;
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .ok_or_else(|| "no Uid line in /proc/self/status".to_owned())?;
    let mut fields = line.split_ascii_whitespace();
    let uid = parse_uid(fields.next())?;
    let euid = parse_uid(fields.next())?;
    Ok((uid, euid))
}

fn parse_uid(field: Option<&str>) -> Result<u32, String> {
    field
        .and_then(|f| f.parse().ok())
        .ok_or_else(|| "malformed Uid line in /proc/self/status".to_owned())
}

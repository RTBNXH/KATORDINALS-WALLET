// KATORDINALS WALLET desktop shell (Tauri 2).
// Pre-audit, testnet/regtest only, NO REAL FUNDS.
// Desktop connect: katordinals://connect?origin=&nonce=&chain=&exp=
// Exact-origin allowlist, single-use nonce, 5-min expiry. Approval in
// this app returns ONLY the public account address + network, via a
// 127.0.0.1 loopback callback (exact CORS origin) or a copy-paste code.
// No seed/key/password ever crosses this boundary.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const ALLOWED_ORIGINS: [&str; 2] = [
    "https://8ie8ieengine.xyz",
    "https://rtbnxh.github.io",
];
const ALLOWED_CHAINS: [&str; 2] = ["kat:regtest", "kat:testnet"];
const CALLBACK_PORT: u16 = 17331;
const MAX_TTL_MS: u64 = 300_000;

#[derive(Clone, serde::Serialize)]
struct PendingConnect {
    origin: String,
    nonce: String,
    chain: String,
    exp: u64,
}

#[derive(Default)]
struct ConnectState {
    pending: Mutex<Option<PendingConnect>>,
    result: Mutex<Option<serde_json::Value>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Parse + validate a katordinals://connect deep link. Fail closed.
fn parse_connect_link(url: &str, now: u64) -> Result<PendingConnect, String> {
    let rest = url
        .strip_prefix("katordinals://connect?")
        .ok_or("BAD_LINK")?;
    if rest.len() > 1024 {
        return Err("BAD_LINK".into());
    }
    let mut origin = None;
    let mut nonce = None;
    let mut chain = None;
    let mut exp = None;
    for pair in rest.split('&') {
        let (k, v) = pair.split_once('=').ok_or("BAD_LINK")?;
        let v = pct_decode(v).ok_or("BAD_LINK")?;
        match k {
            "origin" if origin.is_none() => origin = Some(v),
            "nonce" if nonce.is_none() => nonce = Some(v),
            "chain" if chain.is_none() => chain = Some(v),
            "exp" if exp.is_none() => exp = Some(v),
            _ => return Err("BAD_LINK".into()), // unknown/dup param
        }
    }
    let origin = origin.ok_or("BAD_LINK")?;
    if !ALLOWED_ORIGINS.contains(&origin.as_str()) {
        return Err("ORIGIN_REJECTED".into());
    }
    let nonce = nonce.ok_or("BAD_LINK")?;
    if nonce.len() != 32 || !nonce.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("BAD_NONCE".into());
    }
    let chain = chain.ok_or("BAD_LINK")?;
    if !ALLOWED_CHAINS.contains(&chain.as_str()) {
        return Err("CHAIN_REJECTED".into());
    }
    let exp: u64 = exp.ok_or("BAD_LINK")?.parse().map_err(|_| "BAD_EXP")?;
    if exp <= now || exp > now + MAX_TTL_MS {
        return Err("EXPIRED".into());
    }
    Ok(PendingConnect { origin, nonce, chain, exp })
}

fn valid_account(a: &str) -> bool {
    // Testnet default tkat1; bcrt1 regtest explicit. kat1 mainnet rejected.
    (a.starts_with("tkat1") || a.starts_with("bcrt1"))
        && a.len() >= 14
        && a.len() <= 90
        && a.bytes().all(|c| c.is_ascii_alphanumeric())
}

fn b64url(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.len();
        let v = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(T[(v >> 18) as usize & 63] as char);
        out.push(T[(v >> 12) as usize & 63] as char);
        if n > 1 { out.push(T[(v >> 6) as usize & 63] as char); }
        if n > 2 { out.push(T[v as usize & 63] as char); }
    }
    out
}

/// Serve the approved result once on 127.0.0.1 for the portal to poll.
/// Exact CORS origin + exact nonce; anything else gets 403, no data.
fn serve_callback(state: std::sync::Arc<ConnectState>) {
    std::thread::spawn(move || {
        let listener = match TcpListener::bind(("127.0.0.1", CALLBACK_PORT)) {
            Ok(l) => l,
            Err(_) => return, // copy-code fallback still works
        };
        let _ = listener.set_nonblocking(false);
        for stream in listener.incoming().take(40) {
            let mut stream = match stream { Ok(s) => s, Err(_) => continue };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let result = state.result.lock().ok().and_then(|g| g.clone());
            let (status, body, cors) = match &result {
                Some(r) => {
                    let nonce = r["nonce"].as_str().unwrap_or("");
                    let origin = r["origin"].as_str().unwrap_or("");
                    let path_ok = req.starts_with(&format!("GET /callback?nonce={nonce} "));
                    let origin_ok = req.lines().any(|l| {
                        l.to_ascii_lowercase().starts_with("origin:")
                            && l.split_once(':').map(|(_, v)| v.trim()) == Some(origin)
                    });
                    let expired = r["exp"].as_u64().unwrap_or(0) <= now_ms();
                    if path_ok && origin_ok && !expired {
                        ("200 OK", r.to_string(), origin.to_string())
                    } else {
                        ("403 Forbidden", "{\"error\":\"REJECTED\"}".into(), String::new())
                    }
                }
                None => ("404 Not Found", "{\"error\":\"PENDING\"}".into(), String::new()),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{}Cache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                if cors.is_empty() { String::new() } else {
                    format!("Access-Control-Allow-Origin: {cors}\r\nVary: Origin\r\n")
                },
                body.len(), body
            );
            let _ = stream.write_all(resp.as_bytes());
            if status == "200 OK" {
                if let Ok(mut g) = state.result.lock() { *g = None; } // single use
                break;
            }
        }
    });
}

#[tauri::command]
fn shell_info() -> serde_json::Value {
    serde_json::json!({
        "platform": "desktop",
        "network": "testnet/regtest",
        "preAudit": true,
        "realFunds": false,
        "balance": "UNKNOWN"
    })
}

#[tauri::command]
fn get_pending_connect(
    state: tauri::State<'_, std::sync::Arc<ConnectState>>,
) -> Option<PendingConnect> {
    let mut g = state.pending.lock().ok()?;
    if let Some(p) = g.as_ref() {
        if p.exp <= now_ms() {
            *g = None;
            return None;
        }
    }
    g.clone()
}

#[tauri::command]
fn approve_connect(
    state: tauri::State<'_, std::sync::Arc<ConnectState>>,
    account: String,
    network: String,
) -> Result<serde_json::Value, String> {
    if !valid_account(&account) {
        return Err("BAD_ACCOUNT".into());
    }
    if !["testnet", "regtest"].contains(&network.as_str()) { // mainnet-address-only rejected
        return Err("BAD_NETWORK".into());
    }
    let pending = {
        let mut g = state.pending.lock().map_err(|_| "LOCKED")?;
        g.take().ok_or("NO_PENDING")? // single use
    };
    if pending.exp <= now_ms() {
        return Err("EXPIRED".into());
    }
    let result = serde_json::json!({
        "v": 1, "type": "katordinals-desktop-connect",
        "origin": pending.origin, "nonce": pending.nonce,
        "chain": pending.chain, "account": account,
        "network": network, "exp": pending.exp
    });
    let code = b64url(result.to_string().as_bytes());
    if let Ok(mut g) = state.result.lock() {
        *g = Some(result.clone());
    }
    serve_callback(state.inner().clone());
    Ok(serde_json::json!({ "code": code, "result": result }))
}

#[tauri::command]
fn reject_connect(state: tauri::State<'_, std::sync::Arc<ConnectState>>) {
    if let Ok(mut g) = state.pending.lock() { *g = None; }
}

/// Disconnect-from-site for desktop-connect mode: pending request and
/// the approved loopback result die, so the portal can neither fetch
/// the callback nor reuse the session. Reconnect needs a fresh
/// deep link + approval in this app.
fn clear_connect(state: &ConnectState) {
    if let Ok(mut g) = state.pending.lock() { *g = None; }
    if let Ok(mut g) = state.result.lock() { *g = None; }
}

#[tauri::command]
fn disconnect_connect(state: tauri::State<'_, std::sync::Arc<ConnectState>>) {
    clear_connect(&state);
}

/// Windows: register katordinals:// for the current user (HKCU, no admin).
#[cfg(windows)]
fn register_protocol() {
    if let Ok(exe) = std::env::current_exe() {
        let exe = exe.to_string_lossy().to_string();
        let _ = std::process::Command::new("reg")
            .args(["add", r"HKCU\Software\Classes\katordinals", "/ve", "/d",
                   "URL:KATORDINALS WALLET", "/f"])
            .output();
        let _ = std::process::Command::new("reg")
            .args(["add", r"HKCU\Software\Classes\katordinals", "/v", "URL Protocol",
                   "/d", "", "/f"])
            .output();
        let _ = std::process::Command::new("reg")
            .args(["add", r"HKCU\Software\Classes\katordinals\shell\open\command",
                   "/ve", "/d", &format!("\"{exe}\" \"%1\""), "/f"])
            .output();
    }
}
#[cfg(not(windows))]
fn register_protocol() {}

fn main() {
    register_protocol();
    let state = std::sync::Arc::new(ConnectState::default());
    // Deep link arrives as argv[1] from the OS protocol handler.
    if let Some(arg) = std::env::args().nth(1) {
        if arg.starts_with("katordinals://") {
            if let Ok(p) = parse_connect_link(&arg, now_ms()) {
                if let Ok(mut g) = state.pending.lock() {
                    *g = Some(p);
                }
            }
        }
    }
    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            shell_info, get_pending_connect, approve_connect, reject_connect,
            disconnect_connect
        ])
        .run(tauri::generate_context!())
        .expect("error while running KATORDINALS WALLET");
}

#[cfg(test)]
mod tests {
    use super::*;
    fn link(origin: &str, nonce: &str, chain: &str, exp: u64) -> String {
        format!("katordinals://connect?origin={}&nonce={nonce}&chain={chain}&exp={exp}",
            origin.replace(':', "%3A").replace('/', "%2F"))
    }
    #[test]
    fn accepts_exact_origin() {
        let p = parse_connect_link(
            &link("https://rtbnxh.github.io", &"a".repeat(32), "kat:testnet", 1_100_000),
            1_000_000).unwrap();
        assert_eq!(p.origin, "https://rtbnxh.github.io");
    }
    #[test]
    fn rejects_spoof_origin_and_subdomain() {
        for o in ["https://evil.example", "https://rtbnxh.github.io.evil.example",
                  "http://rtbnxh.github.io"] {
            assert!(parse_connect_link(
                &link(o, &"a".repeat(32), "kat:testnet", 1_100_000), 1_000_000).is_err());
        }
    }
    #[test]
    fn rejects_expired_long_ttl_bad_nonce_mainnet_extra_param() {
        let n = "a".repeat(32);
        assert!(parse_connect_link(&link("https://8ie8ieengine.xyz", &n, "kat:testnet", 999_999), 1_000_000).is_err());
        assert!(parse_connect_link(&link("https://8ie8ieengine.xyz", &n, "kat:testnet", 9_999_999), 1_000_000).is_err());
        assert!(parse_connect_link(&link("https://8ie8ieengine.xyz", "xyz", "kat:testnet", 1_100_000), 1_000_000).is_err());
        assert!(parse_connect_link(&link("https://8ie8ieengine.xyz", &n, "kat:mainnet", 1_100_000), 1_000_000).is_err());
        let extra = format!("{}&seed=abc", link("https://8ie8ieengine.xyz", &n, "kat:testnet", 1_100_000));
        assert!(parse_connect_link(&extra, 1_000_000).is_err());
    }
    #[test]
    fn disconnect_clears_pending_and_result() {
        let state = ConnectState::default();
        *state.pending.lock().unwrap() = Some(PendingConnect {
            origin: "https://8ie8ieengine.xyz".into(), nonce: "a".repeat(32),
            chain: "kat:testnet".into(), exp: 9_999_999,
        });
        *state.result.lock().unwrap() =
            Some(serde_json::json!({"origin": "https://8ie8ieengine.xyz"}));
        clear_connect(&state);
        assert!(state.pending.lock().unwrap().is_none());
        assert!(state.result.lock().unwrap().is_none());
    }
    #[test]
    fn account_validation() {
        assert!(valid_account("tkat1qqqqqqqqqqqqqqqqqq"));
        assert!(!valid_account("kat1qqqqqqqqqqqqqqqqqq")); // mainnet rejected
        assert!(!valid_account("bc1qqqqqqqqqqqqqqqqqqq"));
        assert!(!valid_account("tkat1';DROP"));
    }
}

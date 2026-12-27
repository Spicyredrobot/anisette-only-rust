//! Zero-dependency WASI (`wasm32-wasip1`) offline Anisette header & sync CLI
//! for a-Shell mini (`wasm` / `wasm3`).
//!
//! Build:
//!   rustup target add wasm32-wasip1
//!   cargo build --release --target wasm32-wasip1 --example adi_wasm
//!
//! Run in a-Shell mini (uses an already-provisioned state JSON and cached IdMS assets):
//!   wasm adi_wasm.wasm --state anisette_state.json --assets-dir assets
//!   wasm adi_wasm.wasm --state anisette_state.json --assets-dir assets --sync <BASE64_SIM>
//!
//! WASI preview 1 does not provide outbound TCP sockets, so initial provisioning
//! happens once on Linux/macOS/iSH, and all subsequent header generation runs
//! offline inside a-Shell mini.

use anisette_only::adi_core;

use std::env;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_CLIENT_INFO: &str =
    "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";

#[derive(Debug, Clone)]
struct DeviceState {
    local_user: String,
    device_id: String,
    routing: String,
    client_info: String,
    locale: String,
    time_zone: String,
    idms_state: String,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let mut chars = rest[colon + 1..].trim_start().chars();
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn load_state(path: &str) -> Result<DeviceState, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading state file '{}': {}", path, e))?;
    let idms_state = extract_json_string(&text, "idmsState")
        .ok_or_else(|| format!("State file '{}' has no idmsState (provision once first)", path))?;
    Ok(DeviceState {
        local_user: extract_json_string(&text, "localUser")
            .ok_or_else(|| format!("State file '{}' missing localUser", path))?,
        device_id: extract_json_string(&text, "deviceId")
            .ok_or_else(|| format!("State file '{}' missing deviceId", path))?,
        routing: extract_json_string(&text, "routing").unwrap_or_else(|| "17106176".to_string()),
        client_info: extract_json_string(&text, "clientInfo")
            .unwrap_or_else(|| DEFAULT_CLIENT_INFO.to_string()),
        locale: extract_json_string(&text, "locale").unwrap_or_else(|| "en_US".to_string()),
        time_zone: extract_json_string(&text, "timeZone").unwrap_or_else(|| "UTC".to_string()),
        idms_state,
    })
}

fn format_iso8601_utc(unix_sec: i64) -> String {
    let days = unix_sec.div_euclid(86_400);
    let secs_of_day = unix_sec.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, minute, second
    )
}

fn fill_nonzero_deterministic(seed: i64, n: usize) -> Vec<u8> {
    let mut x = (seed as u64) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = (x & 0xFF) as u8;
        if b != 0 {
            out.push(b);
        }
    }
    out
}

fn print_usage() {
    eprintln!("Usage: adi_wasm [--state anisette_state.json] [--assets-dir DIR] [--sync BASE64_SIM] [--time UNIX_SEC]");
    eprintln!("Offline Anisette header and sync generator for a-Shell mini (wasm32-wasip1).");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut state_path = "anisette_state.json".to_string();
    let mut assets_dir: Option<String> = None;
    let mut sim_b64: Option<String> = None;
    let mut unix_override: Option<i64> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_usage();
                return;
            }
            "--state" => {
                if i + 1 < args.len() {
                    state_path = args[i + 1].clone();
                    i += 1;
                }
            }
            "--assets-dir" => {
                if i + 1 < args.len() {
                    assets_dir = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--sync" => {
                if i + 1 < args.len() {
                    sim_b64 = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--time" => {
                if i + 1 < args.len() {
                    unix_override = args[i + 1].parse::<i64>().ok();
                    i += 1;
                }
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                print_usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if assets_dir.is_none() {
        eprintln!("Tip: on a-Shell mini, pass --assets-dir <path-to-8-idms-assets>.");
    }
    adi_core::configure_assets(assets_dir, None);

    let unix_sec = unix_override.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });

    let state = match load_state(&state_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    let idms_bytes = match adi_core::base64_decode(&state.idms_state) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Error decoding idmsState: {}", e);
            std::process::exit(1);
        }
    };
    let idms = match adi_core::Idms::parse(&idms_bytes) {
        Ok(idms) => idms,
        Err(e) => {
            eprintln!("Error parsing idmsState: {}", e);
            std::process::exit(1);
        }
    };

    let (mid, otp) = if let Some(sim) = sim_b64.as_deref() {
        let sim_bytes = match adi_core::base64_decode(sim) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Error decoding --sync base64: {}", e);
                std::process::exit(1);
            }
        };
        let pad_vec = fill_nonzero_deterministic(unix_sec, 13);
        let mut pad = [0u8; 13];
        pad.copy_from_slice(&pad_vec);
        match idms.synchronize(&sim_bytes, unix_sec, pad) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("Error generating sync response: {}", e);
                std::process::exit(1);
            }
        }
    } else {
        match idms.headers(unix_sec) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("Error generating headers: {}", e);
                std::process::exit(1);
            }
        }
    };

    let mid_b64 = adi_core::base64_encode(&mid);
    let otp_b64 = adi_core::base64_encode(&otp);
    println!("{{");
    println!("  \"X-Apple-I-MD-M\": \"{}\",", json_escape(&mid_b64));
    if sim_b64.is_some() {
        println!("  \"srm\": \"{}\",", json_escape(&otp_b64));
    } else {
        println!("  \"X-Apple-I-MD\": \"{}\",", json_escape(&otp_b64));
    }
    println!("  \"X-Apple-I-MD-LU\": \"{}\",", json_escape(&state.local_user));
    println!("  \"X-Apple-I-MD-RINFO\": \"{}\",", json_escape(&state.routing));
    println!("  \"X-Mme-Device-Id\": \"{}\",", json_escape(&state.device_id));
    println!("  \"X-MMe-Client-Info\": \"{}\",", json_escape(&state.client_info));
    println!("  \"X-Apple-I-Client-Time\": \"{}\",", format_iso8601_utc(unix_sec));
    println!("  \"X-Apple-Locale\": \"{}\",", json_escape(&state.locale));
    println!("  \"X-Apple-I-TimeZone\": \"{}\"", json_escape(&state.time_zone));
    println!("}}");
}

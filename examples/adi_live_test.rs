//! Standalone zero-dependency live Anisette provisioning & offline header CLI.
//!
//! Compile standalone (works on `rustc 1.63.0+`):
//!   rustc --edition 2021 rust-core/examples/adi_live_test.rs -o adi_live_test
//!
//! Usage:
//!   ./adi_live_test --state anisette_state.json
//!   ./adi_live_test --state anisette_state.json --sync <BASE64_SIM>
//!   ./adi_live_test --state anisette_state.json --force-reprovision
//!
//! Etiquette:
//! - Provisions ONCE when `idmsState` is absent, persists `anisette_state.json`.
//! - Subsequent runs generate headers strictly offline without hitting Apple.
//! - On HTTP 434 / -22421 (`X-Apple-MD-DATA`), pass `--sync <SIM>` instead of re-provisioning.

use anisette_only::adi_core;

use std::env;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const CLIENT_INFO: &str =
    "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
const USER_AGENT: &str = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)";
const LOOKUP_URL: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";
const APPLE_ROOT_CA_URL: &str = "https://www.apple.com/appleca/AppleIncRootCertificate.cer";

#[derive(Debug, Clone)]
struct DeviceState {
    host_uuid: String,
    device_id: String,
    local_user: String,
    routing: String,
    client_info: String,
    locale: String,
    time_zone: String,
    idms_state: Option<String>,
}

fn rand_bytes(n: usize) -> Result<Vec<u8>, String> {
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let mut buf = vec![0u8; n];
        f.read_exact(&mut buf)
            .map_err(|e| format!("Failed reading /dev/urandom: {}", e))?;
        return Ok(buf);
    }
    // Fallback PRNG seeded from clock (only if /dev/urandom unavailable)
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let mut x = nanos ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x & 0xFF) as u8);
    }
    Ok(out)
}

fn fill_nonzero(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let chunk = rand_bytes(n - out.len()).expect("random bytes");
        for b in chunk {
            if b != 0 && out.len() < n {
                out.push(b);
            }
        }
    }
    out
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

fn parse_uuid_bytes(uuid: &str) -> Result<[u8; 16], String> {
    let clean: String = uuid.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        return Err(format!("Invalid UUID length: {}", uuid));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("Invalid UUID hex: {}", uuid))?;
    }
    Ok(out)
}

fn generate_default_state() -> Result<DeviceState, String> {
    let mut u = rand_bytes(16)?;
    u[6] = (u[6] & 0x0F) | 0x40;
    u[8] = (u[8] & 0x3F) | 0x80;
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        hex_upper(&u[0..4]),
        hex_upper(&u[4..6]),
        hex_upper(&u[6..8]),
        hex_upper(&u[8..10]),
        hex_upper(&u[10..16]),
    );
    let lu = rand_bytes(32)?;
    Ok(DeviceState {
        host_uuid: uuid.clone(),
        device_id: uuid,
        local_user: hex_upper(&lu),
        routing: "17106176".to_string(),
        client_info: CLIENT_INFO.to_string(),
        locale: "en_US".to_string(),
        time_zone: "UTC".to_string(),
        idms_state: None,
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

fn json_get_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let mut pos = 0;
    while let Some(idx) = json[pos..].find(&needle) {
        let after_key = pos + idx + needle.len();
        let rest = json[after_key..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val_rest = after_colon.trim_start();
            if val_rest.starts_with("null") {
                return None;
            }
            if let Some(quoted) = val_rest.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = quoted.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next()? {
                            '"' => out.push('"'),
                            '\\' => out.push('\\'),
                            'n' => out.push('\n'),
                            'r' => out.push('\r'),
                            't' => out.push('\t'),
                            '/' => out.push('/'),
                            other => out.push(other),
                        }
                    } else if c == '"' {
                        return Some(out);
                    } else {
                        out.push(c);
                    }
                }
            }
        }
        pos = after_key;
    }
    None
}

impl DeviceState {
    fn load(path: &Path) -> Result<Option<Self>, String> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed reading {}: {}", path.display(), e))?;
        let def = generate_default_state()?;
        let host_uuid = json_get_string(&raw, "hostUuid").unwrap_or(def.host_uuid);
        let device_id = json_get_string(&raw, "deviceId").unwrap_or_else(|| host_uuid.clone());
        Ok(Some(DeviceState {
            host_uuid,
            device_id,
            local_user: json_get_string(&raw, "localUser").unwrap_or(def.local_user),
            routing: json_get_string(&raw, "routing").unwrap_or(def.routing),
            client_info: json_get_string(&raw, "clientInfo").unwrap_or(def.client_info),
            locale: json_get_string(&raw, "locale").unwrap_or(def.locale),
            time_zone: json_get_string(&raw, "timeZone").unwrap_or(def.time_zone),
            idms_state: json_get_string(&raw, "idmsState"),
        }))
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        let idms_json = match &self.idms_state {
            Some(v) => format!("\"{}\"", json_escape(v)),
            None => "null".to_string(),
        };
        let body = format!(
            "{{\n  \"hostUuid\": \"{}\",\n  \"deviceId\": \"{}\",\n  \"localUser\": \"{}\",\n  \"routing\": \"{}\",\n  \"clientInfo\": \"{}\",\n  \"locale\": \"{}\",\n  \"timeZone\": \"{}\",\n  \"idmsState\": {}\n}}\n",
            json_escape(&self.host_uuid),
            json_escape(&self.device_id),
            json_escape(&self.local_user),
            json_escape(&self.routing),
            json_escape(&self.client_info),
            json_escape(&self.locale),
            json_escape(&self.time_zone),
            idms_json,
        );
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed creating {}: {}", parent.display(), e))?;
            }
        }
        fs::write(path, body).map_err(|e| format!("Failed writing {}: {}", path.display(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

fn format_iso8601_utc(unix_sec: i64) -> String {
    // Civil date from Unix timestamp (Howard Hinnant's algorithm)
    let days = unix_sec.div_euclid(86_400);
    let secs_of_day = unix_sec.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}


fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_header_value(headers: &str, name: &str) -> Option<String> {
    let target = name.to_ascii_lowercase();
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().to_ascii_lowercase() == target {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn plist_extract_tag_value(xml: &str, key: &str, tag: &str) -> Option<String> {
    let key_needle = format!("<key>{}</key>", key);
    let start = xml.find(&key_needle)? + key_needle.len();
    let rest = xml[start..].trim_start();
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    if let Some(after_open) = rest.strip_prefix(&open) {
        let end = after_open.find(&close)?;
        return Some(xml_unescape(after_open[..end].trim()));
    }
    None
}

fn plist_extract_any(xml: &str, key: &str) -> Option<String> {
    for tag in &["string", "integer", "data"] {
        if let Some(v) = plist_extract_tag_value(xml, key, tag) {
            return Some(v);
        }
    }
    None
}


fn check_plist_status_ec(xml: &str, step: &str) -> Result<(), String> {
    let scope = match xml.find("<key>Status</key>") {
        Some(idx) => {
            let after = &xml[idx + "<key>Status</key>".len()..];
            let trimmed = after.trim_start();
            if let Some(dict_start) = trimmed.strip_prefix("<dict>") {
                match dict_start.find("</dict>") {
                    Some(end) => &dict_start[..end],
                    None => dict_start,
                }
            } else {
                return Ok(());
            }
        }
        None => return Ok(()),
    };
    if let Some(ec_str) = plist_extract_any(scope, "ec") {
        if let Ok(ec) = ec_str.parse::<i64>() {
            if ec != 0 {
                let em = plist_extract_any(scope, "em").unwrap_or_else(|| "unknown error".to_string());
                return Err(format!("{} returned Status ec={}: {}", step, ec, em));
            }
        }
    }
    Ok(())
}

fn xml_plist_request(params: &[(&str, &str)]) -> String {
    let mut body = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         <key>Header</key><dict/>\n\
         <key>Request</key><dict>\n",
    );
    for (k, v) in params {
        body.push_str(&format!("<key>{}</key><string>{}</string>\n", k, v));
    }
    body.push_str("</dict>\n</dict>\n</plist>\n");
    body
}

fn validate_gsa_url(url: &str) -> Result<(), String> {
    if !url.starts_with("https://gsa.apple.com/") {
        return Err(format!("Refusing non-gsa.apple.com URL: {}", url));
    }
    Ok(())
}

#[allow(dead_code)]
fn der_to_pem(der: &[u8]) -> String {
    let b64 = adi_core::base64_encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    let bytes = b64.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let end = std::cmp::min(idx + 64, bytes.len());
        out.push_str(&b64[idx..end]);
        out.push('\n');
        idx = end;
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn apple_ca_cache_path(state_path: &Path) -> std::path::PathBuf {
    let dir = state_path.parent().unwrap_or_else(|| Path::new("."));
    if dir.as_os_str().is_empty() {
        Path::new("apple_inc_root.cer").to_path_buf()
    } else {
        dir.join("apple_inc_root.cer")
    }
}

fn load_extra_certs_into_store(
    store: &mut rustls::RootCertStore,
    ca_path: &Path,
) -> Result<(), String> {
    let raw = fs::read(ca_path)
        .map_err(|e| format!("Failed to read CA file {}: {}", ca_path.display(), e))?;
    if let Ok(text) = std::str::from_utf8(&raw) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let mut added = 0usize;
            for chunk in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
                if let Some(end_idx) = chunk.find("-----END CERTIFICATE-----") {
                    let b64 = chunk[..end_idx].trim();
                    let der = adi_core::base64_decode(b64)
                        .map_err(|e| format!("Invalid PEM certificate in {}: {}", ca_path.display(), e))?;
                    let cert = rustls_pki_types::CertificateDer::from(der);
                    store
                        .add(cert)
                        .map_err(|e| format!("Invalid X.509 certificate in {}: {}", ca_path.display(), e))?;
                    added += 1;
                }
            }
            if added == 0 {
                return Err(format!("No certificates found in PEM file {}", ca_path.display()));
            }
            return Ok(());
        }
    }
    let cert = rustls_pki_types::CertificateDer::from(raw);
    store
        .add(cert)
        .map_err(|e| format!("Invalid DER certificate in {}: {}", ca_path.display(), e))?;
    Ok(())
}

fn build_tls_config(extra_ca: Option<&Path>) -> Result<Arc<rustls::ClientConfig>, String> {
    anisette_only::raw_tls::install_default_provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra_ca {
        load_extra_certs_into_store(&mut root_store, path)?;
    }
    Ok(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    ))
}

#[cfg(not(all(target_arch = "x86", target_os = "linux")))]
fn build_tls_agent(extra_ca: Option<&Path>, max_redirects: u32) -> Result<ureq::Agent, String> {
    let tls_cfg = build_tls_config(extra_ca)?;
    Ok(ureq::AgentBuilder::new()
        .tls_config(tls_cfg)
        .redirects(max_redirects)
        .timeout(std::time::Duration::from_secs(30))
        .build())
}

fn fetch_apple_root_ca_der(cache_path: &Path) -> Result<std::path::PathBuf, String> {
    #[cfg(all(target_arch = "x86", target_os = "linux"))]
    let der = {
        let tls_cfg = build_tls_config(None)?;
        let resp = anisette_only::raw_tls::https_request(
            tls_cfg,
            "GET",
            APPLE_ROOT_CA_URL,
            &[("User-Agent", "anisette-only/0.9.0")],
            None,
            2,
            65_536,
        )
        .map_err(|e| format!("Apple Root CA fetch failed via raw rustls: {}", e))?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("Apple Root CA fetch returned HTTP {}", resp.status));
        }
        resp.body
    };
    #[cfg(not(all(target_arch = "x86", target_os = "linux")))]
    let der = {
        let agent = build_tls_agent(None, 2)?;
        let resp = agent
            .get(APPLE_ROOT_CA_URL)
            .call()
            .map_err(|e| format!("Apple Root CA fetch failed via rustls: {}", e))?;
        let mut der = Vec::new();
        use std::io::Read;
        resp.into_reader()
            .take(65_536)
            .read_to_end(&mut der)
            .map_err(|e| format!("Failed reading Apple Root CA body: {}", e))?;
        der
    };
    let _ = fs::write(cache_path, &der);
    Ok(cache_path.to_path_buf())
}

fn is_tls_issuer_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("unknownissuer")
        || lower.contains("invalid peer certificate")
        || lower.contains("certificate")
}

fn rustls_gsa_once(
    state: &DeviceState,
    method: &str,
    url: &str,
    body: Option<&str>,
    sync: bool,
    unix_sec: i64,
    extra_ca: Option<&Path>,
) -> Result<(u16, String), String> {
    validate_gsa_url(url)?;
    let content_type = if sync {
        "application/x-www-form-urlencoded"
    } else {
        "text/x-xml-plist"
    };
    let app_name = if sync { "Apple Configurator" } else { "Setup" };
    let client_time = format_iso8601_utc(unix_sec);
    #[cfg(all(target_arch = "x86", target_os = "linux"))]
    {
        let tls_cfg = build_tls_config(extra_ca)?;
        let hdrs = [
            ("User-Agent", USER_AGENT),
            ("Accept", "*/*"),
            ("Accept-Language", "en-US"),
            ("Content-Type", content_type),
            ("X-Mme-Device-Id", state.device_id.as_str()),
            ("X-MMe-Client-Info", state.client_info.as_str()),
            ("X-Apple-I-MD-LU", state.local_user.as_str()),
            ("X-Apple-Client-App-Name", app_name),
            ("X-Apple-I-Client-Time", client_time.as_str()),
        ];
        let resp = anisette_only::raw_tls::https_request(
            tls_cfg,
            method,
            url,
            &hdrs,
            body.map(|b| b.as_bytes()),
            0,
            2_097_152,
        )
        .map_err(|e| format!("raw rustls transport error: {}", e))?;
        if resp.status == 434 {
            if let Some(sim) = resp.header("X-Apple-MD-DATA") {
                return Err(format!("HTTP 434 sync required; re-run with --sync {}", sim));
            }
        }
        let text = resp.text()?;
        return Ok((resp.status, text));
    }

    #[cfg(not(all(target_arch = "x86", target_os = "linux")))]
    {
        let agent = build_tls_agent(extra_ca, 0)?;

        let req = agent
            .request(method, url)
            .set("User-Agent", USER_AGENT)
            .set("Accept", "*/*")
            .set("Accept-Language", "en-US")
            .set("Content-Type", content_type)
            .set("X-Mme-Device-Id", &state.device_id)
            .set("X-MMe-Client-Info", &state.client_info)
            .set("X-Apple-I-MD-LU", &state.local_user)
            .set("X-Apple-Client-App-Name", app_name)
            .set("X-Apple-I-Client-Time", &client_time);

        let result = if let Some(b) = body {
            req.send_bytes(b.as_bytes())
        } else {
            req.call()
        };

        match result {
            Ok(resp) => {
                let status = resp.status();
                let text = resp
                    .into_string()
                    .map_err(|e| format!("Failed reading response body: {}", e))?;
                Ok((status, text))
            }
            Err(ureq::Error::Status(434, resp)) => {
                if let Some(sim) = resp.header("X-Apple-MD-DATA") {
                    return Err(format!("HTTP 434 sync required; re-run with --sync {}", sim));
                }
                let text = resp.into_string().unwrap_or_default();
                Ok((434, text))
            }
            Err(ureq::Error::Status(code, resp)) => {
                let text = resp.into_string().unwrap_or_default();
                Ok((code, text))
            }
            Err(ureq::Error::Transport(t)) => Err(format!("rustls transport error: {}", t)),
        }
    }
}

fn curl_gsa(
    state: &DeviceState,
    method: &str,
    url: &str,
    body: Option<&str>,
    sync: bool,
    unix_sec: i64,
    cafile: Option<&str>,
    state_path: &Path,
) -> Result<(u16, String), String> {
    let cached = apple_ca_cache_path(state_path);
    let owned_ca = if cafile.is_none() && cached.is_file() {
        Some(cached.clone())
    } else {
        None
    };
    let active: Option<&Path> = cafile.map(Path::new).or(owned_ca.as_deref());
    match rustls_gsa_once(state, method, url, body, sync, unix_sec, active) {
        Ok(v) => Ok(v),
        Err(e) if cafile.is_none() && is_tls_issuer_error(&e) => {
            eprintln!("Fetching Apple Root CA via rustls into {} ...", cached.display());
            let built = fetch_apple_root_ca_der(&cached)?;
            rustls_gsa_once(state, method, url, body, sync, unix_sec, Some(built.as_path()))
        }
        Err(e) => Err(e),
    }
}

fn provision_once(state: &mut DeviceState, unix_sec: i64, cafile: Option<&str>, state_path: &Path) -> Result<(), String> {
    let (status, lookup_xml) = curl_gsa(state, "GET", LOOKUP_URL, None, false, unix_sec, cafile, state_path)?;
    if status != 200 {
        return Err(format!("lookup failed with HTTP {}: {}", status, lookup_xml));
    }
    let start_url = plist_extract_any(&lookup_xml, "midStartProvisioning")
        .ok_or_else(|| "lookup plist missing midStartProvisioning".to_string())?;
    let finish_url = plist_extract_any(&lookup_xml, "midFinishProvisioning")
        .ok_or_else(|| "lookup plist missing midFinishProvisioning".to_string())?;

    let start_req = xml_plist_request(&[]);
    let (start_code, start_xml) =
        curl_gsa(state, "POST", &start_url, Some(&start_req), false, unix_sec, cafile, state_path)?;
    if start_code != 200 {
        return Err(format!(
            "midStartProvisioning HTTP {}: {}",
            start_code, start_xml
        ));
    }
    check_plist_status_ec(&start_xml, "midStartProvisioning")?;
    let spim_b64 = plist_extract_any(&start_xml, "spim")
        .ok_or_else(|| "midStartProvisioning missing spim".to_string())?;
    let spim = adi_core::base64_decode(&spim_b64)?;

    let uuid_bytes = parse_uuid_bytes(&state.host_uuid)?;
    let mut prov = adi_core::begin_idms(&uuid_bytes, &spim, unix_sec, &fill_nonzero)
        .map_err(|e| format!("begin_idms failed: {}", e))?;
    let cpim_b64 = adi_core::base64_encode(&prov.client_data());

    let finish_req = xml_plist_request(&[("cpim", &cpim_b64)]);
    let (fin_code, fin_xml) =
        curl_gsa(state, "POST", &finish_url, Some(&finish_req), false, unix_sec, cafile, state_path)?;
    if fin_code != 200 {
        prov.abort();
        return Err(format!(
            "midFinishProvisioning HTTP {}: {}",
            fin_code, fin_xml
        ));
    }
    check_plist_status_ec(&fin_xml, "midFinishProvisioning")?;
    let ptm_b64 = plist_extract_any(&fin_xml, "ptm")
        .ok_or_else(|| "midFinishProvisioning missing ptm".to_string())?;
    let tk_b64 = plist_extract_any(&fin_xml, "tk")
        .ok_or_else(|| "midFinishProvisioning missing tk".to_string())?;
    let rinfo = plist_extract_any(&fin_xml, "X-Apple-I-MD-RINFO")
        .unwrap_or_else(|| state.routing.clone());

    let ptm = adi_core::base64_decode(&ptm_b64)?;
    let tk = adi_core::base64_decode(&tk_b64)?;
    let idms = prov
        .finish(&ptm, &tk)
        .map_err(|e| format!("Idms finish failed: {}", e))?;
    state.idms_state = Some(adi_core::base64_encode(&idms.marshal_binary()));
    state.routing = rinfo;
    Ok(())
}

fn print_headers(state: &DeviceState, unix_sec: i64, sim_b64: Option<&str>) -> Result<(), String> {
    let idms_b64 = state
        .idms_state
        .as_deref()
        .ok_or_else(|| "State has no idmsState".to_string())?;
    let idms_bytes = adi_core::base64_decode(idms_b64)?;
    let idms = adi_core::Idms::parse(&idms_bytes).map_err(|e| format!("Idms parse failed: {}", e))?;
    let (mid, otp) = if let Some(sim) = sim_b64 {
        let sim_bytes = adi_core::base64_decode(sim)?;
        let pad_vec = fill_nonzero(13);
        let mut pad = [0u8; 13];
        pad.copy_from_slice(&pad_vec);
        idms.synchronize(&sim_bytes, unix_sec, pad)
            .map_err(|e| format!("synchronize failed: {}", e))?
    } else {
        idms.headers(unix_sec)
            .map_err(|e| format!("headers failed: {}", e))?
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
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut state_path = "anisette_state.json".to_string();
    let mut sim_b64: Option<String> = None;
    let mut cafile: Option<String> = None;
    let mut assets_dir: Option<String> = None;
    let mut assets_url: Option<String> = None;
    let mut force_reprovision = false;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => {
                if i + 1 < args.len() {
                    state_path = args[i + 1].clone();
                    i += 1;
                }
            }
            "--sync" => {
                if i + 1 < args.len() {
                    sim_b64 = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--cafile" => {
                if i + 1 < args.len() {
                    cafile = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--assets-dir" => {
                if i + 1 < args.len() {
                    assets_dir = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--assets-url" => {
                if i + 1 < args.len() {
                    assets_url = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--force-reprovision" => force_reprovision = true,
            "--help" | "-h" => {
                println!(
                    "Usage: adi_live_test [--state PATH] [--sync BASE64_SIM] [--cafile PATH] [--assets-dir DIR] [--assets-url BASE_URL] [--force-reprovision]"
                );
                return;
            }
            _ => {}
        }
        i += 1;
    }

    adi_core::configure_assets(assets_dir, assets_url);

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs() as i64;
    let path = Path::new(&state_path);
    let mut state = match DeviceState::load(path) {
        Ok(Some(s)) => s,
        Ok(None) => generate_default_state().expect("default state"),
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    if state.idms_state.is_none() || force_reprovision {
        eprintln!("Provisioning once against {} ...", LOOKUP_URL);
        if let Err(e) = provision_once(&mut state, now_sec, cafile.as_deref(), path) {
            eprintln!("Provisioning failed: {}", e);
            std::process::exit(2);
        }
        if let Err(e) = state.save(path) {
            eprintln!("Warning: could not save {}: {}", path.display(), e);
        } else {
            eprintln!("Saved provisioned state to {} (chmod 0600)", path.display());
        }
    }

    if let Err(e) = print_headers(&state, now_sec, sim_b64.as_deref()) {
        eprintln!("Header generation failed: {}", e);
        std::process::exit(3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_formats_epoch_and_known_date() {
        assert_eq!(format_iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_iso8601_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn plist_extract_reads_strings_and_integers() {
        let sample = "<plist><dict><key>midStartProvisioning</key><string>https://gsa.apple.com/s</string><key>X-Apple-I-MD-RINFO</key><integer>17106176</integer><key>spim</key><data>AAAA</data></dict></plist>";
        assert_eq!(
            plist_extract_any(sample, "midStartProvisioning").as_deref(),
            Some("https://gsa.apple.com/s")
        );
        assert_eq!(
            plist_extract_any(sample, "X-Apple-I-MD-RINFO").as_deref(),
            Some("17106176")
        );
        assert_eq!(plist_extract_any(sample, "spim").as_deref(), Some("AAAA"));
    }

    #[test]
    fn json_state_roundtrip_and_gsa_url_guard() {
        let s = generate_default_state().unwrap();
        let tmp = std::env::temp_dir().join("adi_live_test_state.json");
        s.save(&tmp).unwrap();
        let loaded = DeviceState::load(&tmp).unwrap().unwrap();
        assert_eq!(loaded.host_uuid, s.host_uuid);
        assert_eq!(loaded.client_info, CLIENT_INFO);
        assert!(loaded.idms_state.is_none());
        let _ = fs::remove_file(&tmp);

        assert!(validate_gsa_url("https://gsa.apple.com/grandslam/GsService2/lookup").is_ok());
        assert!(validate_gsa_url("https://evil.example.com/lookup").is_err());
    }

    #[test]
    fn status_ec_rejects_nonzero_and_accepts_zero() {
        let ok_xml = "<dict><key>Status</key><dict><key>ec</key><integer>0</integer></dict></dict>";
        let err_xml = "<dict><key>Status</key><dict><key>ec</key><integer>-22421</integer><key>em</key><string>sync required</string></dict></dict>";
        assert!(check_plist_status_ec(ok_xml, "test").is_ok());
        let err = check_plist_status_ec(err_xml, "test").unwrap_err();
        assert!(err.contains("-22421") && err.contains("sync required"));
    }

    #[test]
    fn xml_unescape_and_header_extraction() {
        let xml = "<plist><dict><key>midStartProvisioning</key><string>https://gsa.apple.com/s?a=1&amp;b=2</string></dict></plist>";
        assert_eq!(
            plist_extract_any(xml, "midStartProvisioning").as_deref(),
            Some("https://gsa.apple.com/s?a=1&b=2")
        );
        let hdrs = "HTTP/2 434\r\nX-Apple-MD-DATA: U0lNMTIz\r\nContent-Type: text/xml";
        assert_eq!(
            extract_header_value(hdrs, "x-apple-md-data").as_deref(),
            Some("U0lNMTIz")
        );
    }

    #[test]
    fn status_ec_ignores_ec_outside_status_dict() {
        let xml = "<dict><key>Other</key><dict><key>ec</key><integer>999</integer></dict><key>Status</key><dict><key>ec</key><integer>0</integer></dict></dict>";
        assert!(check_plist_status_ec(xml, "test").is_ok());
    }
}

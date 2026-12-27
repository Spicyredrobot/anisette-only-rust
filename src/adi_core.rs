//! Standalone pure-Rust port of `AdiAnisetteEngine.swift` (CoreADI crypto,
//! OTP/sync, machine ID, record parsing, and IdMS provisioning protocol).
//!
//! Zero external dependencies (`std` only) so it compiles and unit-tests cleanly
//! on `rustc 1.63.0+` as a standalone module.

use std::fmt;

/// Error type for ADI cryptographic, record, and provisioning operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdiError {
    InvalidArgument(String),
    InvalidRecord(String),
    InvalidProvisioning(String),
    ProvisioningClosed,
}

impl fmt::Display for AdiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdiError::InvalidArgument(m) => write!(f, "{}", m),
            AdiError::InvalidRecord(m) => write!(f, "{}", m),
            AdiError::InvalidProvisioning(m) => write!(f, "{}", m),
            AdiError::ProvisioningClosed => write!(f, "adi: provisioning session already closed"),
        }
    }
}

impl std::error::Error for AdiError {}

pub type AdiResult<T> = Result<T, AdiError>;

// ---------------------------------------------------------------------------
// Base64 (standard, with '=' padding) - zero external deps
// ---------------------------------------------------------------------------

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .collect();
    if clean.len() % 4 != 0 {
        return Err("Invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let mut i = 0;
    while i < clean.len() {
        let c0 = val(clean[i]).ok_or_else(|| "Invalid base64 byte".to_string())?;
        let c1 = val(clean[i + 1]).ok_or_else(|| "Invalid base64 byte".to_string())?;
        let p2 = clean[i + 2] == b'=';
        let p3 = clean[i + 3] == b'=';
        let c2 = if p2 {
            0
        } else {
            val(clean[i + 2]).ok_or_else(|| "Invalid base64 byte".to_string())?
        };
        let c3 = if p3 {
            0
        } else {
            val(clean[i + 3]).ok_or_else(|| "Invalid base64 byte".to_string())?
        };
        let n = ((c0 as u32) << 18) | ((c1 as u32) << 12) | ((c2 as u32) << 6) | (c3 as u32);
        out.push(((n >> 16) & 0xFF) as u8);
        if !p2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !p3 {
            out.push((n & 0xFF) as u8);
        }
        i += 4;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Public FIPS-197 AES-128 table (inline) + Pinned runtime IdMS asset fetcher
// ---------------------------------------------------------------------------

pub const ASSETS_PINNED_COMMIT: &str = "ebcabfa";
pub const DEFAULT_ASSETS_BASE_URL: &str =
    "https://raw.githubusercontent.com/hyperion-cs/appleseum/ebcabfa/applekit/internal/adi/assets";

/// Fallback fork mirrors (pinned to the same commit `ebcabfa`) tried in order
/// if the primary repository fails to serve an asset or fails SHA-256 verification.
pub const FALLBACK_ASSET_BASE_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/2Grey/appleseum/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/artemvkmoroz-ux/appleseumfork/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/kkkseee/appleseum/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/m0d16l14n1/appleseum/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/meancrazy/appleseum/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/mkukarin01/appleseum/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/Neymean/applesoul/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/pegakmop/appleseum/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/umpu/appleseum/ebcabfa/applekit/internal/adi/assets",
    "https://raw.githubusercontent.com/zakirzianov/appleseum/ebcabfa/applekit/internal/adi/assets",
];

/// Last-resort Internet Archive (Wayback Machine) raw snapshot URLs (`id_` modifier
/// ensures raw binary bytes with no HTML replay wrapper). Tried only after the
/// primary repo and all 10 GitHub forks fail. Still verified by exact byte length and SHA-256.
pub const ARCHIVE_ORG_FALLBACK_URLS: &[(&str, &str)] = &[
    (
        "idms-digest.bin",
        "https://web.archive.org/web/20261227055745id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/idms-digest.bin",
    ),
    (
        "material-key.bin",
        "https://web.archive.org/web/20261227055808id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/material-key.bin",
    ),
    (
        "context.bin",
        "https://web.archive.org/web/20261227055655id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/context.bin",
    ),
    (
        "counter-moduli.bin",
        "https://web.archive.org/web/20261227055718id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/counter-moduli.bin",
    ),
    (
        "provisioning-identity.bin",
        "https://web.archive.org/web/20261227055846id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/provisioning-identity.bin",
    ),
    (
        "provisioning-nonce.aes128.key",
        "https://web.archive.org/web/20261227055905id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/provisioning-nonce.aes128.key",
    ),
    (
        "stream-ciphers.bin",
        "https://web.archive.org/web/20261227055925id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/stream-ciphers.bin",
    ),
    (
        "sync-checksum.aes128.key",
        "https://web.archive.org/web/20261227060109id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/sync-checksum.aes128.key",
    ),
];

const AES128_PUBLIC_B64: &str = "Y3x3e/Jrb8UwAWcr/terdsqCyX36WUfwrdSir5ykcsC3/ZMmNj/3zDSl5fFx2DEVBMcjwxiWBZoHEoDi6yeydQmDLBobblqgUjvWsynjL4RT0QDtIPyxW2rLvjlKTFjP0O+q+0NNM4VF+QJ/UDyfqFGjQI+SnTj1vLbaIRD/89LNDBPsX5dEF8Snfj1kXRlzYIFP3CIqkIhG7rgU3l4L2+AyOgpJBiRcwtOsYpGV5HnnyDdtjdVOqWxW9Opleq4IunglLhymtMbo3XQfS72LinA+tWZIA/YOYTVXuYbBHZ7h+JgRadmOlJseh+nOVSjfjKGJDb/mQmhBmS0PsFS7FgECBAgQIECAGzY=";

/// The 8 IdMS assets (1,616 bytes total) verified by exact byte length and SHA-256.
/// Legacy AMD assets (`amd-key.bin`, `amd-digest.bin`) are intentionally excluded.
pub const PINNED_IDMS_ASSETS: &[(&str, usize, &str)] = &[
    (
        "material-key.bin",
        568,
        "f902567c4d3ec00173ee6494f27ef9f9c5e7ef8be9bc84470f47ab2884f3f960",
    ),
    (
        "stream-ciphers.bin",
        64,
        "c0417b06850092de9731e9260b1cf755a9c8415c13834da8231c78c384e573c8",
    ),
    (
        "counter-moduli.bin",
        16,
        "93074c12a094b76884ed5b4d9049c930d25de922409901fa3b2cc5838affbaa6",
    ),
    (
        "idms-digest.bin",
        288,
        "f9803def061243dc403245a96989e5432ce36dd84e7097c7b0a1bf8fd094cd9c",
    ),
    (
        "provisioning-identity.bin",
        464,
        "a6823ecfd4149ff5eb5f60e9a6c8a17dee2b7d126e951e25076c5470bdc916e2",
    ),
    (
        "provisioning-nonce.aes128.key",
        16,
        "2d246c31536ccc7f00412bd8542760c622c1672555d5e324f813e7631678efc6",
    ),
    (
        "context.bin",
        184,
        "5d3672d536726d30f0684302515599d6431cc6fed11ab6feaee3ec4cf4b956c8",
    ),
    (
        "sync-checksum.aes128.key",
        16,
        "da95e2b0f96d5ad927bd111a5016ece7193650f045dd8deeda2ea5762c9bdb86",
    ),
];

struct AssetConfig {
    dir_override: Option<String>,
    url_override: Option<String>,
}

static ASSET_CONFIG: std::sync::Mutex<Option<AssetConfig>> = std::sync::Mutex::new(None);

/// Optional CLI override for asset cache directory and pinned base URL.
pub fn configure_assets(dir_override: Option<String>, url_override: Option<String>) {
    if let Ok(mut guard) = ASSET_CONFIG.lock() {
        *guard = Some(AssetConfig {
            dir_override,
            url_override,
        });
    }
}

fn asset_cache_dir() -> std::path::PathBuf {
    if let Ok(guard) = ASSET_CONFIG.lock() {
        if let Some(cfg) = guard.as_ref() {
            if let Some(ref d) = cfg.dir_override {
                return std::path::PathBuf::from(d);
            }
        }
    }
    if let Ok(d) = std::env::var("ANISETTE_ASSETS_DIR") {
        let trimmed = d.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return std::path::PathBuf::from(trimmed)
                .join(".cache")
                .join("anisette-assets")
                .join(ASSETS_PINNED_COMMIT);
        }
    }
    std::path::PathBuf::from(".anisette-assets").join(ASSETS_PINNED_COMMIT)
}

fn asset_base_url() -> String {
    if let Ok(guard) = ASSET_CONFIG.lock() {
        if let Some(cfg) = guard.as_ref() {
            if let Some(ref u) = cfg.url_override {
                return u.trim_end_matches('/').to_string();
            }
        }
    }
    if let Ok(u) = std::env::var("ANISETTE_ASSETS_BASE_URL") {
        let trimmed = u.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    DEFAULT_ASSETS_BASE_URL.to_string()
}

fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn verify_asset(name: &str, data: &[u8], expected_len: usize, expected_sha256: &str) -> Result<(), String> {
    if data.len() != expected_len {
        return Err(format!(
            "ADI asset {} length mismatch: got {}, expected {}",
            name,
            data.len(),
            expected_len
        ));
    }
    let got_sha = bytes_to_hex_lower(&sha256(data));
    if got_sha != expected_sha256 {
        return Err(format!(
            "ADI asset {} SHA-256 mismatch: got {}, expected {}",
            name, got_sha, expected_sha256
        ));
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn fetch_asset_https(_url: &str) -> Result<Vec<u8>, String> {
    Err("Network asset download is unavailable on wasm32-wasip1; pass --assets-dir with the 8 cached IdMS files.".to_string())
}

#[cfg(not(target_arch = "wasm32"))]
fn fetch_asset_https(url: &str) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err(format!("Refusing non-HTTPS asset URL: {}", url));
    }
    let is_archive = url.starts_with("https://web.archive.org/");
    let max_redirects: u32 = if is_archive { 5 } else { 2 };
    crate::raw_tls::install_default_provider();
    #[cfg(all(target_arch = "x86", target_os = "linux"))]
    {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = std::sync::Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let resp = crate::raw_tls::https_request(
            tls_cfg,
            "GET",
            url,
            &[("User-Agent", "anisette-only/0.9.0")],
            None,
            max_redirects,
            1_048_576,
        )
        .map_err(|e| format!("Failed to fetch {} via raw rustls: {}", url, e))?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("HTTP {} fetching {}", resp.status, url));
        }
        return Ok(resp.body);
    }
    #[cfg(not(all(target_arch = "x86", target_os = "linux")))]
    {
        let timeout_secs: u64 = if is_archive { 20 } else { 8 };
        let agent = ureq::AgentBuilder::new()
            .redirects(max_redirects)
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .build();
        let resp = agent
            .get(url)
            .set("User-Agent", "anisette-only/0.9.0")
            .call()
            .map_err(|e| format!("Failed to fetch {} via rustls: {}", url, e))?;
        let mut bytes = Vec::new();
        use std::io::Read;
        resp.into_reader()
            .take(1_048_576)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("Failed reading response body from {}: {}", url, e))?;
        Ok(bytes)
    }
}

fn write_cached_asset(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create asset cache dir {}: {}", parent.display(), e))?;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "asset".to_string());
    let tmp = path.with_file_name(format!("{}.{}.{}.tmp", file_name, std::process::id(), nanos));
    std::fs::write(&tmp, data)
        .map_err(|e| format!("Failed to write temp asset {}: {}", tmp.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Failed to finalize cached asset {}: {}", path.display(), e));
    }
    Ok(())
}

pub fn load_asset(name: &str) -> Result<Vec<u8>, String> {
    if name == "aes128.bin" {
        return base64_decode(AES128_PUBLIC_B64)
            .map_err(|e| format!("Failed to decode public FIPS-197 aes128.bin: {}", e));
    }
    let &(asset_name, expected_len, expected_sha256) = PINNED_IDMS_ASSETS
        .iter()
        .find(|&&(n, _, _)| n == name)
        .ok_or_else(|| format!("Unknown or excluded ADI asset: {}", name))?;

    let cache_path = asset_cache_dir().join(asset_name);
    if cache_path.is_file() {
        if let Ok(bytes) = std::fs::read(&cache_path) {
            if verify_asset(asset_name, &bytes, expected_len, expected_sha256).is_ok() {
                return Ok(bytes);
            }
        }
        // Remove corrupt or unreadable cached file and fall through to network mirrors.
        let _ = std::fs::remove_file(&cache_path);
    }

    let primary = asset_base_url();
    let mut candidates: Vec<&str> = Vec::with_capacity(2 + FALLBACK_ASSET_BASE_URLS.len());
    candidates.push(primary.as_str());
    if primary != DEFAULT_ASSETS_BASE_URL {
        candidates.push(DEFAULT_ASSETS_BASE_URL);
    }
    for &fork in FALLBACK_ASSET_BASE_URLS {
        if fork != primary {
            candidates.push(fork);
        }
    }

    let mut candidate_urls: Vec<String> = candidates
        .into_iter()
        .map(|base| format!("{}/{}", base, asset_name))
        .collect();
    if let Some(&(_, archive_url)) = ARCHIVE_ORG_FALLBACK_URLS
        .iter()
        .find(|&&(n, _)| n == asset_name)
    {
        candidate_urls.push(archive_url.to_string());
    }

    let mut errors: Vec<String> = Vec::new();
    for url in candidate_urls {
        match fetch_asset_https(&url) {
            Ok(bytes) => match verify_asset(asset_name, &bytes, expected_len, expected_sha256) {
                Ok(()) => {
                    let _ = write_cached_asset(&cache_path, &bytes);
                    return Ok(bytes);
                }
                Err(e) => errors.push(format!("{}: {}", url, e)),
            },
            Err(e) => errors.push(format!("{}: {}", url, e)),
        }
    }
    Err(format!(
        "Failed to fetch verified ADI asset {} from all {} sources:\n  {}",
        asset_name,
        errors.len(),
        errors.join("\n  ")
    ))
}

fn must_asset(name: &str) -> Vec<u8> {
    load_asset(name).unwrap_or_else(|e| panic!("ADI asset {} unavailable: {}", name, e))
}

// ---------------------------------------------------------------------------
// Endianness & bitwise helpers
// ---------------------------------------------------------------------------

#[inline]
fn read_u32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_i64_be(b: &[u8], off: usize) -> i64 {
    i64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline]
fn write_u16_be(b: &mut [u8], off: usize, val: u16) {
    let bytes = val.to_be_bytes();
    b[off] = bytes[0];
    b[off + 1] = bytes[1];
}

#[inline]
fn write_u32_be(b: &mut [u8], off: usize, val: u32) {
    let bytes = val.to_be_bytes();
    b[off..off + 4].copy_from_slice(&bytes);
}

#[inline]
fn write_u64_be(b: &mut [u8], off: usize, val: u64) {
    let bytes = val.to_be_bytes();
    b[off..off + 8].copy_from_slice(&bytes);
}

#[inline]
fn append_u32_be(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_be_bytes());
}

#[inline]
fn rol8(value: u8, count: usize) -> u8 {
    let c = (count % 8) as u32;
    value.rotate_left(c)
}

#[inline]
fn ror32(value: u32, count: u32) -> u32 {
    value.rotate_right(count & 31)
}

// ---------------------------------------------------------------------------
// Pure-Rust SHA-1 and SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = read_u32_be(chunk, i * 4);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    write_u32_be(&mut out, 0, h0);
    write_u32_be(&mut out, 4, h1);
    write_u32_be(&mut out, 8, h2);
    write_u32_be(&mut out, 12, h3);
    write_u32_be(&mut out, 16, h4);
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let h_init: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let k: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut state = h_init;
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = read_u32_be(block, i * 4);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(k[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, &word) in state.iter().enumerate() {
        write_u32_be(&mut out, i * 4, word);
    }
    out
}

// ---------------------------------------------------------------------------
// Pure-Rust AES-128 ECB / CBC (backed by embedded aes128.bin)
// ---------------------------------------------------------------------------

struct AesTables {
    sbox: [u8; 256],
    inv_sbox: [u8; 256],
    rcon: [u8; 10],
}

fn aes_tables() -> AesTables {
    let raw = must_asset("aes128.bin");
    let mut sbox = [0u8; 256];
    sbox.copy_from_slice(&raw[0..256]);
    let mut rcon = [0u8; 10];
    rcon.copy_from_slice(&raw[256..266]);
    let mut inv_sbox = [0u8; 256];
    for (i, &v) in sbox.iter().enumerate() {
        inv_sbox[v as usize] = i as u8;
    }
    AesTables {
        sbox,
        inv_sbox,
        rcon,
    }
}

#[inline]
fn xtime(a: u8) -> u8 {
    if (a & 0x80) != 0 {
        (a << 1) ^ 0x1B
    } else {
        a << 1
    }
}

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    p
}

fn expand_aes128_key(key: &[u8], tables: &AesTables) -> [[u8; 16]; 11] {
    let mut rk = Vec::with_capacity(176);
    rk.extend_from_slice(key);
    for r in 0..10 {
        let n = rk.len();
        let t0 = tables.sbox[rk[n - 3] as usize] ^ tables.rcon[r];
        let t1 = tables.sbox[rk[n - 2] as usize];
        let t2 = tables.sbox[rk[n - 1] as usize];
        let t3 = tables.sbox[rk[n - 4] as usize];
        let base = n - 16;
        rk.push(rk[base] ^ t0);
        rk.push(rk[base + 1] ^ t1);
        rk.push(rk[base + 2] ^ t2);
        rk.push(rk[base + 3] ^ t3);
        for _ in 0..3 {
            let b = rk.len() - 16;
            let p = rk.len() - 4;
            let v0 = rk[b] ^ rk[p];
            let v1 = rk[b + 1] ^ rk[p + 1];
            let v2 = rk[b + 2] ^ rk[p + 2];
            let v3 = rk[b + 3] ^ rk[p + 3];
            rk.push(v0);
            rk.push(v1);
            rk.push(v2);
            rk.push(v3);
        }
    }
    let mut out = [[0u8; 16]; 11];
    for i in 0..11 {
        out[i].copy_from_slice(&rk[i * 16..(i + 1) * 16]);
    }
    out
}

fn aes128_encrypt_block(block: &[u8], rks: &[[u8; 16]; 11], tables: &AesTables) -> [u8; 16] {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = block[i] ^ rks[0][i];
    }
    for rnd in 1..10 {
        let t = [
            tables.sbox[s[0] as usize],
            tables.sbox[s[5] as usize],
            tables.sbox[s[10] as usize],
            tables.sbox[s[15] as usize],
            tables.sbox[s[4] as usize],
            tables.sbox[s[9] as usize],
            tables.sbox[s[14] as usize],
            tables.sbox[s[3] as usize],
            tables.sbox[s[8] as usize],
            tables.sbox[s[13] as usize],
            tables.sbox[s[2] as usize],
            tables.sbox[s[7] as usize],
            tables.sbox[s[12] as usize],
            tables.sbox[s[1] as usize],
            tables.sbox[s[6] as usize],
            tables.sbox[s[11] as usize],
        ];
        let rk = &rks[rnd];
        let mut out = [0u8; 16];
        for c in (0..16).step_by(4) {
            let (a0, a1, a2, a3) = (t[c], t[c + 1], t[c + 2], t[c + 3]);
            let xor_all = a0 ^ a1 ^ a2 ^ a3;
            out[c] = (a0 ^ xor_all ^ xtime(a0 ^ a1)) ^ rk[c];
            out[c + 1] = (a1 ^ xor_all ^ xtime(a1 ^ a2)) ^ rk[c + 1];
            out[c + 2] = (a2 ^ xor_all ^ xtime(a2 ^ a3)) ^ rk[c + 2];
            out[c + 3] = (a3 ^ xor_all ^ xtime(a3 ^ a0)) ^ rk[c + 3];
        }
        s = out;
    }
    let rk = &rks[10];
    let t = [
        tables.sbox[s[0] as usize],
        tables.sbox[s[5] as usize],
        tables.sbox[s[10] as usize],
        tables.sbox[s[15] as usize],
        tables.sbox[s[4] as usize],
        tables.sbox[s[9] as usize],
        tables.sbox[s[14] as usize],
        tables.sbox[s[3] as usize],
        tables.sbox[s[8] as usize],
        tables.sbox[s[13] as usize],
        tables.sbox[s[2] as usize],
        tables.sbox[s[7] as usize],
        tables.sbox[s[12] as usize],
        tables.sbox[s[1] as usize],
        tables.sbox[s[6] as usize],
        tables.sbox[s[11] as usize],
    ];
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = t[i] ^ rk[i];
    }
    out
}

fn aes128_decrypt_block(block: &[u8], rks: &[[u8; 16]; 11], tables: &AesTables) -> [u8; 16] {
    let mut s = [0u8; 16];
    for i in 0..16 {
        s[i] = block[i] ^ rks[10][i];
    }
    for rnd in (1..=9).rev() {
        let t = [
            tables.inv_sbox[s[0] as usize],
            tables.inv_sbox[s[13] as usize],
            tables.inv_sbox[s[10] as usize],
            tables.inv_sbox[s[7] as usize],
            tables.inv_sbox[s[4] as usize],
            tables.inv_sbox[s[1] as usize],
            tables.inv_sbox[s[14] as usize],
            tables.inv_sbox[s[11] as usize],
            tables.inv_sbox[s[8] as usize],
            tables.inv_sbox[s[5] as usize],
            tables.inv_sbox[s[2] as usize],
            tables.inv_sbox[s[15] as usize],
            tables.inv_sbox[s[12] as usize],
            tables.inv_sbox[s[9] as usize],
            tables.inv_sbox[s[6] as usize],
            tables.inv_sbox[s[3] as usize],
        ];
        let rk = &rks[rnd];
        let mut u = [0u8; 16];
        for i in 0..16 {
            u[i] = t[i] ^ rk[i];
        }
        let mut out = [0u8; 16];
        for c in (0..16).step_by(4) {
            let (a0, a1, a2, a3) = (u[c], u[c + 1], u[c + 2], u[c + 3]);
            out[c] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
            out[c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
            out[c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
            out[c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
        }
        s = out;
    }
    let rk = &rks[0];
    let t = [
        tables.inv_sbox[s[0] as usize],
        tables.inv_sbox[s[13] as usize],
        tables.inv_sbox[s[10] as usize],
        tables.inv_sbox[s[7] as usize],
        tables.inv_sbox[s[4] as usize],
        tables.inv_sbox[s[1] as usize],
        tables.inv_sbox[s[14] as usize],
        tables.inv_sbox[s[11] as usize],
        tables.inv_sbox[s[8] as usize],
        tables.inv_sbox[s[5] as usize],
        tables.inv_sbox[s[2] as usize],
        tables.inv_sbox[s[15] as usize],
        tables.inv_sbox[s[12] as usize],
        tables.inv_sbox[s[9] as usize],
        tables.inv_sbox[s[6] as usize],
        tables.inv_sbox[s[3] as usize],
    ];
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = t[i] ^ rk[i];
    }
    out
}

pub fn aes128_ecb_encrypt(key: &[u8], block: &[u8]) -> AdiResult<[u8; 16]> {
    if key.len() != 16 || block.len() != 16 {
        return Err(AdiError::InvalidArgument(
            "AES-128 ECB requires 16-byte key and 16-byte block".to_string(),
        ));
    }
    let t = aes_tables();
    let rks = expand_aes128_key(key, &t);
    Ok(aes128_encrypt_block(block, &rks, &t))
}

pub fn aes128_ecb_decrypt(key: &[u8], block: &[u8]) -> AdiResult<[u8; 16]> {
    if key.len() != 16 || block.len() != 16 {
        return Err(AdiError::InvalidArgument(
            "AES-128 ECB requires 16-byte key and 16-byte block".to_string(),
        ));
    }
    let t = aes_tables();
    let rks = expand_aes128_key(key, &t);
    Ok(aes128_decrypt_block(block, &rks, &t))
}

pub fn aes128_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> AdiResult<Vec<u8>> {
    if key.len() != 16 || iv.len() != 16 || data.len() % 16 != 0 {
        return Err(AdiError::InvalidArgument(
            "AES-128 CBC requires 16-byte key/IV and 16-byte-aligned data".to_string(),
        ));
    }
    let t = aes_tables();
    let rks = expand_aes128_key(key, &t);
    let mut out = Vec::with_capacity(data.len());
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in data.chunks_exact(16) {
        let mut xored = [0u8; 16];
        for i in 0..16 {
            xored[i] = chunk[i] ^ prev[i];
        }
        let blk = aes128_encrypt_block(&xored, &rks, &t);
        out.extend_from_slice(&blk);
        prev = blk;
    }
    Ok(out)
}

pub fn aes128_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> AdiResult<Vec<u8>> {
    if key.len() != 16 || iv.len() != 16 || data.len() % 16 != 0 {
        return Err(AdiError::InvalidArgument(
            "AES-128 CBC requires 16-byte key/IV and 16-byte-aligned data".to_string(),
        ));
    }
    let t = aes_tables();
    let rks = expand_aes128_key(key, &t);
    let mut out = Vec::with_capacity(data.len());
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in data.chunks_exact(16) {
        let dec = aes128_decrypt_block(chunk, &rks, &t);
        for i in 0..16 {
            out.push(dec[i] ^ prev[i]);
        }
        prev.copy_from_slice(chunk);
    }
    Ok(out)
}

pub struct CbcCipher {
    key: [u8; 16],
    iv: [u8; 16],
}

impl CbcCipher {
    pub fn new(key: &[u8], iv: &[u8]) -> Self {
        let mut k = [0u8; 16];
        let mut v = [0u8; 16];
        k.copy_from_slice(&key[0..16]);
        v.copy_from_slice(&iv[0..16]);
        Self { key: k, iv: v }
    }

    pub fn encrypt(&self, data: &[u8]) -> AdiResult<Vec<u8>> {
        aes128_cbc_encrypt(&self.key, &self.iv, data)
    }

    pub fn decrypt(&self, data: &[u8]) -> AdiResult<Vec<u8>> {
        aes128_cbc_decrypt(&self.key, &self.iv, data)
    }
}

// ---------------------------------------------------------------------------
// cryptoutil Primitives
// ---------------------------------------------------------------------------

#[allow(dead_code)]
pub fn aes_sub_byte(value: u8) -> u8 {
    aes_tables().sbox[value as usize]
}

pub fn reverse_aes128_key(key: &[u8], round: usize) -> AdiResult<Vec<u8>> {
    if round > 10 || key.len() != 16 {
        return Err(AdiError::InvalidArgument("Invalid AES-128 key or round".to_string()));
    }
    let t = aes_tables();
    let mut k = key.to_vec();
    for r in (1..=round).rev() {
        for i in (4..=15).rev() {
            k[i] ^= k[i - 4];
        }
        let last = [k[13], k[14], k[15], k[12]];
        for (i, &val) in last.iter().enumerate() {
            k[i] ^= t.sbox[val as usize];
        }
        k[0] ^= t.rcon[r - 1];
    }
    Ok(k)
}

pub fn repeat_bytes(size: usize, pattern: &[u8]) -> AdiResult<Vec<u8>> {
    if pattern.is_empty() {
        return Err(AdiError::InvalidArgument("pattern must be nonempty".to_string()));
    }
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        let take = std::cmp::min(pattern.len(), size - out.len());
        out.extend_from_slice(&pattern[0..take]);
    }
    Ok(out)
}

pub fn apply_byte_map(value: u8, basis: &[u8]) -> u8 {
    let mut result = 0u8;
    for (bit, &image) in basis.iter().enumerate() {
        if (value & (1 << bit)) != 0 {
            result ^= image;
        }
    }
    result
}

pub fn linear_byte_table(basis: &[u8]) -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut size = 1usize;
    for &image in basis {
        for value in 0..size {
            table[size + value] = table[value] ^ image;
        }
        size *= 2;
    }
    table
}

#[inline]
pub fn select_bits(mask: u8, yes: u8, no: u8) -> u8 {
    (mask & yes) | ((!mask) & no)
}

#[inline]
pub fn majority_bits(a: u8, b: u8, c: u8) -> u8 {
    (a & b) | (c & (a | b))
}

#[inline]
pub fn rotate_nonzero(value: u8, count: u8) -> u8 {
    let c = (count & 7) as u32;
    if c == 0 {
        return 0;
    }
    value.rotate_left(c)
}

pub fn mix_state(state: &mut [u8]) {
    let size = state.len() as u32;
    for pass in 0u32..4 {
        let base = pass.wrapping_mul(size);
        for i in 0..state.len() {
            let step = base.wrapping_add(i as u32);
            let s13 = rol8(state[(step.wrapping_sub(13) % size) as usize], 3);
            let s57 = rol8(state[(step.wrapping_sub(57) % size) as usize], 5);
            let s155 = rol8(state[(step.wrapping_sub(155) % size) as usize], 7);
            state[i] = (state[i] ^ s13).wrapping_add(s57).wrapping_sub(s155);
        }
    }
}

pub fn mix_output(state: &mut [u8], start: u32) {
    let size = state.len() as u32;
    let mut idx = start;
    for _ in 0..256 {
        let a7 = rol8(state[(idx.wrapping_sub(7) % size) as usize], 1);
        let a37 = rol8(state[(idx.wrapping_sub(37) % size) as usize], 6);
        let a177 = rol8(state[(idx.wrapping_sub(177) % size) as usize], 5);
        state[(idx % size) as usize] ^= a7 ^ a37 ^ a177;
        idx = idx.wrapping_add(1);
    }
}

pub fn xor_fold(dst: &mut [u8], sources: &[&[u8]]) {
    let dlen = dst.len();
    if dlen == 0 {
        return;
    }
    for src in sources {
        let mut pos = 0;
        while pos < src.len() {
            let chunk = std::cmp::min(dlen, src.len() - pos);
            for j in 0..chunk {
                dst[j] ^= src[pos + j];
            }
            pos += chunk;
        }
    }
}

// ---------------------------------------------------------------------------
// Custom IdMS & AMD Digests
// ---------------------------------------------------------------------------

fn load_digest_params(name: &str) -> ([u32; 8], [u32; 64]) {
    let raw = must_asset(name);
    let mut initial = [0u32; 8];
    for i in 0..8 {
        initial[i] = read_u32_le(&raw, i * 4);
    }
    let mut rounds = [0u32; 64];
    for i in 0..64 {
        rounds[i] = read_u32_le(&raw, 32 + i * 4);
    }
    (initial, rounds)
}

fn sha256_pad_and_sum(
    data: &[u8],
    initial: [u32; 8],
    rounds: [u32; 64],
    compress: fn(&mut [u32; 8], &[u8], &[u32; 64]),
) -> [u8; 32] {
    let bit_len = (data.len() as u64) * 8;
    let mut state = initial;
    let mut offset = 0;
    while data.len() - offset >= 64 {
        compress(&mut state, &data[offset..offset + 64], &rounds);
        offset += 64;
    }
    let rem = &data[offset..];
    let tail_size = if rem.len() >= 56 { 128 } else { 64 };
    let mut tail = vec![0u8; tail_size];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    write_u64_be(&mut tail, tail_size - 8, bit_len);
    for i in (0..tail_size).step_by(64) {
        compress(&mut state, &tail[i..i + 64], &rounds);
    }
    let mut out = [0u8; 32];
    for (i, &w) in state.iter().enumerate() {
        write_u32_be(&mut out, i * 4, w);
    }
    out
}

fn compress_idms(state: &mut [u32; 8], block: &[u8], rounds: &[u32; 64]) {
    let mut schedule = [0u32; 64];
    for i in 0..16 {
        schedule[i] = read_u32_be(block, i * 4);
    }
    for i in 16..64 {
        let x = schedule[i - 2];
        let y = schedule[i - 15];
        let sigma0 = (ror32(y, 7) ^ ror32(y, 18)).wrapping_sub(y >> 3);
        let sigma1 = ror32(x, 17) ^ ror32(x, 19) ^ (x >> 10);
        schedule[i] = (sigma0 ^ sigma1 ^ schedule[i - 7]).wrapping_add(schedule[i - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let word = schedule[i];
        let sigma_e = ror32(e, 6).wrapping_sub(ror32(e, 11)).wrapping_add(ror32(e, 25));
        let mix_efg = 2u32.wrapping_mul(g).wrapping_sub(e.wrapping_add(e ^ f));
        let temp = (sigma_e ^ h)
            .wrapping_add(mix_efg)
            .wrapping_add(rounds[i])
            .wrapping_sub(word);
        let sigma_a = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        let mix_abc = 2u32.wrapping_mul((a & c).wrapping_sub(a & b));
        let next_a = (sigma_a ^ mix_abc).wrapping_add(temp);
        let next_e = d.wrapping_add(temp);
        h = g;
        g = f;
        f = e;
        e = next_e;
        d = c;
        c = b;
        b = a;
        a = next_a;
    }
    state[0] = a.wrapping_sub(state[0]);
    state[1] = b ^ state[1];
    state[2] = c.wrapping_sub(state[2]);
    state[3] = d ^ state[3];
    state[4] = e.wrapping_add(state[4]);
    state[5] = f ^ state[5];
    state[6] = g.wrapping_sub(state[6]);
    state[7] = h.wrapping_sub(state[7]);
}

fn compress_amd(state: &mut [u32; 8], block: &[u8], rounds: &[u32; 64]) {
    let mut schedule = [0u32; 64];
    for i in 0..16 {
        schedule[i] = read_u32_be(block, i * 4);
    }
    for i in 16..64 {
        let x = schedule[i - 2];
        let y = schedule[i - 15];
        let sigma0 = ror32(y, 7).wrapping_add(ror32(y, 18)).wrapping_sub(y >> 3);
        let sigma1 = ror32(x, 17).wrapping_sub(ror32(x, 19)).wrapping_sub(x >> 10);
        schedule[i] = (sigma0 ^ sigma1).wrapping_add(schedule[i - 7]).wrapping_sub(schedule[i - 16]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let word = schedule[i];
        let sigma_e = (ror32(e, 6) ^ ror32(e, 11)).wrapping_add(ror32(e, 25));
        let mix_efg = e.wrapping_add(e ^ f).wrapping_add(2u32.wrapping_mul(g));
        let temp = sigma_e
            .wrapping_add(h)
            .wrapping_add(mix_efg)
            .wrapping_add(rounds[i])
            .wrapping_add(word);
        let sigma_a = ror32(a, 2).wrapping_sub(ror32(a, 13)).wrapping_sub(ror32(a, 22));
        let mix_abc = 2u32.wrapping_mul(b.wrapping_sub(a & !c));
        let next_a = sigma_a.wrapping_add(mix_abc).wrapping_add(temp);
        let next_e = d.wrapping_add(temp);
        h = g;
        g = f;
        f = e;
        e = next_e;
        d = c;
        c = b;
        b = a;
        a = next_a;
    }
    state[0] = a.wrapping_sub(state[0]);
    state[1] = b.wrapping_sub(state[1]);
    state[2] = c.wrapping_sub(state[2]);
    state[3] = d.wrapping_add(state[3]);
    state[4] = e.wrapping_sub(state[4]);
    state[5] = f.wrapping_add(state[5]);
    state[6] = g ^ state[6];
    state[7] = h ^ state[7];
}

pub fn idms_digest(data: &[u8]) -> [u8; 32] {
    let (init, rounds) = load_digest_params("idms-digest.bin");
    sha256_pad_and_sum(data, init, rounds, compress_idms)
}

pub fn amd_digest(data: &[u8]) -> [u8; 32] {
    let (init, rounds) = load_digest_params("amd-digest.bin");
    sha256_pad_and_sum(data, init, rounds, compress_amd)
}

// ---------------------------------------------------------------------------
// Key & Stream Derivation
// ---------------------------------------------------------------------------

struct MaskedKeyFormat {
    positions: [[u8; 8]; 4],
    masks: [[u8; 8]; 4],
    mappings: [[u8; 8]; 4],
    whitening: [u8; 16],
}

impl MaskedKeyFormat {
    fn from_raw(raw: &[u8]) -> Self {
        let mut positions = [[0u8; 8]; 4];
        let mut masks = [[0u8; 8]; 4];
        let mut mappings = [[0u8; 8]; 4];
        for i in 0..4 {
            positions[i].copy_from_slice(&raw[i * 8..(i + 1) * 8]);
            masks[i].copy_from_slice(&raw[32 + i * 8..32 + (i + 1) * 8]);
            mappings[i].copy_from_slice(&raw[64 + i * 8..64 + (i + 1) * 8]);
        }
        let mut whitening = [0u8; 16];
        whitening.copy_from_slice(&raw[96..112]);
        Self {
            positions,
            masks,
            mappings,
            whitening,
        }
    }

    fn import_key(&self, masked: &[u8], table: &[u8]) -> [u8; 16] {
        let mut columns = [[0u8; 8]; 4];
        for word in 0..4 {
            for bit in 0..8 {
                let pos = self.positions[word][bit] as usize;
                columns[word][bit] = rol8(table[pos] ^ self.masks[word][bit], bit);
            }
        }
        let mut key = [0u8; 16];
        for i in 0..16 {
            let word = 3 - (i % 4);
            let decoded = apply_byte_map(masked[i] ^ self.whitening[i], &columns[word]);
            key[i] = apply_byte_map(decoded, &self.mappings[word]);
        }
        key
    }
}

pub fn derive_amd_key(encrypted: &[u8]) -> AdiResult<[u8; 16]> {
    if encrypted.len() != 272 {
        return Err(AdiError::InvalidArgument("AMD key material must be 272 bytes".to_string()));
    }
    let raw = must_asset("amd-key.bin");
    let cipher = CbcCipher::new(&raw[0..16], &raw[16..32]);
    let mapping = MaskedKeyFormat::from_raw(&raw[32..144]);
    let dec = cipher.decrypt(encrypted)?;
    let mut masked = [0u8; 16];
    for i in 0..16 {
        masked[i] = dec[i] ^ dec[176 + i];
    }
    Ok(mapping.import_key(&masked, &dec[208..]))
}

pub fn derive_software_key_clear(clear: &[u8]) -> AdiResult<[u8; 16]> {
    if clear.len() != 400 {
        return Err(AdiError::InvalidArgument(
            "Clear software key material must be 400 bytes".to_string(),
        ));
    }
    let mat_raw = must_asset("material-key.bin");
    let byte_decode = linear_byte_table(&mat_raw[32..40]);
    let mask = &mat_raw[40..56];
    let mut key = [0u8; 16];
    let mut state = clear[14]
        .wrapping_add(clear[290])
        .wrapping_add(clear[292])
        .wrapping_add(clear[319]);
    for step in 0..256 {
        let source = read_u16_le(&mat_raw, 56 + step * 2) as usize;
        let mut value = clear[source];
        match state & 7 {
            0 => value = value.wrapping_sub(state),
            1 => value = value.wrapping_add(state),
            2 | 3 => value ^= state,
            _ => {}
        }
        if (64..80).contains(&step) || step >= 240 {
            key[step % 16] ^= value;
        }
        state = (state ^ value).wrapping_add(18);
    }
    for i in 0..16 {
        key[i] = byte_decode[key[i] as usize] ^ mask[i];
    }
    let rev = reverse_aes128_key(&key, 1)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&rev);
    Ok(out)
}

pub fn derive_software_key(encrypted: &[u8]) -> AdiResult<[u8; 16]> {
    if encrypted.len() != 400 {
        return Err(AdiError::InvalidArgument(
            "Software key material must be 400 bytes".to_string(),
        ));
    }
    let mat_raw = must_asset("material-key.bin");
    let cipher = CbcCipher::new(&mat_raw[0..16], &mat_raw[16..32]);
    let clear = cipher.decrypt(encrypted)?;
    derive_software_key_clear(&clear)
}

pub fn encrypt_provisioning_stream(input32: &[u8]) -> AdiResult<Vec<u8>> {
    if input32.len() != 32 {
        return Err(AdiError::InvalidArgument(
            "Provisioning stream input must be 32 bytes".to_string(),
        ));
    }
    let raw = must_asset("stream-ciphers.bin");
    let sw_cipher = CbcCipher::new(&raw[0..16], &raw[16..32]);
    let prov_cipher = CbcCipher::new(&raw[32..48], &raw[48..64]);
    let wrapped = prov_cipher.encrypt(input32)?;
    sw_cipher.encrypt(&wrapped)
}

pub fn derive_stream(data: &[u8], digest_fn: fn(&[u8]) -> [u8; 32]) -> AdiResult<([u8; 16], [u8; 64])> {
    if data.len() != 32 {
        return Err(AdiError::InvalidArgument("Stream data must be 32 bytes".to_string()));
    }
    let raw = must_asset("stream-ciphers.bin");
    let sw_cipher = CbcCipher::new(&raw[0..16], &raw[16..32]);
    let dec = sw_cipher.decrypt(data)?;
    let mut stream = [0u8; 16];
    for i in 0..16 {
        stream[i] = dec[2 * i + 1];
    }
    let first = digest_fn(&dec);
    let mut mixed = [0u8; 64];
    for i in 0..32 {
        mixed[i] = first[(5 * i + 7) % 32] ^ first[(5 * i * i + 9) % 32].wrapping_add(42);
    }
    for i in 0..32 {
        mixed[32 + i] = mixed[i];
    }
    let second = digest_fn(&mixed);
    let mut prefix = [0u8; 64];
    prefix[0..32].copy_from_slice(&first);
    prefix[32..64].copy_from_slice(&second);
    Ok((stream, prefix))
}

pub fn derive_software_stream(data: &[u8]) -> AdiResult<([u8; 16], [u8; 64])> {
    derive_stream(data, idms_digest)
}

pub fn derive_amd_stream(data: &[u8]) -> AdiResult<([u8; 16], [u8; 64])> {
    derive_stream(data, amd_digest)
}

// ---------------------------------------------------------------------------
// Checksum, OTP Generator & Sync
// ---------------------------------------------------------------------------

pub fn encrypted_sha1(key: &[u8], message: &[u8]) -> AdiResult<[u8; 20]> {
    let mut digest = sha1(message);
    let enc = aes128_ecb_encrypt(key, &digest[0..16])?;
    digest[0..16].copy_from_slice(&enc);
    Ok(digest)
}

pub fn sync_checksum(message: &[u8]) -> AdiResult<[u8; 20]> {
    let key = must_asset("sync-checksum.aes128.key");
    encrypted_sha1(&key, message)
}

pub fn expand_counter(counter: u32, stream: &[u8]) -> AdiResult<[u8; 55]> {
    if stream.len() != 16 {
        return Err(AdiError::InvalidArgument("Stream must be 16 bytes".to_string()));
    }
    let raw = must_asset("counter-moduli.bin");
    let mut block = [0u8; 55];
    for i in 0..4 {
        let modulus = read_u32_le(&raw, i * 4);
        write_u16_be(&mut block, 2 * i, (counter % modulus) as u16);
    }
    let mut accumulator = 0x93u8;
    for i in 0..96 {
        let position = (7 + i) % 55;
        block[position] ^= stream[i % 16].wrapping_add(accumulator);
        accumulator ^= block[position].wrapping_mul(0x44);
    }
    Ok(block)
}

fn chain_iv(key: &[u8], prefix: &[u8]) -> AdiResult<[u8; 16]> {
    let enc = aes128_cbc_encrypt(key, &[0u8; 16], prefix)?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&enc[48..64]);
    Ok(iv)
}

pub fn valid_otp_time(unix_sec: i64) -> bool {
    unix_sec >= 0 && unix_sec <= u32::MAX as i64
}

#[derive(Debug, Clone)]
pub struct OtpGenerator {
    pub key: [u8; 16],
    pub stream: [u8; 16],
    pub iv: [u8; 16],
    pub header: u32,
}

impl OtpGenerator {
    pub fn new(key: [u8; 16], stream: [u8; 16], iv: [u8; 16], header: u32) -> Self {
        Self {
            key,
            stream,
            iv,
            header,
        }
    }

    pub fn encrypt(&self, counter: u32) -> AdiResult<[u8; 16]> {
        let expanded = expand_counter(counter, &self.stream)?;
        let digest = if self.header == 4 {
            amd_digest(&expanded)
        } else {
            idms_digest(&expanded)
        };
        let enc = aes128_cbc_encrypt(&self.key, &self.iv, &digest)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&enc[16..32]);
        Ok(out)
    }

    pub fn generate(&self, counter: u32) -> AdiResult<Vec<u8>> {
        let value = self.encrypt(counter)?;
        let mut out = Vec::with_capacity(if self.header == 5 { 28 } else { 24 });
        append_u32_be(&mut out, self.header);
        append_u32_be(&mut out, 16);
        out.extend_from_slice(&value);
        if self.header == 5 {
            append_u32_be(&mut out, 1);
        }
        Ok(out)
    }

    pub fn synchronize(&self, sim: &[u8], unix_sec: i64, padding13: [u8; 13]) -> AdiResult<Vec<u8>> {
        if sim.len() != 32 || read_u32_be(sim, 0) != 4 {
            return Err(AdiError::InvalidArgument("adi: invalid Sync server message".to_string()));
        }
        if !valid_otp_time(unix_sec) {
            return Err(AdiError::InvalidArgument("adi: invalid Sync time".to_string()));
        }
        if self.header != 4 && self.header != 5 {
            return Err(AdiError::InvalidArgument("adi: unsupported Sync record".to_string()));
        }
        let ts = unix_sec as u32;
        let second = self.encrypt(read_u32_be(sim, 8))?;
        let mut out = Vec::with_capacity(121);
        let first = self.generate(ts / 30)?;
        out.extend_from_slice(&first[0..24]);
        append_u32_be(&mut out, 16);
        out.extend_from_slice(&second);
        append_u32_be(&mut out, sim.len() as u32);
        out.extend_from_slice(sim);
        append_u32_be(&mut out, ts);
        if self.header == 5 {
            append_u32_be(&mut out, 1);
        }
        let checksum = sync_checksum(&out[4..])?;
        out.extend_from_slice(&checksum);
        out.extend_from_slice(&padding13);
        Ok(out)
    }
}

pub fn new_idms_otp(key_data: &[u8], stream_data: &[u8]) -> AdiResult<OtpGenerator> {
    let key = derive_software_key(key_data)?;
    let (stream, prefix) = derive_software_stream(stream_data)?;
    let iv = chain_iv(&key, &prefix)?;
    Ok(OtpGenerator::new(key, stream, iv, 5))
}

pub fn new_amd_otp(key_data: &[u8], stream_data: &[u8]) -> AdiResult<OtpGenerator> {
    let key = derive_amd_key(key_data)?;
    let (stream, prefix) = derive_amd_stream(stream_data)?;
    let iv = chain_iv(&key, &prefix)?;
    Ok(OtpGenerator::new(key, stream, iv, 4))
}

// ---------------------------------------------------------------------------
// Provisioning Identity / Machine ID
// ---------------------------------------------------------------------------

struct UuidSubParams {
    left: [u8; 64],
    right: [u8; 64],
    lookup: [u8; 64],
    seed: [u8; 32],
}

impl UuidSubParams {
    fn from_raw(raw: &[u8]) -> Self {
        let mut left = [0u8; 64];
        let mut right = [0u8; 64];
        let mut lookup = [0u8; 64];
        let mut seed = [0u8; 32];
        left.copy_from_slice(&raw[0..64]);
        right.copy_from_slice(&raw[64..128]);
        lookup.copy_from_slice(&raw[128..192]);
        seed.copy_from_slice(&raw[192..224]);
        Self {
            left,
            right,
            lookup,
            seed,
        }
    }
}

#[inline]
fn cube(value: u8) -> u8 {
    value.wrapping_mul(value).wrapping_mul(value)
}

pub fn cyclic_sum(src: &[u8], count: usize) -> usize {
    let mut total: usize = src.iter().map(|&b| b as usize).sum();
    total *= count / src.len();
    for &b in &src[0..(count % src.len())] {
        total += b as usize;
    }
    total
}

pub fn provisioning_uuid_state(src: &[u8]) -> AdiResult<Vec<u8>> {
    let mut state = repeat_bytes(384, src)?;
    mix_state(&mut state);
    Ok(state)
}

fn provisioning_uuid_fold(
    dst: &mut [u8],
    fill: u8,
    seed: &[u8],
    left: &[u8],
    right: &[u8],
    state: &[u8],
) {
    for b in dst.iter_mut() {
        *b = fill;
    }
    let dlen = dst.len();
    for (i, &v) in seed.iter().enumerate() {
        dst[i % dlen] = dst[i % dlen].wrapping_add(v);
    }
    xor_fold(dst, &[left, right, state]);
}

pub fn provisioning_uuid_first(dst: &mut [u8], state: &mut [u8]) {
    let raw = must_asset("provisioning-identity.bin");
    let params = UuidSubParams::from_raw(&raw[16..240]);
    let mut left = params.left;
    let mut right = params.right;
    let mut seed = params.seed;
    let lookup = params.lookup;

    macro_rules! l { ($i:expr) => { left[(state[$i] & 63) as usize] }; }
    macro_rules! r { ($i:expr) => { right[(state[$i] & 63) as usize] }; }
    macro_rules! t { ($i:expr) => { lookup[(state[$i] & 63) as usize] }; }

    state[174] ^= (cube(l!(224)) & 190) | 1;
    state[243] = state[243].wrapping_add(100);
    right[6] = 0u8.wrapping_sub(3u8.wrapping_mul(state[210])).wrapping_sub(3);
    right[27] = !select_bits(53, l!(249), state[57]);
    left[31] = 244;
    seed[20] = 18u8.wrapping_mul(l!(48) & 14) ^ 146;
    left[7] = 167;
    right[52] = 15u8
        .wrapping_add(majority_bits(state[18], cube(state[92]), 2) & 162)
        .wrapping_add(state[92] & 1);
    state[195] = state[195]
        .wrapping_sub(3u8.wrapping_mul(state[210]) ^ ((l!(224) & 29) | (r!(172) & 226)))
        ^ 20;
    left[41] = t!(146) & 164;
    left[16] = ((r!(63) & 107) ^ 105).wrapping_sub(119);
    right[3] = (l!(121) & 201) | 34;
    left[6] = rotate_nonzero(state[170], 0u8.wrapping_sub(majority_bits(l!(124), l!(109), 5)));
    left[52] = r!(241) / 3;
    left[47] = 104;
    let mut square = l!(65);
    square = square.wrapping_mul(square);
    state[97] ^= 128 ^ select_bits(left[16] ^ 32, (square & 57) | 70, (square & 68) | 32);
    state[118] = select_bits(56, r!(119), 3u8.wrapping_mul(l!(152)));
    left[17] = 31;
    right[43] = 143u8.wrapping_sub(r!(18) & 79);
    state[93] = state[93].wrapping_sub(120);
    state[150] = state[150].wrapping_add((state[93].wrapping_mul(state[93])) | 3);
    right[48] = (((l!(26) & 146) ^ 128) | (t!(73) & 178)).wrapping_add(83);
    left[37] = (state[14] & 180).wrapping_sub(76);
    left[16] = left[16].wrapping_add(((state[23].wrapping_mul(r!(247))) & 224) | 31);
    left[33] = (!(state[232] / 3) & 23) | 224;
    left[29] = ((r!(49) ^ 8) & 200) | 38;
    left[14] = 69u8.wrapping_sub(cube(l!(138)));
    left[55] = 54;
    right[40] = 145u8.wrapping_sub(2u8.wrapping_mul(t!(138) & 18));
    seed[9] = left[(state[150] & 63) as usize].wrapping_sub(39);
    right[1] = 4u8.wrapping_mul(r!(244));
    left[11] = state[189].wrapping_add(t!(6)).wrapping_add(103);
    state[159] = state[159].wrapping_sub(90);
    state[72] = state[72].wrapping_add((r!(112) ^ 207) | 16);
    state[156] = state[156].wrapping_sub(82);
    left[24] = 110;
    state[52] = ((2u8.wrapping_mul(r!(192))) & 150) | 72;
    left[59] = 236;
    state[207] = state[207].wrapping_add(majority_bits(r!(139), l!(128).wrapping_add(state[82]), 178));
    state[87] = state[87].wrapping_add(44);
    state[59] = select_bits(state[203], t!(166) & 98, (t!(166) & 4) | 234);
    right[50] = (r!(77) & 206).wrapping_sub(61);
    left[53] = (161u8.wrapping_sub(state[122]) & 107).wrapping_add(7);
    right[58] = 2u8.wrapping_mul(select_bits(right[40], state[110], r!(251)));
    left[59] = 167;
    let mask = (rol8(r!(162), 6) & 215) ^ 128;
    left[26] = ((r!(108) & 144).wrapping_sub(57) & mask).wrapping_sub(120);
    state[44] = state[44].wrapping_add(114);
    seed[13] = 19u8.wrapping_sub(majority_bits(rol8(state[211], 5), l!(64), 68));
    let wide = l!(102) as u16;
    left[27] = (wide.wrapping_mul(wide) / 2) as u8 ^ 53;
    seed[8] = 119u8.wrapping_sub(left[(state[150] & 63) as usize]);
    state[68] = state[68]
        .wrapping_add(state[113] & 128)
        .wrapping_sub(t!(148) & 83)
        .wrapping_sub(t!(113) & 44);
    left[45] = (l!(202) ^ (state[154] / 3)).wrapping_add(51);
    right[24] = (t!(188) & 75) | 180;
    right[1] = right[1].wrapping_add(15);
    seed[23] = ((state[190] & 244) ^ 52).wrapping_add(!right[6] & 9);
    provisioning_uuid_fold(dst, 0xDC, &seed, &left, &right, state);
}

pub fn provisioning_uuid_final(dst: &mut [u8], state: &mut [u8]) {
    let raw = must_asset("provisioning-identity.bin");
    let params = UuidSubParams::from_raw(&raw[240..464]);
    let mut left = params.left;
    let mut right = params.right;
    let mut seed = params.seed;
    let lookup = params.lookup;

    macro_rules! l { ($i:expr) => { left[(state[$i] & 63) as usize] }; }
    macro_rules! r { ($i:expr) => { right[(state[$i] & 63) as usize] }; }
    macro_rules! t { ($i:expr) => { lookup[(state[$i] & 63) as usize] }; }

    state[141] ^= state[235];
    state[90] = state[90].wrapping_add(90);
    state[193] = state[193].wrapping_add((l!(210) & 170) | 68);
    seed[17] = (l!(221).wrapping_sub(l!(255) & 61) ^ 86)
        .wrapping_add(((r!(190) & 99) | (t!(162) & 12)) ^ 73)
        .wrapping_sub(127);
    state[103] ^= (r!(191) & 64) | 158;
    right[13] = 62;
    right[25] = t!(112) ^ 189;
    left[26] = (((l!(225) & 10) | 128) / 3).wrapping_add(8);
    right[7] = 171;
    state[235] = state[235].wrapping_sub(19);
    state[58] = state[58].wrapping_sub(state[164]);
    right[39] = 114;
    right[37] = (r!(115) & 238) ^ 32;
    state[172] = state[172].wrapping_sub(88);
    left[24] = rol8(l!(42), 6).wrapping_add(52);
    right[44] = majority_bits(l!(170) | t!(70), t!(110) / 5, 151) ^ 99;
    right[5] = cube(state[14]);
    state[43] = t!(11);
    left[63] = (r!(218).wrapping_sub(110) ^ 140).wrapping_sub(97);
    right[37] = 7;
    right[51] = 116;
    state[72] ^= l!(238)
        .wrapping_add((r!(59) & 146) ^ 18)
        .wrapping_sub(54);
    right[17] = (right[5] & 149).wrapping_sub(12);
    left[43] = 244u8.wrapping_sub(l!(3) & 88).wrapping_sub(l!(168) & 2);
    right[49] = (r!(60).wrapping_sub(18) & 38) | 200;
    right[63] = 236u8.wrapping_sub(right[(seed[17] & 63) as usize].wrapping_add(13) & 145);
    left[29] = state[240];
    left[60] = t!(10);
    state[151] = (rotate_nonzero(state[233], state[114]) & 176) | (l!(60) & 11) | 68;
    right[34] = (state[168] & 167).wrapping_mul((l!(24) & 86) | 129) ^ 206;
    right[2] = select_bits(44, state[63], r!(163)).wrapping_mul(189).wrapping_add(78);
    left[53] = (t!(31) & 144).wrapping_sub(127);
    state[38] = 14;
    let square = (r!(120) & 35) | 88;
    state[171] ^= square.wrapping_mul(square);
    state[243] = ((state[211] & 56) | 64) & 2u8.wrapping_mul(state[243]);
    state[245] = state[245].wrapping_sub(112);
    state[19] = state[19].wrapping_add(((state[23] & 22) | 72) / 5);
    left[18] = 55;
    left[28] = 25u8.wrapping_sub((t!(142) / 2) & 22);
    left[24] = ((t!(176) / 2) & 123) | (state[79] & 107) | 4;
    state[221] = !majority_bits(l!(224), l!(6), 187);
    state[2] = state[2].wrapping_sub(t!(213));
    left[28] ^= 111;
    right[35] = 72u8.wrapping_mul(state[103] / 2);
    left[12] = select_bits(111, l!(37), t!(49)) / 3;
    state[70] = state[70].wrapping_sub(state[177]);
    right[11] = (r!(147) & 145).wrapping_sub(116);
    left[53] = left[53].wrapping_add(select_bits(
        seed[17],
        rotate_nonzero(39, state[141]),
        (right[49] & 59) | 132,
    ));
    right[39] = right[39].wrapping_add(state[194]);
    state[200] ^= rotate_nonzero((left[26] & 12) | 178, state[14]);
    right[38] = (state[133] & 171).wrapping_sub(114);
    right[42] = (cube(l!(118)) & 115) | 140;
    left[42] = 161u8.wrapping_sub(rotate_nonzero((state[2] & 9) | 182, state[248]));
    seed[16] = 2u8
        .wrapping_mul(majority_bits(
            left[((state[63] / 2).wrapping_add(30) & 63) as usize],
            right[42],
            2,
        ) & 115)
        .wrapping_add(25);
    seed[24] = (state[47] & 64).wrapping_add(35);
    seed[28] = (state[63] / 2).wrapping_add(94);
    provisioning_uuid_fold(dst, 0x31, &seed, &left, &right, state);
}

pub fn provisioning_uuid_message(host_uuid: &[u8]) -> AdiResult<Vec<u8>> {
    if host_uuid.len() != 16 {
        return Err(AdiError::InvalidArgument("hostUuid must be 16 bytes".to_string()));
    }
    let n = 153 + 61 * cyclic_sum(host_uuid, 139);
    let mut buf = vec![0u8; (n % 177) + 80];
    let mut state = provisioning_uuid_state(host_uuid)?;
    provisioning_uuid_first(&mut buf, &mut state);
    let buf_start = (3 * buf.len()) as u32;
    mix_output(&mut buf, buf_start);
    let m = (14 * cyclic_sum(&buf, buf.len() + 172)) % 41;
    let mut state2 = provisioning_uuid_state(&buf)?;
    let mut payload = vec![0u8; m + 20];
    provisioning_uuid_final(&mut payload, &mut state2);
    mix_output(&mut payload, 0);
    Ok(payload)
}

pub fn provisioning_machine_id(host_uuid: &[u8]) -> AdiResult<[u8; 20]> {
    let raw = must_asset("provisioning-identity.bin");
    let msg = provisioning_uuid_message(host_uuid)?;
    encrypted_sha1(&raw[0..16], &msg)
}

// ---------------------------------------------------------------------------
// Record Parsing, OTP Record & IdMS State
// ---------------------------------------------------------------------------

pub const SOFTWARE_RECORD_SIZE: usize = 560;
pub const AMD_RECORD_SIZE: usize = 432;
pub const ACCOUNT_RECORD_TAG: u32 = 0x30392033;
pub const ACCOUNT_ID_TAG: u32 = 0x34203837;
pub const MACHINE_ID_TAG: u32 = 0x20356520;
pub const KEY_DATA_TAG: u32 = 0x63332035;
pub const STREAM_DATA_TAG: u32 = 0x320A3030;
pub const ROUTING_TAG: u32 = 0x8F72B01C;
pub const PROVISIONING_SPIM_SIZE: usize = 347;
pub const PROVISIONING_PTM_SIZE: usize = 503;
pub const PROVISIONING_PTM_OVERHEAD: usize = 103;
pub const PROVISIONING_FOOTER: u32 = 0xED9281D8;

#[derive(Debug, Clone)]
pub struct OtpRecord {
    pub raw: Vec<u8>,
    pub mid: [u8; 60],
    pub otp: OtpGenerator,
}

impl OtpRecord {
    pub fn headers(&self, unix_sec: i64) -> AdiResult<(Vec<u8>, Vec<u8>)> {
        if !valid_otp_time(unix_sec) {
            return Err(AdiError::InvalidArgument("adi: invalid OTP time".to_string()));
        }
        let counter = (unix_sec as u32) / 30;
        Ok((self.mid.to_vec(), self.otp.generate(counter)?))
    }

    pub fn synchronize(
        &self,
        sim: &[u8],
        unix_sec: i64,
        padding13: [u8; 13],
    ) -> AdiResult<(Vec<u8>, Vec<u8>)> {
        let srm = self.otp.synchronize(sim, unix_sec, padding13)?;
        Ok((self.mid.to_vec(), srm))
    }
}

pub fn new_otp_record(
    raw: Vec<u8>,
    account_id: i64,
    mid: &[u8],
    key_data: &[u8],
    stream_data: &[u8],
) -> AdiResult<OtpRecord> {
    if mid.len() != 60 || stream_data.len() != 32 {
        return Err(AdiError::InvalidRecord(
            "adi: invalid or unsupported software record".to_string(),
        ));
    }
    let otp = if account_id == -1 && key_data.len() == 272 {
        new_amd_otp(key_data, stream_data)?
    } else if account_id == -2 && key_data.len() == 400 {
        new_idms_otp(key_data, stream_data)?
    } else {
        return Err(AdiError::InvalidRecord(
            "adi: invalid or unsupported software record".to_string(),
        ));
    };
    let mut mid_arr = [0u8; 60];
    mid_arr.copy_from_slice(mid);
    Ok(OtpRecord {
        raw,
        mid: mid_arr,
        otp,
    })
}

pub fn parse_otp_record(data: &[u8]) -> AdiResult<OtpRecord> {
    if data.len() != SOFTWARE_RECORD_SIZE && data.len() != AMD_RECORD_SIZE {
        return Err(AdiError::InvalidRecord(
            "adi: invalid or unsupported software record".to_string(),
        ));
    }
    let ver = read_u32_be(data, 0);
    let tag = read_u32_be(data, 4);
    let body_len = read_u32_be(data, 8) as usize;
    if ver != 1 || tag != ACCOUNT_RECORD_TAG || body_len != data.len() - 12 {
        return Err(AdiError::InvalidRecord(
            "adi: invalid or unsupported software record".to_string(),
        ));
    }

    let mut account_id: Option<i64> = None;
    let mut mid: Option<&[u8]> = None;
    let mut key_data: Option<&[u8]> = None;
    let mut stream_data: Option<&[u8]> = None;
    let mut seen = 0u8;
    let mut pos = 12usize;

    while pos < data.len() {
        if data.len() - pos < 8 {
            return Err(AdiError::InvalidRecord(
                "adi: invalid or unsupported software record".to_string(),
            ));
        }
        let ftag = read_u32_be(data, pos);
        let fsize = read_u32_be(data, pos + 4) as usize;
        pos += 8;
        if fsize > data.len() - pos {
            return Err(AdiError::InvalidRecord(
                "adi: invalid or unsupported software record".to_string(),
            ));
        }
        let field = &data[pos..pos + fsize];
        pos += fsize;

        let bit = if ftag == ACCOUNT_ID_TAG && fsize == 8 {
            account_id = Some(read_i64_be(field, 0));
            1u8
        } else if ftag == MACHINE_ID_TAG && fsize == 60 {
            mid = Some(field);
            2u8
        } else if ftag == KEY_DATA_TAG
            && ((data.len() == SOFTWARE_RECORD_SIZE && fsize == 400)
                || (data.len() == AMD_RECORD_SIZE && fsize == 272))
        {
            key_data = Some(field);
            4u8
        } else if ftag == STREAM_DATA_TAG && fsize == 32 {
            stream_data = Some(field);
            8u8
        } else if ftag == ROUTING_TAG && fsize == 8 {
            16u8
        } else {
            return Err(AdiError::InvalidRecord(
                "adi: invalid or unsupported software record".to_string(),
            ));
        };

        if (seen & bit) != 0 {
            return Err(AdiError::InvalidRecord(
                "adi: invalid or unsupported software record".to_string(),
            ));
        }
        seen |= bit;
    }

    if seen != 31 || (data.len() == AMD_RECORD_SIZE && account_id != Some(-1)) {
        return Err(AdiError::InvalidRecord(
            "adi: invalid or unsupported software record".to_string(),
        ));
    }
    let aid = account_id.ok_or_else(|| AdiError::InvalidRecord("missing accountId".to_string()))?;
    let m = mid.ok_or_else(|| AdiError::InvalidRecord("missing mid".to_string()))?;
    let kd = key_data.ok_or_else(|| AdiError::InvalidRecord("missing keyData".to_string()))?;
    let sd = stream_data.ok_or_else(|| AdiError::InvalidRecord("missing streamData".to_string()))?;
    new_otp_record(data.to_vec(), aid, m, kd, sd)
}

// ---------------------------------------------------------------------------
// Provisioning Protocol & IdMS Wrapper
// ---------------------------------------------------------------------------

pub fn derive_provisioning_context_key(encrypted: &[u8]) -> AdiResult<[u8; 16]> {
    if encrypted.len() != 240 {
        return Err(AdiError::InvalidArgument(
            "Encrypted provisioning context must be 240 bytes".to_string(),
        ));
    }
    let raw = must_asset("context.bin");
    let cipher = CbcCipher::new(&raw[0..16], &raw[16..32]);
    let mapping = MaskedKeyFormat::from_raw(&raw[32..144]);
    let dec = cipher.decrypt(encrypted)?;
    Ok(mapping.import_key(&dec[0..16], &dec[176..]))
}

pub fn encrypt_provisioning_context(
    key: &[u8],
    iv: &[u8],
    associated: &[u8],
    input: &[u8],
) -> AdiResult<Vec<u8>> {
    let raw = must_asset("context.bin");
    let salt = &raw[160..184];
    let ct = aes128_cbc_encrypt(key, iv, input)?;
    let mut hash_input = Vec::with_capacity(ct.len() + associated.len() + salt.len());
    hash_input.extend_from_slice(&ct);
    hash_input.extend_from_slice(associated);
    hash_input.extend_from_slice(salt);
    let digest = sha256(&hash_input);
    let mut out = ct;
    out.extend_from_slice(&digest);
    Ok(out)
}

pub fn decrypt_provisioning_context(
    key: &[u8],
    iv: &[u8],
    transport_key: &[u8],
    input: &[u8],
) -> AdiResult<Vec<u8>> {
    let raw = must_asset("context.bin");
    let import_key = &raw[144..160];
    let payload_key = aes128_ecb_encrypt(key, transport_key)?;
    let payload_key = aes128_ecb_encrypt(import_key, &payload_key)?;
    aes128_cbc_decrypt(&payload_key, iv, input)
}

pub fn provisioning_checksum_matches(message: &[u8], expected: &[u8]) -> AdiResult<bool> {
    let sum = sync_checksum(message)?;
    Ok(&sum[..] == expected)
}

#[derive(Debug, Clone)]
pub struct ProvisioningSession {
    pub environment_id: i64,
    pub unix_second: i64,
    pub context_key: [u8; 16],
    pub nonce: [u8; 32],
    pub mid: [u8; 60],
    pub stream: [u8; 32],
    pub valid: bool,
}

impl ProvisioningSession {
    pub fn encode_record(&self, key_data: &[u8]) -> Vec<u8> {
        let account_id = self.environment_id.to_be_bytes();
        let routing = [0u8; 8];
        let mut body = Vec::new();
        let fields: [(u32, &[u8]); 5] = [
            (ACCOUNT_ID_TAG, &account_id),
            (MACHINE_ID_TAG, &self.mid),
            (KEY_DATA_TAG, key_data),
            (STREAM_DATA_TAG, &self.stream),
            (ROUTING_TAG, &routing),
        ];
        for &(tag, data) in &fields {
            append_u32_be(&mut body, tag);
            append_u32_be(&mut body, data.len() as u32);
            body.extend_from_slice(data);
        }
        let mut record = Vec::with_capacity(12 + body.len());
        append_u32_be(&mut record, 1);
        append_u32_be(&mut record, ACCOUNT_RECORD_TAG);
        append_u32_be(&mut record, body.len() as u32);
        record.extend_from_slice(&body);
        record
    }
}

fn validate_provisioning_start(spim: &[u8], host_uuid: &[u8], unix_sec: i64) -> AdiResult<()> {
    if host_uuid.len() != 16 || host_uuid.iter().all(|&b| b == 0) || !valid_otp_time(unix_sec) {
        return Err(AdiError::InvalidProvisioning(
            "adi: provisioning failed: invalid installation UUID or time".to_string(),
        ));
    }
    if spim.len() != PROVISIONING_SPIM_SIZE {
        return Err(AdiError::InvalidProvisioning(format!(
            "adi: provisioning failed: SPIM length {}",
            spim.len()
        )));
    }
    if read_u32_be(spim, 0) != 4
        || read_u32_be(spim, 4) != 240
        || read_u32_be(spim, 264) != 52
        || read_u32_be(spim, 320) != PROVISIONING_FOOTER
        || !provisioning_checksum_matches(&spim[4..324], &spim[324..344])?
    {
        return Err(AdiError::InvalidProvisioning(
            "adi: provisioning failed: invalid SPIM".to_string(),
        ));
    }
    Ok(())
}

fn encode_provisioning_plain(session: &ProvisioningSession, padding12: &[u8]) -> [u8; 160] {
    let mut plain = [0u8; 160];
    write_u32_be(&mut plain, 0, 32);
    plain[4..36].copy_from_slice(&session.stream);
    write_u32_be(&mut plain, 36, 32);
    plain[40..72].copy_from_slice(&session.nonce);
    plain[72..132].copy_from_slice(&session.mid);
    write_u64_be(&mut plain, 132, session.environment_id as u64);
    write_u32_be(&mut plain, 140, session.unix_second as u32);
    write_u32_be(&mut plain, 144, 1);
    plain[148..160].copy_from_slice(&padding12[0..12]);
    plain
}

fn pack_provisioning_cpim(version: u32, spim: &[u8], iv: &[u8], payload: &[u8]) -> Vec<u8> {
    let plain_size = payload.len() - 32;
    let mut cpim = vec![0u8; plain_size + 116];
    write_u32_be(&mut cpim, 0, version);
    cpim[4..20].copy_from_slice(&iv[0..16]);
    write_u32_be(&mut cpim, 20, plain_size as u32);
    cpim[24..24 + payload.len()].copy_from_slice(payload);
    write_u32_be(&mut cpim, 56 + plain_size, 52);
    cpim[60 + plain_size..60 + plain_size + 56].copy_from_slice(&spim[268..324]);
    cpim
}

pub fn execute_provisioning_start(
    environment_id: i64,
    spim: &[u8],
    host_uuid: &[u8],
    unix_sec: i64,
    fill_fn: &dyn Fn(usize) -> Vec<u8>,
) -> AdiResult<(Vec<u8>, ProvisioningSession)> {
    validate_provisioning_start(spim, host_uuid, unix_sec)?;
    let context_key = derive_provisioning_context_key(&spim[8..248])?;
    let stream_vec = encrypt_provisioning_stream(&fill_fn(32))?;
    let mut stream = [0u8; 32];
    stream.copy_from_slice(&stream_vec);
    let nonce_vec = fill_fn(32);
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&nonce_vec);
    let mid_base = provisioning_machine_id(host_uuid)?;
    let mut mid = [0u8; 60];
    mid[0..20].copy_from_slice(&mid_base);
    mid[20..40].copy_from_slice(&fill_fn(20));
    mid[40..60].copy_from_slice(&fill_fn(20));
    let padding = fill_fn(12);

    let session = ProvisioningSession {
        environment_id,
        unix_second: unix_sec,
        context_key,
        nonce,
        mid,
        stream,
        valid: true,
    };
    let plain = encode_provisioning_plain(&session, &padding);
    let iv = fill_fn(16);
    let nonce_key = must_asset("provisioning-nonce.aes128.key");
    let associated = aes128_ecb_decrypt(&nonce_key, &spim[248..264])?;
    let (plain_size, version) = if environment_id == -1 {
        (144usize, 4u32)
    } else {
        (plain.len(), 5u32)
    };
    let encrypted =
        encrypt_provisioning_context(&context_key, &iv, &associated, &plain[0..plain_size])?;
    let cpim = pack_provisioning_cpim(version, spim, &iv, &encrypted);
    Ok((cpim, session))
}

pub fn decode_provisioning_end(
    session: &ProvisioningSession,
    ptm: &[u8],
    transport_key: &[u8],
) -> AdiResult<Vec<u8>> {
    if transport_key.len() != 16 {
        return Err(AdiError::InvalidProvisioning(
            "adi: invalid provisioning transport key".to_string(),
        ));
    }
    if ptm.len() != PROVISIONING_PTM_SIZE && !(session.environment_id == -1 && ptm.len() == 375) {
        return Err(AdiError::InvalidProvisioning(format!(
            "adi: provisioning failed: PTM length {}",
            ptm.len()
        )));
    }
    let key_size = ptm.len() - PROVISIONING_PTM_OVERHEAD;
    let cipher_size = key_size + 48;
    if !session.valid
        || read_u32_be(ptm, 0) != 4
        || read_u32_be(ptm, 20) != cipher_size as u32
        || read_u32_be(ptm, 24 + cipher_size) != PROVISIONING_FOOTER
        || !provisioning_checksum_matches(
            &ptm[4..28 + cipher_size],
            &ptm[28 + cipher_size..48 + cipher_size],
        )?
    {
        return Err(AdiError::InvalidProvisioning(
            "adi: provisioning failed: invalid PTM".to_string(),
        ));
    }
    let plain = decrypt_provisioning_context(
        &session.context_key,
        &ptm[4..20],
        transport_key,
        &ptm[24..24 + cipher_size],
    )?;
    if read_u32_be(&plain, 0) != key_size as u32
        || read_u32_be(&plain, 4 + key_size) != 32
        || &plain[8 + key_size..40 + key_size] != &session.nonce[..]
    {
        return Err(AdiError::InvalidProvisioning(
            "adi: provisioning failed: invalid PTM payload".to_string(),
        ));
    }
    let server_time = read_u32_be(&plain, 40 + key_size) as i64;
    if server_time < session.unix_second - 90 || server_time > session.unix_second + 90 {
        return Err(AdiError::InvalidProvisioning(
            "adi: provisioning failed: PTM time outside allowed window".to_string(),
        ));
    }
    Ok(plain)
}

#[derive(Debug, Clone)]
pub struct Idms {
    record: OtpRecord,
}

impl Idms {
    pub fn parse(data: &[u8]) -> AdiResult<Self> {
        if data.len() != 4 + SOFTWARE_RECORD_SIZE || &data[0..4] != b"IDM1" {
            return Err(AdiError::InvalidRecord("adi: invalid IdMS state".to_string()));
        }
        let record = parse_otp_record(&data[4..])?;
        if record.otp.header != 5 {
            return Err(AdiError::InvalidRecord("adi: invalid IdMS record".to_string()));
        }
        Ok(Self { record })
    }

    pub fn marshal_binary(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.record.raw.len());
        out.extend_from_slice(b"IDM1");
        out.extend_from_slice(&self.record.raw);
        out
    }

    pub fn headers(&self, unix_sec: i64) -> AdiResult<(Vec<u8>, Vec<u8>)> {
        self.record.headers(unix_sec)
    }

    pub fn synchronize(
        &self,
        sim: &[u8],
        unix_sec: i64,
        padding13: [u8; 13],
    ) -> AdiResult<(Vec<u8>, Vec<u8>)> {
        self.record.synchronize(sim, unix_sec, padding13)
    }
}

pub struct IdmsProvisioning {
    cpim: Option<Vec<u8>>,
    session: Option<ProvisioningSession>,
}

impl IdmsProvisioning {
    pub fn client_data(&self) -> Vec<u8> {
        self.cpim.clone().unwrap_or_default()
    }

    pub fn abort(&mut self) {
        self.cpim = None;
        self.session = None;
    }

    pub fn finish(&mut self, ptm: &[u8], transport_key: &[u8]) -> AdiResult<Idms> {
        let active = match self.session.take() {
            Some(s) if s.valid => s,
            _ => return Err(AdiError::ProvisioningClosed),
        };
        self.cpim = None;
        let plain = decode_provisioning_end(&active, ptm, transport_key)?;
        let key_size = ptm.len() - PROVISIONING_PTM_OVERHEAD;
        let key_data = &plain[4..4 + key_size];
        let raw = active.encode_record(key_data);
        let record = new_otp_record(
            raw,
            active.environment_id,
            &active.mid,
            key_data,
            &active.stream,
        )?;
        Ok(Idms { record })
    }
}

pub fn begin_idms(
    host_uuid: &[u8],
    spim: &[u8],
    unix_sec: i64,
    fill_fn: &dyn Fn(usize) -> Vec<u8>,
) -> AdiResult<IdmsProvisioning> {
    let (cpim, session) = execute_provisioning_start(-2, spim, host_uuid, unix_sec, fill_fn)?;
    Ok(IdmsProvisioning {
        cpim: Some(cpim),
        session: Some(session),
    })
}

// ---------------------------------------------------------------------------
// Unit tests (compile & run directly via `rustc --test adi_core.rs`)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    #[test]
    #[ignore = "requires the 8 IdMS assets in ANISETTE_ASSETS_DIR"]
    fn idms_assets_load_and_verify_all_8() {
        let aes = load_asset("aes128.bin").unwrap();
        assert_eq!(aes.len(), 266);
        assert!(load_asset("amd-key.bin").is_err());
        assert!(load_asset("amd-digest.bin").is_err());
        let mut total = 0;
        for &(name, len, sha) in PINNED_IDMS_ASSETS {
            let bytes = load_asset(name).unwrap();
            assert_eq!(bytes.len(), len, "asset {} length mismatch", name);
            assert_eq!(hex_encode(&sha256(&bytes)), sha, "asset {} sha256 mismatch", name);
            total += bytes.len();
        }
        assert_eq!(total, 1616);
    }

    #[test]
    fn sha1_and_sha256_known_vectors() {
        assert_eq!(
            hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn aes128_fips197_ecb_and_cbc() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        ];
        let ct = aes128_ecb_encrypt(&key, &pt).unwrap();
        assert_eq!(hex_encode(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
        assert_eq!(aes128_ecb_decrypt(&key, &ct).unwrap(), pt);

        let iv: Vec<u8> = (1u8..=16).collect();
        let mut two_blocks = pt.to_vec();
        two_blocks.extend_from_slice(&pt);
        let cbc_ct = aes128_cbc_encrypt(&key, &iv, &two_blocks).unwrap();
        let cbc_pt = aes128_cbc_decrypt(&key, &iv, &cbc_ct).unwrap();
        assert_eq!(cbc_pt, two_blocks);
    }

    #[test]
    fn cryptoutil_helpers_match_swift_selftest() {
        assert_eq!(aes_sub_byte(0x00), 0x63);
        assert_eq!(select_bits(0xF0, 0xAA, 0x55), 0xA5);
        assert_eq!(majority_bits(0x0F, 0x33, 0x55), 0x17);
        assert_eq!(rotate_nonzero(0x81, 0), 0x00);
        assert_eq!(rotate_nonzero(0x81, 1), 0x03);
        let key: Vec<u8> = (0u8..16).collect();
        let t = aes_tables();
        let rks = expand_aes128_key(&key, &t);
        assert_eq!(reverse_aes128_key(&rks[1], 1).unwrap(), key);
        assert_eq!(reverse_aes128_key(&rks[10], 10).unwrap(), key);
    }

    #[test]
    #[ignore = "requires the 8 IdMS assets in ANISETTE_ASSETS_DIR"]
    fn digests_and_machine_id_deterministic() {
        let uuid: Vec<u8> = (1u8..=16).collect();
        let mid1 = provisioning_machine_id(&uuid).unwrap();
        let mid2 = provisioning_machine_id(&uuid).unwrap();
        assert_eq!(mid1.len(), 20);
        assert_eq!(mid1, mid2);
        assert_eq!(idms_digest(&uuid).len(), 32);
    }

    #[test]
    fn base64_roundtrip() {
        for len in [0usize, 1, 2, 3, 16, 60, 266] {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let enc = base64_encode(&data);
            assert_eq!(base64_decode(&enc).unwrap(), data);
        }
    }

    #[test]
    #[ignore = "requires the 8 IdMS assets in ANISETTE_ASSETS_DIR"]
    fn full_idms_provisioning_headers_sync_roundtrip() {
        let uuid: Vec<u8> = (1u8..=16).collect();
        let t0 = 1_700_000_000i64;
        let transport_key = [0x42u8; 16];

        // Build a syntactically valid 347-byte SPIM
        let mut spim = vec![0u8; PROVISIONING_SPIM_SIZE];
        write_u32_be(&mut spim, 0, 4);
        write_u32_be(&mut spim, 4, 240);
        for i in 0..240 {
            spim[8 + i] = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        for i in 0..16 {
            spim[248 + i] = (i as u8).wrapping_add(0xA0);
        }
        write_u32_be(&mut spim, 264, 52);
        for i in 0..52 {
            spim[268 + i] = (i as u8).wrapping_add(0x30);
        }
        write_u32_be(&mut spim, 320, PROVISIONING_FOOTER);
        let spim_sum = sync_checksum(&spim[4..324]).unwrap();
        spim[324..344].copy_from_slice(&spim_sum);

        let fill = |n: usize| -> Vec<u8> { (0..n).map(|i| (i as u8).wrapping_add(11)).collect() };
        let mut prov = begin_idms(&uuid, &spim, t0, &fill).unwrap();
        let cpim = prov.client_data();
        assert_eq!(cpim.len(), 160 + 116);
        assert_eq!(read_u32_be(&cpim, 0), 5);

        // Build matching synthetic 503-byte PTM using the same derived context key
        let ctx_key = derive_provisioning_context_key(&spim[8..248]).unwrap();
        let ctx_raw = must_asset("context.bin");
        let import_key = &ctx_raw[144..160];
        let payload_key = aes128_ecb_encrypt(import_key, &aes128_ecb_encrypt(&ctx_key, &transport_key).unwrap()).unwrap();

        let key_data: Vec<u8> = (0..400).map(|i| (i * 19 + 5) as u8).collect();
        let nonce = fill(32);
        let mut plain = vec![0u8; 448]; // 400 + 48
        write_u32_be(&mut plain, 0, 400);
        plain[4..404].copy_from_slice(&key_data);
        write_u32_be(&mut plain, 404, 32);
        plain[408..440].copy_from_slice(&nonce);
        write_u32_be(&mut plain, 440, t0 as u32);
        let ptm_iv = [0x55u8; 16];
        let ptm_ct = aes128_cbc_encrypt(&payload_key, &ptm_iv, &plain).unwrap();

        let mut ptm = vec![0u8; PROVISIONING_PTM_SIZE];
        write_u32_be(&mut ptm, 0, 4);
        ptm[4..20].copy_from_slice(&ptm_iv);
        write_u32_be(&mut ptm, 20, ptm_ct.len() as u32);
        ptm[24..24 + ptm_ct.len()].copy_from_slice(&ptm_ct);
        write_u32_be(&mut ptm, 24 + ptm_ct.len(), PROVISIONING_FOOTER);
        let ptm_sum = sync_checksum(&ptm[4..28 + ptm_ct.len()]).unwrap();
        ptm[28 + ptm_ct.len()..48 + ptm_ct.len()].copy_from_slice(&ptm_sum);

        let idms = prov.finish(&ptm, &transport_key).unwrap();
        let state = idms.marshal_binary();
        assert_eq!(state.len(), 4 + SOFTWARE_RECORD_SIZE);
        assert_eq!(&state[0..4], b"IDM1");

        // Second finish must fail closed
        assert_eq!(prov.finish(&ptm, &transport_key).unwrap_err(), AdiError::ProvisioningClosed);

        let reparsed = Idms::parse(&state).unwrap();
        let (mid, otp) = reparsed.headers(t0).unwrap();
        assert_eq!(mid.len(), 60);
        assert_eq!(otp.len(), 28);
        assert_eq!(read_u32_be(&otp, 0), 5);
        assert_eq!(read_u32_be(&otp, 4), 16);

        // Sync round-trip
        let mut sim = vec![0u8; 32];
        write_u32_be(&mut sim, 0, 4);
        write_u32_be(&mut sim, 8, (t0 as u32) / 30);
        let (sync_mid, srm) = reparsed.synchronize(&sim, t0, [0x77u8; 13]).unwrap();
        assert_eq!(sync_mid, mid);
        assert_eq!(srm.len(), 121);
        assert_eq!(read_u32_be(&srm, 0), 5);
    }
}

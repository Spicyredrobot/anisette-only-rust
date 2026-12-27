//! Offline known-answer tests that require no network access and no IdMS assets.
//!
//! Run with:
//!   cargo test
//!
//! To also run the asset-dependent provisioning, OTP, and sync tests:
//!   ANISETTE_ASSETS_DIR=/path/to/idms-assets cargo test -- --ignored

use anisette_only::adi_core;

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[test]
fn sha1_and_sha256_fips180_vectors() {
    assert_eq!(
        hex_encode(&adi_core::sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex_encode(&adi_core::sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn aes128_fips197_ecb_and_cbc_vectors() {
    let key: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    ];
    let pt: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    ];
    let ct = adi_core::aes128_ecb_encrypt(&key, &pt).unwrap();
    assert_eq!(hex_encode(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
    assert_eq!(adi_core::aes128_ecb_decrypt(&key, &ct).unwrap(), pt);

    let iv: Vec<u8> = (1u8..=16).collect();
    let mut two_blocks = pt.to_vec();
    two_blocks.extend_from_slice(&pt);
    let cbc_ct = adi_core::aes128_cbc_encrypt(&key, &iv, &two_blocks).unwrap();
    let cbc_pt = adi_core::aes128_cbc_decrypt(&key, &iv, &cbc_ct).unwrap();
    assert_eq!(cbc_pt, two_blocks);
}

#[test]
fn base64_roundtrip_multiple_lengths() {
    for len in [0usize, 1, 2, 3, 16, 60, 266] {
        let data: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
        let enc = adi_core::base64_encode(&data);
        assert_eq!(adi_core::base64_decode(&enc).unwrap(), data);
    }
}

#[test]
fn public_aes_table_inline_and_amd_assets_rejected() {
    let aes = adi_core::load_asset("aes128.bin").unwrap();
    assert_eq!(aes.len(), 266);
    assert!(adi_core::load_asset("amd-key.bin").is_err());
    assert!(adi_core::load_asset("amd-digest.bin").is_err());
}

#[test]
fn pinned_idms_manifest_totals_1616_bytes() {
    assert_eq!(adi_core::PINNED_IDMS_ASSETS.len(), 8);
    let total: usize = adi_core::PINNED_IDMS_ASSETS.iter().map(|&(_, len, _)| len).sum();
    assert_eq!(total, 1616);
}

#[test]
fn fallback_fork_mirrors_are_unique_https_and_pinned() {
    assert_eq!(adi_core::FALLBACK_ASSET_BASE_URLS.len(), 10);
    let mut seen = std::collections::HashSet::new();
    for &url in adi_core::FALLBACK_ASSET_BASE_URLS {
        assert!(url.starts_with("https://raw.githubusercontent.com/"));
        assert!(url.contains("/ebcabfa/"));
        assert!(seen.insert(url), "duplicate fallback URL: {}", url);
    }
}

#[test]
fn archive_org_fallbacks_use_raw_id_snapshots() {
    assert_eq!(adi_core::ARCHIVE_ORG_FALLBACK_URLS.len(), 8);
    for &(name, _, _) in adi_core::PINNED_IDMS_ASSETS {
        assert!(
            adi_core::ARCHIVE_ORG_FALLBACK_URLS.iter().any(|&(n, _)| n == name),
            "missing archive.org fallback for {}",
            name
        );
    }
    for &(name, url) in adi_core::ARCHIVE_ORG_FALLBACK_URLS {
        assert!(url.starts_with("https://web.archive.org/web/"), "bad prefix for {}", name);
        assert!(url.contains("id_/https://"), "missing raw id_ modifier for {}", name);
        assert!(url.ends_with(name), "url does not end with asset name {}", name);
        assert!(!url.contains(' '), "unexpected space in url for {}", name);
    }
}

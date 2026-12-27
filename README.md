# anisette-only (Rust, `rustls`, Pinned Runtime Assets)

Standalone Rust implementation of CoreADI/IdMS Anisette header generation, one-time provisioning, and state synchronization. It is intentionally standalone for review and line-by-line inspection.

- **In-process TLS (`rustls`)**: Uses `ureq 2.12` + `rustls 0.23` (`ring`) + `webpki-roots 0.26` with zero `curl` subprocesses.
- **Zero bundled IdMS/AMD binary assets**: Only the public FIPS-197 AES-128 S-box/Rcon lookup table (`aes128.bin`, 266 bytes) is inline.
- **One-time provisioning**: Provision once, persist `anisette_state.json`, and generate headers strictly offline thereafter.

## Files Downloaded at Runtime (and Where They Come From)

Downloading files at runtime does **not** settle the underlying licensing question by itself; that remains for upstream project maintainers to decide. This section documents every external file the code fetches so reviewers can evaluate provenance directly.

### 1. Downloaded directly from Apple

| File | URL | When & Why | Local Cache |
| --- | --- | --- | --- |
| `AppleIncRootCertificate.cer` (DER) | `https://www.apple.com/appleca/AppleIncRootCertificate.cer` | Fetched automatically via `rustls` only if `gsa.apple.com` returns an issuer/certificate TLS error and no `--cafile` is passed. Used solely as a server-side Root CA to verify Apple's TLS chain (not a client certificate). | `apple_inc_root.cer` next to `--state` |

### 2. Downloaded from GitHub (pinned commit, **not** directly from Apple)

The 8 binary IdMS asset files below (1,616 bytes total) are fetched individually over HTTPS via `rustls` from pinned commit `ebcabfa` of [`hyperion-cs/appleseum`](https://github.com/hyperion-cs/appleseum) (Apache-2.0):

```text
https://raw.githubusercontent.com/hyperion-cs/appleseum/ebcabfa/applekit/internal/adi/assets/<name>
```

Each file is verified against its exact byte length and SHA-256 digest on **both** download and cache read, then written atomically with `chmod 0600` to `--assets-dir`, `$ANISETTE_ASSETS_DIR`, or `~/.cache/anisette-assets/ebcabfa/`. The base URL can be overridden via `--assets-url` or `$ANISETTE_ASSETS_BASE_URL`.

| File | Bytes | SHA-256 | Used For |
| --- | ---: | --- | --- |
| `material-key.bin` | 568 | `f902567c4d3ec00173ee6494f27ef9f9c5e7ef8be9bc84470f47ab2884f3f960` | Offline header generation |
| `stream-ciphers.bin` | 64 | `c0417b06850092de9731e9260b1cf755a9c8415c13834da8231c78c384e573c8` | Offline header generation |
| `counter-moduli.bin` | 16 | `93074c12a094b76884ed5b4d9049c930d25de922409901fa3b2cc5838affbaa6` | Offline header generation |
| `idms-digest.bin` | 288 | `f9803def061243dc403245a96989e5432ce36dd84e7097c7b0a1bf8fd094cd9c` | Offline header generation |
| `provisioning-identity.bin` | 464 | `a6823ecfd4149ff5eb5f60e9a6c8a17dee2b7d126e951e25076c5470bdc916e2` | One-time provisioning |
| `provisioning-nonce.aes128.key` | 16 | `2d246c31536ccc7f00412bd8542760c622c1672555d5e324f813e7631678efc6` | One-time provisioning |
| `context.bin` | 184 | `5d3672d536726d30f0684302515599d6431cc6fed11ab6feaee3ec4cf4b956c8` | One-time provisioning |
| `sync-checksum.aes128.key` | 16 | `da95e2b0f96d5ad927bd111a5016ece7193650f045dd8deeda2ea5762c9bdb86` | Provisioning & HTTP `434` sync |

The 2 legacy AMD assets (`amd-key.bin`, `amd-digest.bin`) are intentionally excluded and rejected by `load_asset()`.

### 3. Inline in source

- `aes128.bin` (266 bytes): public FIPS-197 AES-128 S-box/Rcon lookup table.

## Where the Identity Is Stored

Provisioned device identity and ADI state are persisted in a single JSON file specified by `--state` (default: `anisette_state.json` in the current working directory), written with `chmod 0600` on Unix:

```json
{
  "hostUuid": "<UUIDv4>",
  "deviceId": "<UUIDv4>",
  "localUser": "<64-char hex X-Apple-I-MD-LU>",
  "routing": "<X-Apple-I-MD-RINFO, updated live from Apple>",
  "clientInfo": "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
  "locale": "en_US",
  "timeZone": "UTC",
  "idmsState": "<base64 opaque ADI state or null before first provision>"
}
```

- When `idmsState` is `null` or missing, the CLI provisions once against `https://gsa.apple.com/grandslam/GsService2/lookup` and writes `idmsState` and the server-returned `routing` value back to disk.
- On every subsequent run, `idmsState` is loaded locally and headers are generated strictly offline without contacting Apple.
- `anisette_state.json` and `apple_inc_root.cer` are listed in `.gitignore` so they are never committed.

## What Happens on HTTP `434` (Resynchronization)

- **During provisioning/lookup (`rustls_gsa_once`)**: On HTTP `434`, the CLI reads the `X-Apple-MD-DATA` response header and returns an explicit error instead of silently re-provisioning:
  `HTTP 434 sync required; re-run with --sync <X-Apple-MD-DATA>`
- **Manual sync mode (`--sync <BASE64_SIM>`)**: Decodes the SIM bytes, generates 13 random non-zero padding bytes, calls `adi_core::Idms::synchronize(&sim_bytes, unix_sec, pad)`, and outputs the JSON headers with **`"srm"`** in place of `"X-Apple-I-MD"` (plus `"X-Apple-I-MD-M"`).
- **Integration gap to note**: Because this repo is standalone, it does **not** yet hook into an external GrandSlam sign-in loop. When integrated, the auth layer must catch HTTP `434` / `-22421`, extract `X-Apple-MD-DATA`, call `Idms::synchronize()`, submit the returned `srm` to complete resync, and retry the request without discarding the identity or re-provisioning.

## Build & Run

```sh
cargo build --release --example adi_live_test
./target/release/examples/adi_live_test --state anisette_state.json
```

### CLI Options

- `--state PATH` — Identity/state JSON path (default: `anisette_state.json`).
- `--sync BASE64_SIM` — Compute `srm` sync output from `X-Apple-MD-DATA`.
- `--assets-dir DIR` — Override local asset cache directory (env: `ANISETTE_ASSETS_DIR`).
- `--assets-url BASE_URL` — Override pinned raw asset base URL (env: `ANISETTE_ASSETS_BASE_URL`).
- `--cafile PATH` — Load an additional DER or PEM root certificate into the `rustls` root store.
- `--force-reprovision` — Re-provision even if `idmsState` is already present.

## Current Status & Caveats

- Compiled cleanly on Linux x86_64 (`cargo build --release --example adi_live_test`, 4 minor deprecation/unused warnings on `rustls 0.23.49`).
- Verified with a live one-time provision against `gsa.apple.com` (auto-fetched `apple_inc_root.cer`, saved `anisette_state.json` `chmod 0600`, returned valid `X-Apple-I-MD-M`, `X-Apple-I-MD`, and live `X-Apple-I-MD-RINFO`).
- Real-device integration testing and GrandSlam `434` loop wiring are still pending.
- Cross-compiling `v5` for 32-bit iSH (`i586-unknown-linux-musl`) requires `cargo-zigbuild` or `i586-linux-musl-gcc` to build `ring`'s C/assembly code.

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

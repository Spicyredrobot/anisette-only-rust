#!/usr/bin/env bash
set -u

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/anisette-target}"
RESULTS=()

record() {
  local name="$1" status="$2"
  RESULTS+=("$(printf '%-40s %s' "$name" "$status")")
}

run_step() {
  local name="$1"; shift
  echo ""
  echo "=== $name ==="
  if "$@"; then
    record "$name" "PASS"
  else
    record "$name" "FAIL"
  fi
}

echo "PWD: $(pwd)"
[ -f Cargo.toml ] || { echo "Run this inside your anisette-only folder."; exit 1; }
df -h ~ /tmp | sed 's/^/  /'
rustc --version
cargo --version

# 1. Host check + offline tests + release build
run_step "cargo check --all-targets" cargo check --all-targets
run_step "cargo test --all-targets (offline)" cargo test --all-targets
run_step "cargo build --release (x86_64)" cargo build --release --example adi_live_test
run_step "binary --help smoke test" "$CARGO_TARGET_DIR/release/examples/adi_live_test" --help

# 2. Asset-dependent ignored tests (only if cache exists)
ASSETS_DIR="${ANISETTE_ASSETS_DIR:-$HOME/.cache/anisette-assets/ebcabfa}"
if [ -d "$ASSETS_DIR" ]; then
  run_step "cargo test -- --ignored (cached assets)" env ANISETTE_ASSETS_DIR="$ASSETS_DIR" cargo test -- --ignored
else
  echo ""
  echo "=== cargo test -- --ignored ==="
  echo "SKIP: $ASSETS_DIR not found"
  record "cargo test -- --ignored" "SKIP (no cache)"
fi

# 3. Check primary + 10 fallback forks for commit ebcabfa
echo ""
echo "=== Mirror availability check (material-key.bin @ ebcabfa) ==="
MIRRORS=(
  "hyperion-cs/appleseum"
  "2Grey/appleseum"
  "artemvkmoroz-ux/appleseumfork"
  "kkkseee/appleseum"
  "m0d16l14n1/appleseum"
  "meancrazy/appleseum"
  "mkukarin01/appleseum"
  "Neymean/applesoul"
  "pegakmop/appleseum"
  "umpu/appleseum"
  "zakirzianov/appleseum"
)
OK_MIRRORS=0
for repo in "${MIRRORS[@]}"; do
  url="https://raw.githubusercontent.com/${repo}/ebcabfa/applekit/internal/adi/assets/material-key.bin"
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$url")"
  printf "  %-36s HTTP %s\n" "$repo" "$code"
  [ "$code" = "200" ] && OK_MIRRORS=$((OK_MIRRORS + 1))
done
if [ "$OK_MIRRORS" -gt 0 ]; then
  record "mirror check ($OK_MIRRORS/${#MIRRORS[@]} HTTP 200)" "PASS"
else
  record "mirror check (0/${#MIRRORS[@]} HTTP 200)" "FAIL"
fi


# 3b. Check Wayback Machine raw snapshot for material-key.bin
echo ""
echo "=== Wayback Machine snapshot check (material-key.bin) ==="
wb_url="https://web.archive.org/web/20261227055808id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/material-key.bin"
wb_code="$(curl -sL -o /dev/null -w '%{http_code}' --max-time 15 "$wb_url")"
printf "  %-36s HTTP %s\n" "web.archive.org (material-key.bin)" "$wb_code"
if [ "$wb_code" = "200" ]; then
  record "archive.org raw snapshot check" "PASS"
else
  record "archive.org raw snapshot check (HTTP $wb_code)" "FAIL"
fi

# 4. Optional iSH 32-bit musl cross-compile (via cargo-zigbuild)
echo ""
echo "=== i586-unknown-linux-musl cross-build ==="
if command -v cargo-zigbuild >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -q '^i586-unknown-linux-musl$'; then
  if cargo zigbuild --release --target i586-unknown-linux-musl --example adi_live_test; then
    file "$CARGO_TARGET_DIR/i586-unknown-linux-musl/release/examples/adi_live_test"
    record "i586-unknown-linux-musl (zigbuild)" "PASS"
  else
    record "i586-unknown-linux-musl (zigbuild)" "FAIL"
  fi
else
  echo "SKIP: install with: rustup target add i586-unknown-linux-musl && pip3 install --user ziglang && cargo install --locked cargo-zigbuild"
  record "i586-unknown-linux-musl (zigbuild)" "SKIP (missing tool)"
fi

# 5. Summary

echo ""
echo "=== a-Shell mini WASI (wasm32-wasip1) check ==="
if rustup target list --installed 2>/dev/null | grep -q '^wasm32-wasip1$'; then
  if cargo build --release --target wasm32-wasip1 --example adi_wasm; then
    echo "wasm32-wasip1 (adi_wasm.wasm): PASS"
  else
    echo "wasm32-wasip1 (adi_wasm.wasm): FAIL"
    FAIL=1
  fi
else
  echo "SKIP: install with: rustup target add wasm32-wasip1"
fi

echo ""
echo "=== a-Shell mini Python setup script syntax check ==="
if command -v python3 >/dev/null 2>&1; then
  if python3 -m py_compile ashell/setup_ashell.py; then
    echo "ashell/setup_ashell.py py_compile: PASS"
  else
    echo "ashell/setup_ashell.py py_compile: FAIL"
    FAIL=1
  fi
else
  echo "SKIP: python3 not found"
fi

echo ""
echo "=== SUMMARY ==="
for line in "${RESULTS[@]}"; do
  echo "  $line"
done
echo ""
echo "Note: iOS arm64 (aarch64-apple-ios) requires macOS + Xcode SDK to compile ring."
echo "Note: Build artifacts are in $CARGO_TARGET_DIR"

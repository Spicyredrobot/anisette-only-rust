#!/usr/bin/env python3
"""Standalone Anisette-only CLI for a-Shell mini / Python 3 (zero external deps).

Usage:
  python3 anisette_only.py --self-test
  python3 anisette_only.py --state anisette_state.json
  python3 anisette_only.py --state anisette_state.json --sync <BASE64_SIM>
  python3 anisette_only.py --state anisette_state.json --cafile /path/to/cacert.pem
"""

import argparse
import base64
import datetime as _dt
import hashlib
import json
import os
import plistlib
import secrets
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request
import uuid

CLIENT_INFO = "<MacBookPro18,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
USER_AGENT = "AuthKit/1 (Macintosh; OS X 26.6) (com.apple.akd/1.0)"
LOOKUP_URL = "https://gsa.apple.com/grandslam/GsService2/lookup"

SOFTWARE_RECORD_SIZE = 560
AMD_RECORD_SIZE = 432
ACCOUNT_RECORD_TAG = 0x30392033
ACCOUNT_ID_TAG = 0x34203837
MACHINE_ID_TAG = 0x20356520
KEY_DATA_TAG = 0x63332035
STREAM_DATA_TAG = 0x320A3030
ROUTING_TAG = 0x8F72B01C
PROVISIONING_SPIM_SIZE = 347
PROVISIONING_PTM_SIZE = 503
PROVISIONING_PTM_OVERHEAD = 103
PROVISIONING_FOOTER = 0xED9281D8

_AES128_B64 = "Y3x3e/Jrb8UwAWcr/terdsqCyX36WUfwrdSir5ykcsC3/ZMmNj/3zDSl5fFx2DEVBMcjwxiWBZoHEoDi6yeydQmDLBobblqgUjvWsynjL4RT0QDtIPyxW2rLvjlKTFjP0O+q+0NNM4VF+QJ/UDyfqFGjQI+SnTj1vLbaIRD/89LNDBPsX5dEF8Snfj1kXRlzYIFP3CIqkIhG7rgU3l4L2+AyOgpJBiRcwtOsYpGV5HnnyDdtjdVOqWxW9Opleq4IunglLhymtMbo3XQfS72LinA+tWZIA/YOYTVXuYbBHZ7h+JgRadmOlJseh+nOVSjfjKGJDb/mQmhBmS0PsFS7FgECBAgQIECAGzY="

ASSETS_PINNED_COMMIT = "ebcabfa"
DEFAULT_ASSETS_BASE_URL = (
    "https://raw.githubusercontent.com/hyperion-cs/appleseum/"
    + ASSETS_PINNED_COMMIT
    + "/applekit/internal/adi/assets"
)
FALLBACK_ASSET_BASE_URLS = [
    f"https://raw.githubusercontent.com/{repo}/{ASSETS_PINNED_COMMIT}/applekit/internal/adi/assets"
    for repo in [
        "2Grey/appleseum",
        "artemvkmoroz-ux/appleseumfork",
        "kkkseee/appleseum",
        "m0d16l14n1/appleseum",
        "meancrazy/appleseum",
        "mkukarin01/appleseum",
        "Neymean/applesoul",
        "pegakmop/appleseum",
        "umpu/appleseum",
        "zakirzianov/appleseum",
    ]
]
ARCHIVE_ORG_FALLBACK_URLS = {
    "idms-digest.bin": "https://web.archive.org/web/20261227055745id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/idms-digest.bin",
    "material-key.bin": "https://web.archive.org/web/20261227055808id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/material-key.bin",
    "context.bin": "https://web.archive.org/web/20261227055655id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/context.bin",
    "counter-moduli.bin": "https://web.archive.org/web/20261227055718id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/counter-moduli.bin",
    "provisioning-identity.bin": "https://web.archive.org/web/20261227055846id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/provisioning-identity.bin",
    "provisioning-nonce.aes128.key": "https://web.archive.org/web/20261227055905id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/provisioning-nonce.aes128.key",
    "stream-ciphers.bin": "https://web.archive.org/web/20261227055925id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/stream-ciphers.bin",
    "sync-checksum.aes128.key": "https://web.archive.org/web/20261227060109id_/https://raw.githubusercontent.com/hyperion-cs/appleseum/refs/heads/dev/applekit/internal/adi/assets/sync-checksum.aes128.key",
}
PINNED_IDMS_ASSETS = [
    ("material-key.bin", 568, "f902567c4d3ec00173ee6494f27ef9f9c5e7ef8be9bc84470f47ab2884f3f960"),
    ("stream-ciphers.bin", 64, "c0417b06850092de9731e9260b1cf755a9c8415c13834da8231c78c384e573c8"),
    ("counter-moduli.bin", 16, "93074c12a094b76884ed5b4d9049c930d25de922409901fa3b2cc5838affbaa6"),
    ("idms-digest.bin", 288, "f9803def061243dc403245a96989e5432ce36dd84e7097c7b0a1bf8fd094cd9c"),
    ("provisioning-identity.bin", 464, "a6823ecfd4149ff5eb5f60e9a6c8a17dee2b7d126e951e25076c5470bdc916e2"),
    ("provisioning-nonce.aes128.key", 16, "2d246c31536ccc7f00412bd8542760c622c1672555d5e324f813e7631678efc6"),
    ("context.bin", 184, "5d3672d536726d30f0684302515599d6431cc6fed11ab6feaee3ec4cf4b956c8"),
    ("sync-checksum.aes128.key", 16, "da95e2b0f96d5ad927bd111a5016ece7193650f045dd8deeda2ea5762c9bdb86"),
]
_PINNED_MAP = {name: (size, sha) for name, size, sha in PINNED_IDMS_ASSETS}
_ASSETS_DIR = "assets"
_ASSET_CACHE = {}

def _verify_asset(name: str, data: bytes) -> None:
    expected_len, expected_sha = _PINNED_MAP[name]
    if len(data) != expected_len:
        raise ValueError(f"Asset {name} length mismatch: got {len(data)}, expected {expected_len}")
    got_sha = hashlib.sha256(data).hexdigest()
    if got_sha != expected_sha:
        raise ValueError(f"Asset {name} SHA-256 mismatch: got {got_sha}, expected {expected_sha}")

def _download_https(url: str, timeout: int = 12) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-HTTPS URL: {url}")
    ca = _certifi_cafile()
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "anisette-setup/1.0"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.read(1_048_576)

def ensure_assets(assets_dir: str = "assets") -> str:
    global _ASSETS_DIR
    _ASSETS_DIR = assets_dir
    os.makedirs(assets_dir, exist_ok=True)
    for name, expected_len, expected_sha in PINNED_IDMS_ASSETS:
        path = os.path.join(assets_dir, name)
        if os.path.isfile(path):
            try:
                data = open(path, "rb").read()
                _verify_asset(name, data)
                _ASSET_CACHE[name] = data
                continue
            except Exception:
                try:
                    os.remove(path)
                except OSError:
                    pass
        urls = [f"{DEFAULT_ASSETS_BASE_URL}/{name}"] + [
            f"{base}/{name}" for base in FALLBACK_ASSET_BASE_URLS
        ]
        if name in ARCHIVE_ORG_FALLBACK_URLS:
            urls.append(ARCHIVE_ORG_FALLBACK_URLS[name])
        last_err = None
        data = None
        for u in urls:
            try:
                timeout = 20 if u.startswith("https://web.archive.org/") else 10
                cand = _download_https(u, timeout=timeout)
                _verify_asset(name, cand)
                data = cand
                break
            except Exception as e:
                last_err = e
        if data is None:
            raise RuntimeError(f"Failed fetching {name} from all mirrors: {last_err}")
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "wb") as f:
            f.write(data)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
        _ASSET_CACHE[name] = data
        print(f"Downloaded and verified {name} ({expected_len} B)", file=sys.stderr)
    return assets_dir

def load_asset(name: str) -> bytes:
    if name == "aes128.bin":
        return base64.b64decode(_AES128_B64)
    if name in _ASSET_CACHE:
        return _ASSET_CACHE[name]
    if name not in _PINNED_MAP:
        raise ValueError(f"Asset {name} is excluded or not permitted")
    path = os.path.join(_ASSETS_DIR, name)
    if os.path.isfile(path):
        data = open(path, "rb").read()
        _verify_asset(name, data)
        _ASSET_CACHE[name] = data
        return data
    ensure_assets(_ASSETS_DIR)
    return _ASSET_CACHE[name]


def _u32_be(b: bytes, off: int) -> int:
    return struct.unpack_from(">I", b, off)[0]


def _u32_le(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def _u16_le(b: bytes, off: int) -> int:
    return struct.unpack_from("<H", b, off)[0]


def _i64_be(b: bytes, off: int) -> int:
    return struct.unpack_from(">q", b, off)[0]


def _rol8(v: int, c: int) -> int:
    c &= 7
    v &= 0xFF
    return ((v << c) | (v >> (8 - c))) & 0xFF if c else v


def _ror32(v: int, c: int) -> int:
    c &= 31
    v &= 0xFFFFFFFF
    return ((v >> c) | (v << (32 - c))) & 0xFFFFFFFF if c else v


# --- Pure-Python AES-128 (backed by aes128.bin) ---
_AES_RAW = load_asset("aes128.bin")
_AES_SBOX = list(_AES_RAW[:256])
_AES_RCON = list(_AES_RAW[256:266])
_AES_INV_SBOX = [0] * 256
for _i, _v in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_v] = _i


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _expand_aes128_key(key: bytes):
    rk = list(key)
    for r in range(10):
        t = [_AES_SBOX[rk[-3]] ^ _AES_RCON[r], _AES_SBOX[rk[-2]], _AES_SBOX[rk[-1]], _AES_SBOX[rk[-4]]]
        base = len(rk) - 16
        rk.extend(rk[base + j] ^ t[j] for j in range(4))
        for _ in range(3):
            b = len(rk) - 16
            p = len(rk) - 4
            rk.extend(rk[b + j] ^ rk[p + j] for j in range(4))
    return [rk[i : i + 16] for i in range(0, 176, 16)]


def _aes128_enc_block(block: bytes, rks) -> bytes:
    s = [block[i] ^ rks[0][i] for i in range(16)]
    for rnd in range(1, 10):
        t = [_AES_SBOX[s[j]] for j in (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)]
        rk = rks[rnd]
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
            xa = a0 ^ a1 ^ a2 ^ a3
            out[c] = (a0 ^ xa ^ _xtime(a0 ^ a1)) ^ rk[c]
            out[c + 1] = (a1 ^ xa ^ _xtime(a1 ^ a2)) ^ rk[c + 1]
            out[c + 2] = (a2 ^ xa ^ _xtime(a2 ^ a3)) ^ rk[c + 2]
            out[c + 3] = (a3 ^ xa ^ _xtime(a3 ^ a0)) ^ rk[c + 3]
        s = out
    t = [_AES_SBOX[s[j]] for j in (0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11)]
    return bytes(t[i] ^ rks[10][i] for i in range(16))


def _aes128_dec_block(block: bytes, rks) -> bytes:
    s = [block[i] ^ rks[10][i] for i in range(16)]
    for rnd in range(9, 0, -1):
        t = [_AES_INV_SBOX[s[j]] for j in (0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3)]
        u = [t[i] ^ rks[rnd][i] for i in range(16)]
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = u[c], u[c + 1], u[c + 2], u[c + 3]
            out[c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
            out[c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
            out[c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
            out[c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
        s = out
    t = [_AES_INV_SBOX[s[j]] for j in (0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3)]
    return bytes(t[i] ^ rks[0][i] for i in range(16))


def aes128_ecb_encrypt(key: bytes, block: bytes) -> bytes:
    if len(key) != 16 or len(block) != 16:
        raise ValueError("AES-128 ECB requires 16-byte key and block")
    return _aes128_enc_block(block, _expand_aes128_key(key))


def aes128_ecb_decrypt(key: bytes, block: bytes) -> bytes:
    if len(key) != 16 or len(block) != 16:
        raise ValueError("AES-128 ECB requires 16-byte key and block")
    return _aes128_dec_block(block, _expand_aes128_key(key))


def aes128_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(key) != 16 or len(iv) != 16 or len(data) % 16 != 0:
        raise ValueError("AES-128 CBC requires 16-byte key/IV and aligned data")
    rks = _expand_aes128_key(key)
    out = bytearray()
    prev = bytes(iv)
    for i in range(0, len(data), 16):
        blk = _aes128_enc_block(bytes(data[i + j] ^ prev[j] for j in range(16)), rks)
        out.extend(blk)
        prev = blk
    return bytes(out)


def aes128_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(key) != 16 or len(iv) != 16 or len(data) % 16 != 0:
        raise ValueError("AES-128 CBC requires 16-byte key/IV and aligned data")
    rks = _expand_aes128_key(key)
    out = bytearray()
    prev = bytes(iv)
    for i in range(0, len(data), 16):
        blk = data[i : i + 16]
        dec = _aes128_dec_block(blk, rks)
        out.extend(dec[j] ^ prev[j] for j in range(16))
        prev = blk
    return bytes(out)


def reverse_aes128_key(key: bytes, rnd: int) -> bytes:
    k = bytearray(key)
    for r in range(rnd, 0, -1):
        for i in range(15, 3, -1):
            k[i] ^= k[i - 4]
        last = [k[13], k[14], k[15], k[12]]
        for i, v in enumerate(last):
            k[i] ^= _AES_SBOX[v]
        k[0] ^= _AES_RCON[r - 1]
    return bytes(k)


def _repeat_bytes(size: int, pattern: bytes) -> bytearray:
    out = bytearray()
    while len(out) < size:
        out.extend(pattern[: min(len(pattern), size - len(out))])
    return out


def _apply_byte_map(value: int, basis) -> int:
    res = 0
    for bit, image in enumerate(basis):
        if value & (1 << bit):
            res ^= image
    return res & 0xFF


def _linear_byte_table(basis):
    table = [0] * 256
    size = 1
    for image in basis:
        for v in range(size):
            table[size + v] = table[v] ^ image
        size *= 2
    return table


def _select_bits(mask: int, yes: int, no: int) -> int:
    return ((mask & yes) | ((~mask & 0xFF) & no)) & 0xFF


def _majority_bits(a: int, b: int, c: int) -> int:
    return ((a & b) | (c & (a | b))) & 0xFF


def _rotate_nonzero(value: int, count: int) -> int:
    c = count & 7
    return _rol8(value, c) if c else 0


def _mix_state(state: bytearray):
    size = len(state)
    for p in range(4):
        base = (p * size) & 0xFFFFFFFF
        for i in range(size):
            step = (base + i) & 0xFFFFFFFF
            s13 = _rol8(state[((step - 13) & 0xFFFFFFFF) % size], 3)
            s57 = _rol8(state[((step - 57) & 0xFFFFFFFF) % size], 5)
            s155 = _rol8(state[((step - 155) & 0xFFFFFFFF) % size], 7)
            state[i] = ((state[i] ^ s13) + s57 - s155) & 0xFF


def _mix_output(state: bytearray, start: int):
    size = len(state)
    idx = start & 0xFFFFFFFF
    for _ in range(256):
        a7 = _rol8(state[((idx - 7) & 0xFFFFFFFF) % size], 1)
        a37 = _rol8(state[((idx - 37) & 0xFFFFFFFF) % size], 6)
        a177 = _rol8(state[((idx - 177) & 0xFFFFFFFF) % size], 5)
        state[idx % size] ^= a7 ^ a37 ^ a177
        idx = (idx + 1) & 0xFFFFFFFF


def _xor_fold(dst: bytearray, *sources):
    dlen = len(dst)
    for src in sources:
        for pos in range(0, len(src), dlen):
            for j in range(min(dlen, len(src) - pos)):
                dst[j] ^= src[pos + j]


def _load_digest_params(name: str):
    raw = load_asset(name)
    init = [_u32_le(raw, i * 4) for i in range(8)]
    rounds = [_u32_le(raw, 32 + i * 4) for i in range(64)]
    return init, rounds


def _compress_idms(state, block, rounds):
    w = [_u32_be(block, i * 4) for i in range(16)] + [0] * 48
    for i in range(16, 64):
        x, y = w[i - 2], w[i - 15]
        s0 = ((_ror32(y, 7) ^ _ror32(y, 18)) - (y >> 3)) & 0xFFFFFFFF
        s1 = _ror32(x, 17) ^ _ror32(x, 19) ^ (x >> 10)
        w[i] = ((s0 ^ s1 ^ w[i - 7]) + w[i - 16]) & 0xFFFFFFFF
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        se = (_ror32(e, 6) - _ror32(e, 11) + _ror32(e, 25)) & 0xFFFFFFFF
        mefg = (2 * g - (e + (e ^ f))) & 0xFFFFFFFF
        tmp = ((se ^ h) + mefg + rounds[i] - w[i]) & 0xFFFFFFFF
        sa = _ror32(a, 2) ^ _ror32(a, 13) ^ _ror32(a, 22)
        mabc = (2 * ((a & c) - (a & b))) & 0xFFFFFFFF
        a, b, c, d, e, f, g, h = ((sa ^ mabc) + tmp) & 0xFFFFFFFF, a, b, c, (d + tmp) & 0xFFFFFFFF, e, f, g
    state[0] = (a - state[0]) & 0xFFFFFFFF
    state[1] = b ^ state[1]
    state[2] = (c - state[2]) & 0xFFFFFFFF
    state[3] = d ^ state[3]
    state[4] = (e + state[4]) & 0xFFFFFFFF
    state[5] = f ^ state[5]
    state[6] = (g - state[6]) & 0xFFFFFFFF
    state[7] = (h - state[7]) & 0xFFFFFFFF


def _compress_amd(state, block, rounds):
    w = [_u32_be(block, i * 4) for i in range(16)] + [0] * 48
    for i in range(16, 64):
        x, y = w[i - 2], w[i - 15]
        s0 = (_ror32(y, 7) + _ror32(y, 18) - (y >> 3)) & 0xFFFFFFFF
        s1 = (_ror32(x, 17) - _ror32(x, 19) - (x >> 10)) & 0xFFFFFFFF
        w[i] = ((s0 ^ s1) + w[i - 7] - w[i - 16]) & 0xFFFFFFFF
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        se = ((_ror32(e, 6) ^ _ror32(e, 11)) + _ror32(e, 25)) & 0xFFFFFFFF
        mefg = (e + (e ^ f) + 2 * g) & 0xFFFFFFFF
        tmp = (se + h + mefg + rounds[i] + w[i]) & 0xFFFFFFFF
        sa = (_ror32(a, 2) - _ror32(a, 13) - _ror32(a, 22)) & 0xFFFFFFFF
        mabc = (2 * (b - (a & (~c & 0xFFFFFFFF)))) & 0xFFFFFFFF
        a, b, c, d, e, f, g, h = (sa + mabc + tmp) & 0xFFFFFFFF, a, b, c, (d + tmp) & 0xFFFFFFFF, e, f, g
    state[0] = (a - state[0]) & 0xFFFFFFFF
    state[1] = (b - state[1]) & 0xFFFFFFFF
    state[2] = (c - state[2]) & 0xFFFFFFFF
    state[3] = (d + state[3]) & 0xFFFFFFFF
    state[4] = (e - state[4]) & 0xFFFFFFFF
    state[5] = (f + state[5]) & 0xFFFFFFFF
    state[6] = g ^ state[6]
    state[7] = h ^ state[7]


def _sha256_pad_sum(data: bytes, init, rounds, compress) -> bytes:
    state = list(init)
    off = 0
    while len(data) - off >= 64:
        compress(state, data[off : off + 64], rounds)
        off += 64
    rem = data[off:]
    tail_size = 128 if len(rem) >= 56 else 64
    tail = bytearray(tail_size)
    tail[: len(rem)] = rem
    tail[len(rem)] = 0x80
    struct.pack_into(">Q", tail, tail_size - 8, len(data) * 8)
    for i in range(0, tail_size, 64):
        compress(state, tail[i : i + 64], rounds)
    return b"".join(struct.pack(">I", x) for x in state)


_IDMS_CACHE = None

def _get_idms_params():
    global _IDMS_CACHE
    if _IDMS_CACHE is None:
        _IDMS_CACHE = _load_digest_params("idms-digest.bin")
    return _IDMS_CACHE


def idms_digest(data: bytes) -> bytes:
    init, rounds = _get_idms_params()
    return _sha256_pad_sum(data, init, rounds, _compress_idms)


def amd_digest(data: bytes) -> bytes:
    raise ValueError("AMD assets are intentionally excluded")


def _import_masked_key(raw_fmt: bytes, masked: bytes, table: bytes) -> bytes:
    positions = [raw_fmt[i * 8 : (i + 1) * 8] for i in range(4)]
    masks = [raw_fmt[32 + i * 8 : 32 + (i + 1) * 8] for i in range(4)]
    mappings = [raw_fmt[64 + i * 8 : 64 + (i + 1) * 8] for i in range(4)]
    whitening = raw_fmt[96:112]
    cols = [[_rol8(table[positions[w][b]] ^ masks[w][b], b) for b in range(8)] for w in range(4)]
    key = bytearray(16)
    for i in range(16):
        w = 3 - (i % 4)
        key[i] = _apply_byte_map(_apply_byte_map(masked[i] ^ whitening[i], cols[w]), mappings[w])
    return bytes(key)


def derive_software_key(encrypted: bytes) -> bytes:
    mat = load_asset("material-key.bin")
    clear = aes128_cbc_decrypt(mat[:16], mat[16:32], encrypted)
    byte_dec = _linear_byte_table(mat[32:40])
    mask = mat[40:56]
    key = bytearray(16)
    state = (clear[14] + clear[290] + clear[292] + clear[319]) & 0xFF
    for step in range(256):
        val = clear[_u16_le(mat, 56 + step * 2)]
        m = state & 7
        if m == 0:
            val = (val - state) & 0xFF
        elif m == 1:
            val = (val + state) & 0xFF
        elif m in (2, 3):
            val ^= state
        if 64 <= step < 80 or step >= 240:
            key[step % 16] ^= val
        state = ((state ^ val) + 18) & 0xFF
    for i in range(16):
        key[i] = byte_dec[key[i]] ^ mask[i]
    return reverse_aes128_key(bytes(key), 1)


def derive_amd_key(encrypted: bytes) -> bytes:
    raw = load_asset("amd-key.bin")
    dec = aes128_cbc_decrypt(raw[:16], raw[16:32], encrypted)
    masked = bytes(dec[i] ^ dec[176 + i] for i in range(16))
    return _import_masked_key(raw[32:144], masked, dec[208:])


def encrypt_provisioning_stream(input32: bytes) -> bytes:
    raw = load_asset("stream-ciphers.bin")
    wrapped = aes128_cbc_encrypt(raw[32:48], raw[48:64], input32)
    return aes128_cbc_encrypt(raw[:16], raw[16:32], wrapped)


def derive_stream(data: bytes, digest_fn):
    raw = load_asset("stream-ciphers.bin")
    dec = aes128_cbc_decrypt(raw[:16], raw[16:32], data)
    stream = bytes(dec[2 * i + 1] for i in range(16))
    first = digest_fn(dec)
    mixed = bytearray(64)
    for i in range(32):
        mixed[i] = first[(5 * i + 7) % 32] ^ ((first[(5 * i * i + 9) % 32] + 42) & 0xFF)
    mixed[32:] = mixed[:32]
    return stream, first + digest_fn(bytes(mixed))


def encrypted_sha1(key: bytes, message: bytes) -> bytes:
    d = bytearray(hashlib.sha1(message).digest())
    d[:16] = aes128_ecb_encrypt(key, bytes(d[:16]))
    return bytes(d)


def sync_checksum(message: bytes) -> bytes:
    return encrypted_sha1(load_asset("sync-checksum.aes128.key"), message)


def expand_counter(counter: int, stream: bytes) -> bytes:
    mod_raw = load_asset("counter-moduli.bin")
    blk = bytearray(55)
    for i in range(4):
        struct.pack_into(">H", blk, 2 * i, (counter % _u32_le(mod_raw, i * 4)) & 0xFFFF)
    acc = 0x93
    for i in range(96):
        pos = (7 + i) % 55
        blk[pos] ^= (stream[i % 16] + acc) & 0xFF
        acc ^= (blk[pos] * 0x44) & 0xFF
    return bytes(blk)


class OtpGenerator:
    def __init__(self, key: bytes, stream: bytes, iv: bytes, header: int):
        self.key, self.stream, self.iv, self.header = key, stream, iv, header

    def encrypt(self, counter: int) -> bytes:
        exp = expand_counter(counter, self.stream)
        dig = amd_digest(exp) if self.header == 4 else idms_digest(exp)
        return aes128_cbc_encrypt(self.key, self.iv, dig)[16:32]

    def generate(self, counter: int) -> bytes:
        val = self.encrypt(counter)
        out = struct.pack(">II", self.header, 16) + val
        return out + struct.pack(">I", 1) if self.header == 5 else out

    def synchronize(self, sim: bytes, unix_sec: int, pad13: bytes) -> bytes:
        if len(sim) != 32 or _u32_be(sim, 0) != 4:
            raise ValueError("adi: invalid Sync server message")
        sec = self.encrypt(_u32_be(sim, 8))
        out = bytearray(self.generate(unix_sec // 30)[:24])
        out.extend(struct.pack(">I", 16) + sec + struct.pack(">I", len(sim)) + sim + struct.pack(">I", unix_sec))
        if self.header == 5:
            out.extend(struct.pack(">I", 1))
        out.extend(sync_checksum(bytes(out[4:])))
        out.extend(pad13)
        return bytes(out)


def _cyclic_sum(src: bytes, count: int) -> int:
    return sum(src) * (count // len(src)) + sum(src[: count % len(src)])


def _uuid_fold(dst: bytearray, fill: int, seed, left, right, state):
    for i in range(len(dst)):
        dst[i] = fill
    for i, v in enumerate(seed):
        dst[i % len(dst)] = (dst[i % len(dst)] + v) & 0xFF
    _xor_fold(dst, left, right, state)


def _cube(v: int) -> int:
    return (v * v * v) & 0xFF


def _uuid_first(dst: bytearray, state: bytearray):
    raw = load_asset("provisioning-identity.bin")[16:240]
    left, right, lookup, seed = bytearray(raw[:64]), bytearray(raw[64:128]), raw[128:192], bytearray(raw[192:224])
    l = lambda i: left[state[i] & 63]
    r = lambda i: right[state[i] & 63]
    t = lambda i: lookup[state[i] & 63]
    state[174] ^= (_cube(l(224)) & 190) | 1
    state[243] = (state[243] + 100) & 0xFF
    right[6] = (0 - 3 * state[210] - 3) & 0xFF
    right[27] = (~_select_bits(53, l(249), state[57])) & 0xFF
    left[31] = 244
    seed[20] = ((18 * (l(48) & 14)) & 0xFF) ^ 146
    left[7] = 167
    right[52] = (15 + (_majority_bits(state[18], _cube(state[92]), 2) & 162) + (state[92] & 1)) & 0xFF
    state[195] = ((state[195] - (((3 * state[210]) & 0xFF) ^ ((l(224) & 29) | (r(172) & 226)))) & 0xFF) ^ 20
    left[41] = t(146) & 164
    left[16] = (((r(63) & 107) ^ 105) - 119) & 0xFF
    right[3] = (l(121) & 201) | 34
    left[6] = _rotate_nonzero(state[170], (-_majority_bits(l(124), l(109), 5)) & 0xFF)
    left[52] = r(241) // 3
    left[47] = 104
    sq = (l(65) * l(65)) & 0xFF
    state[97] ^= 128 ^ _select_bits(left[16] ^ 32, (sq & 57) | 70, (sq & 68) | 32)
    state[118] = _select_bits(56, r(119), (3 * l(152)) & 0xFF)
    left[17] = 31
    right[43] = (143 - (r(18) & 79)) & 0xFF
    state[93] = (state[93] - 120) & 0xFF
    state[150] = (state[150] + (((state[93] * state[93]) & 0xFF) | 3)) & 0xFF
    right[48] = ((((l(26) & 146) ^ 128) | (t(73) & 178)) + 83) & 0xFF
    left[37] = ((state[14] & 180) - 76) & 0xFF
    left[16] = (left[16] + (((state[23] * r(247)) & 224) | 31)) & 0xFF
    left[33] = ((~(state[232] // 3)) & 23) | 224
    left[29] = ((r(49) ^ 8) & 200) | 38
    left[14] = (69 - _cube(l(138))) & 0xFF
    left[55] = 54
    right[40] = (145 - 2 * (t(138) & 18)) & 0xFF
    seed[9] = (left[state[150] & 63] - 39) & 0xFF
    right[1] = (4 * r(244)) & 0xFF
    left[11] = (state[189] + t(6) + 103) & 0xFF
    state[159] = (state[159] - 90) & 0xFF
    state[72] = (state[72] + ((r(112) ^ 207) | 16)) & 0xFF
    state[156] = (state[156] - 82) & 0xFF
    left[24] = 110
    state[52] = ((2 * r(192)) & 150) | 72
    left[59] = 236
    state[207] = (state[207] + _majority_bits(r(139), (l(128) + state[82]) & 0xFF, 178)) & 0xFF
    state[87] = (state[87] + 44) & 0xFF
    state[59] = _select_bits(state[203], t(166) & 98, (t(166) & 4) | 234)
    right[50] = ((r(77) & 206) - 61) & 0xFF
    left[53] = (((161 - state[122]) & 107) + 7) & 0xFF
    right[58] = (2 * _select_bits(right[40], state[110], r(251))) & 0xFF
    left[59] = 167
    mask = (_rol8(r(162), 6) & 215) ^ 128
    left[26] = ((((r(108) & 144) - 57) & mask) - 120) & 0xFF
    state[44] = (state[44] + 114) & 0xFF
    seed[13] = (19 - _majority_bits(_rol8(state[211], 5), l(64), 68)) & 0xFF
    wide = l(102)
    left[27] = (((wide * wide) // 2) & 0xFF) ^ 53
    seed[8] = (119 - left[state[150] & 63]) & 0xFF
    state[68] = (state[68] + (state[113] & 128) - (t(148) & 83) - (t(113) & 44)) & 0xFF
    left[45] = ((l(202) ^ (state[154] // 3)) + 51) & 0xFF
    right[24] = (t(188) & 75) | 180
    right[1] = (right[1] + 15) & 0xFF
    seed[23] = (((state[190] & 244) ^ 52) + ((~right[6]) & 9)) & 0xFF
    _uuid_fold(dst, 0xDC, seed, left, right, state)


def _uuid_final(dst: bytearray, state: bytearray):
    raw = load_asset("provisioning-identity.bin")[240:464]
    left, right, lookup, seed = bytearray(raw[:64]), bytearray(raw[64:128]), raw[128:192], bytearray(raw[192:224])
    l = lambda i: left[state[i] & 63]
    r = lambda i: right[state[i] & 63]
    t = lambda i: lookup[state[i] & 63]
    state[141] ^= state[235]
    state[90] = (state[90] + 90) & 0xFF
    state[193] = (state[193] + ((l(210) & 170) | 68)) & 0xFF
    seed[17] = ((((l(221) - (l(255) & 61)) & 0xFF) ^ 86) + (((r(190) & 99) | (t(162) & 12)) ^ 73) - 127) & 0xFF
    state[103] ^= (r(191) & 64) | 158
    right[13] = 62
    right[25] = t(112) ^ 189
    left[26] = ((((l(225) & 10) | 128) // 3) + 8) & 0xFF
    right[7] = 171
    state[235] = (state[235] - 19) & 0xFF
    state[58] = (state[58] - state[164]) & 0xFF
    right[39] = 114
    right[37] = (r(115) & 238) ^ 32
    state[172] = (state[172] - 88) & 0xFF
    left[24] = (_rol8(l(42), 6) + 52) & 0xFF
    right[44] = _majority_bits(l(170) | t(70), t(110) // 5, 151) ^ 99
    right[5] = _cube(state[14])
    state[43] = t(11)
    left[63] = ((((r(218) - 110) & 0xFF) ^ 140) - 97) & 0xFF
    right[37] = 7
    right[51] = 116
    state[72] ^= (l(238) + ((r(59) & 146) ^ 18) - 54) & 0xFF
    right[17] = ((right[5] & 149) - 12) & 0xFF
    left[43] = (244 - (l(3) & 88) - (l(168) & 2)) & 0xFF
    right[49] = (((r(60) - 18) & 38) | 200) & 0xFF
    right[63] = (236 - (((right[seed[17] & 63] + 13) & 0xFF) & 145)) & 0xFF
    left[29] = state[240]
    left[60] = t(10)
    state[151] = (_rotate_nonzero(state[233], state[114]) & 176) | (l(60) & 11) | 68
    right[34] = (((state[168] & 167) * ((l(24) & 86) | 129)) & 0xFF) ^ 206
    right[2] = ((_select_bits(44, state[63], r(163)) * 189) + 78) & 0xFF
    left[53] = ((t(31) & 144) - 127) & 0xFF
    state[38] = 14
    sq = (r(120) & 35) | 88
    state[171] ^= (sq * sq) & 0xFF
    state[243] = ((state[211] & 56) | 64) & ((2 * state[243]) & 0xFF)
    state[245] = (state[245] - 112) & 0xFF
    state[19] = (state[19] + (((state[23] & 22) | 72) // 5)) & 0xFF
    left[18] = 55
    left[28] = (25 - ((t(142) // 2) & 22)) & 0xFF
    left[24] = ((t(176) // 2) & 123) | (state[79] & 107) | 4
    state[221] = (~_majority_bits(l(224), l(6), 187)) & 0xFF
    state[2] = (state[2] - t(213)) & 0xFF
    left[28] ^= 111
    right[35] = (72 * (state[103] // 2)) & 0xFF
    left[12] = _select_bits(111, l(37), t(49)) // 3
    state[70] = (state[70] - state[177]) & 0xFF
    right[11] = ((r(147) & 145) - 116) & 0xFF
    left[53] = (left[53] + _select_bits(seed[17], _rotate_nonzero(39, state[141]), (right[49] & 59) | 132)) & 0xFF
    right[39] = (right[39] + state[194]) & 0xFF
    state[200] ^= _rotate_nonzero((left[26] & 12) | 178, state[14])
    right[38] = ((state[133] & 171) - 114) & 0xFF
    right[42] = (_cube(l(118)) & 115) | 140
    left[42] = (161 - _rotate_nonzero((state[2] & 9) | 182, state[248])) & 0xFF
    seed[16] = ((2 * (_majority_bits(left[((state[63] // 2) + 30) & 63], right[42], 2) & 115)) + 25) & 0xFF
    seed[24] = ((state[47] & 64) + 35) & 0xFF
    seed[28] = ((state[63] // 2) + 94) & 0xFF
    _uuid_fold(dst, 0x31, seed, left, right, state)


def provisioning_machine_id(host_uuid: bytes) -> bytes:
    n = 153 + 61 * _cyclic_sum(host_uuid, 139)
    buf = bytearray((n % 177) + 80)
    st = _repeat_bytes(384, host_uuid)
    _mix_state(st)
    _uuid_first(buf, st)
    _mix_output(buf, 3 * len(buf))
    m = (14 * _cyclic_sum(buf, len(buf) + 172)) % 41
    st2 = _repeat_bytes(384, bytes(buf))
    _mix_state(st2)
    payload = bytearray(m + 20)
    _uuid_final(payload, st2)
    _mix_output(payload, 0)
    return encrypted_sha1(load_asset("provisioning-identity.bin")[:16], bytes(payload))


def _fill_nonzero(n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        b = secrets.token_bytes(1)[0]
        if b:
            out.append(b)
    return bytes(out)


def _derive_ctx_key(enc240: bytes) -> bytes:
    raw = load_asset("context.bin")
    dec = aes128_cbc_decrypt(raw[:16], raw[16:32], enc240)
    return _import_masked_key(raw[32:144], dec[:16], dec[176:])


def _parse_otp_record(data: bytes):
    if len(data) not in (SOFTWARE_RECORD_SIZE, AMD_RECORD_SIZE):
        raise ValueError("adi: invalid record size")
    ver, tag, blen = struct.unpack_from(">III", data, 0)
    if ver != 1 or tag != ACCOUNT_RECORD_TAG or blen != len(data) - 12:
        raise ValueError("adi: invalid record header")
    pos, seen = 12, 0
    aid = mid = kd = sd = None
    while pos < len(data):
        ftag, fsize = struct.unpack_from(">II", data, pos)
        pos += 8
        field = data[pos : pos + fsize]
        pos += fsize
        if ftag == ACCOUNT_ID_TAG and fsize == 8:
            aid, bit = _i64_be(field, 0), 1
        elif ftag == MACHINE_ID_TAG and fsize == 60:
            mid, bit = field, 2
        elif ftag == KEY_DATA_TAG and fsize in (400, 272):
            kd, bit = field, 4
        elif ftag == STREAM_DATA_TAG and fsize == 32:
            sd, bit = field, 8
        elif ftag == ROUTING_TAG and fsize == 8:
            bit = 16
        else:
            raise ValueError("adi: invalid record field")
        if seen & bit:
            raise ValueError("adi: duplicate record field")
        seen |= bit
    if seen != 31:
        raise ValueError("adi: incomplete record")
    if aid == -2 and len(kd) == 400:
        key = derive_software_key(kd)
        stream, prefix = derive_stream(sd, idms_digest)
        iv = aes128_cbc_encrypt(key, bytes(16), prefix)[48:64]
        return data, mid, OtpGenerator(key, stream, iv, 5)
    if aid == -1 and len(kd) == 272:
        key = derive_amd_key(kd)
        stream, prefix = derive_stream(sd, amd_digest)
        iv = aes128_cbc_encrypt(key, bytes(16), prefix)[48:64]
        return data, mid, OtpGenerator(key, stream, iv, 4)
    raise ValueError("adi: unsupported record type")


class Idms:
    def __init__(self, raw: bytes, mid: bytes, otp: OtpGenerator):
        self.raw, self.mid, self.otp = raw, mid, otp

    @staticmethod
    def parse(data: bytes) -> "Idms":
        if len(data) != 4 + SOFTWARE_RECORD_SIZE or data[:4] != b"IDM1":
            raise ValueError("adi: invalid IdMS state")
        raw, mid, otp = _parse_otp_record(data[4:])
        if otp.header != 5:
            raise ValueError("adi: invalid IdMS record")
        return Idms(raw, mid, otp)

    def marshal_binary(self) -> bytes:
        return b"IDM1" + self.raw

    def headers(self, unix_sec: int):
        return self.mid, self.otp.generate(unix_sec // 30)

    def synchronize(self, sim: bytes, unix_sec: int, pad13: bytes):
        return self.mid, self.otp.synchronize(sim, unix_sec, pad13)


class IdmsProvisioning:
    def __init__(self, spim: bytes, host_uuid: bytes, unix_sec: int, fill_fn=_fill_nonzero):
        if len(host_uuid) != 16 or host_uuid == bytes(16) or unix_sec < 0 or unix_sec > 0xFFFFFFFF * 30:
            raise ValueError("adi: provisioning failed: invalid installation UUID or time")
        if len(spim) != PROVISIONING_SPIM_SIZE or _u32_be(spim, 0) != 4 or _u32_be(spim, 4) != 240:
            raise ValueError("adi: invalid SPIM")
        if _u32_be(spim, 264) != 52 or _u32_be(spim, 320) != PROVISIONING_FOOTER:
            raise ValueError("adi: invalid SPIM footer")
        if sync_checksum(spim[4:324]) != spim[324:344]:
            raise ValueError("adi: SPIM checksum mismatch")
        self.ctx_key = _derive_ctx_key(spim[8:248])
        self.stream = encrypt_provisioning_stream(fill_fn(32))
        self.nonce = fill_fn(32)
        self.mid = provisioning_machine_id(host_uuid) + fill_fn(20) + fill_fn(20)
        self.unix_sec = unix_sec
        padding = fill_fn(12)
        plain = bytearray(160)
        struct.pack_into(">I", plain, 0, 32)
        plain[4:36] = self.stream
        struct.pack_into(">I", plain, 36, 32)
        plain[40:72] = self.nonce
        plain[72:132] = self.mid
        struct.pack_into(">q", plain, 132, -2)
        struct.pack_into(">II", plain, 140, unix_sec, 1)
        plain[148:160] = padding
        iv = fill_fn(16)
        assoc = aes128_ecb_decrypt(load_asset("provisioning-nonce.aes128.key"), spim[248:264])
        ct = aes128_cbc_encrypt(self.ctx_key, iv, bytes(plain))
        payload = ct + hashlib.sha256(ct + assoc + load_asset("context.bin")[160:184]).digest()
        ps = len(payload) - 32
        cpim = bytearray(ps + 116)
        struct.pack_into(">I", cpim, 0, 5)
        cpim[4:20] = iv
        struct.pack_into(">I", cpim, 20, ps)
        cpim[24 : 24 + len(payload)] = payload
        struct.pack_into(">I", cpim, 56 + ps, 52)
        cpim[60 + ps : 60 + ps + 56] = spim[268:324]
        self.cpim = bytes(cpim)
        self.closed = False

    def finish(self, ptm: bytes, tk: bytes) -> Idms:
        if self.closed:
            raise RuntimeError("adi: provisioning session closed")
        self.closed = True
        if len(ptm) != PROVISIONING_PTM_SIZE or len(tk) != 16:
            raise ValueError("adi: invalid PTM/tk length")
        ks = len(ptm) - PROVISIONING_PTM_OVERHEAD
        cs = ks + 48
        if _u32_be(ptm, 0) != 4 or _u32_be(ptm, 20) != cs or _u32_be(ptm, 24 + cs) != PROVISIONING_FOOTER:
            raise ValueError("adi: invalid PTM header")
        if sync_checksum(ptm[4 : 28 + cs]) != ptm[28 + cs : 48 + cs]:
            raise ValueError("adi: PTM checksum mismatch")
        pk = aes128_ecb_encrypt(load_asset("context.bin")[144:160], aes128_ecb_encrypt(self.ctx_key, tk))
        plain = aes128_cbc_decrypt(pk, ptm[4:20], ptm[24 : 24 + cs])
        if _u32_be(plain, 0) != ks or _u32_be(plain, 4 + ks) != 32 or plain[8 + ks : 40 + ks] != self.nonce:
            raise ValueError("adi: invalid PTM payload")
        st = _u32_be(plain, 40 + ks)
        if abs(st - self.unix_sec) > 90:
            raise ValueError("adi: PTM time outside allowed window")
        kd = plain[4 : 4 + ks]
        body = bytearray()
        for t, d in (
            (ACCOUNT_ID_TAG, struct.pack(">q", -2)),
            (MACHINE_ID_TAG, self.mid),
            (KEY_DATA_TAG, kd),
            (STREAM_DATA_TAG, self.stream),
            (ROUTING_TAG, bytes(8)),
        ):
            body.extend(struct.pack(">II", t, len(d)) + d)
        raw = struct.pack(">III", 1, ACCOUNT_RECORD_TAG, len(body)) + bytes(body)
        return Idms(*_parse_otp_record(raw))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Blocked redirect to {newurl}", headers, fp)


def _iso_utc(unix_sec: int) -> str:
    return _dt.datetime.fromtimestamp(unix_sec, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


APPLE_ROOT_CA_URL = "https://www.apple.com/appleca/AppleIncRootCertificate.cer"


def _certifi_cafile():
    try:
        import certifi
        p = certifi.where()
        if p and os.path.isfile(p):
            return p
    except Exception:
        pass
    return None


def _build_apple_ca_bundle(bundle_path: str, base_cafile=None) -> str:
    base_ctx = ssl.create_default_context(cafile=base_cafile) if base_cafile else ssl.create_default_context()
    req = urllib.request.Request(APPLE_ROOT_CA_URL, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=20, context=base_ctx) as resp:
        der = resp.read()
    apple_pem = ssl.DER_cert_to_PEM_cert(der)
    parts = []
    if base_cafile and os.path.isfile(base_cafile):
        with open(base_cafile, "r", encoding="utf-8", errors="ignore") as f:
            parts.append(f.read().rstrip())
    else:
        for cand in (
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ):
            if os.path.isfile(cand):
                with open(cand, "r", encoding="utf-8", errors="ignore") as f:
                    parts.append(f.read().rstrip())
                break
    parts.append(apple_pem.strip())
    parent = os.path.dirname(os.path.abspath(bundle_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(bundle_path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts) + "\n")
    return bundle_path


def _gsa_request(state, method: str, url: str, params=None, unix_sec=None, cafile=None, state_path="anisette_state.json"):
    if not url.startswith("https://gsa.apple.com/"):
        raise ValueError(f"Refusing non-gsa.apple.com URL: {url}")
    unix_sec = int(time.time()) if unix_sec is None else unix_sec
    data = None
    if params is not None:
        data = plistlib.dumps({"Header": {}, "Request": params}, fmt=plistlib.FMT_XML)
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Language": "en-US",
        "Content-Type": "text/x-xml-plist",
        "X-Mme-Device-Id": state["deviceId"],
        "X-MMe-Client-Info": state["clientInfo"],
        "X-Apple-I-MD-LU": state["localUser"],
        "X-Apple-Client-App-Name": "Setup",
        "X-Apple-I-Client-Time": _iso_utc(unix_sec),
    }
    cache_bundle = os.path.join(os.path.dirname(os.path.abspath(state_path)), "apple_ca_bundle.pem")
    active_cafile = cafile or (cache_bundle if os.path.isfile(cache_bundle) else _certifi_cafile())
    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    def _do_open(cf):
        ctx = ssl.create_default_context(cafile=cf) if cf else ssl.create_default_context()
        opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=30) as resp:
            return plistlib.loads(resp.read())

    try:
        try:
            parsed = _do_open(active_cafile)
        except urllib.error.URLError as ue:
            if not cafile and isinstance(getattr(ue, "reason", None), ssl.SSLCertVerificationError):
                print("Fetching Apple Root CA into apple_ca_bundle.pem ...", file=sys.stderr)
                built = _build_apple_ca_bundle(cache_bundle, base_cafile=_certifi_cafile())
                parsed = _do_open(built)
            else:
                raise
    except urllib.error.HTTPError as e:
        if e.code == 434:
            sim = e.headers.get("X-Apple-MD-DATA") or e.headers.get("x-apple-md-data")
            if sim:
                raise RuntimeError(f"HTTP 434 sync required; re-run with --sync {sim.strip()}")
        raise RuntimeError(f"HTTP {e.code}: {e.reason}")
    rdict = parsed.get("Response")
    if isinstance(rdict, dict) and isinstance(rdict.get("Status"), dict):
        ec = rdict["Status"].get("ec", 0)
        if ec != 0:
            raise RuntimeError(f"Apple Status ec={ec}: {rdict['Status'].get('em', 'unknown error')}")
    return parsed


def _load_or_init_state(path: str):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    u = str(uuid.uuid4()).upper()
    return {
        "hostUuid": u,
        "deviceId": u,
        "localUser": secrets.token_hex(32).upper(),
        "routing": "17106176",
        "clientInfo": CLIENT_INFO,
        "locale": "en_US",
        "timeZone": "UTC",
        "idmsState": None,
    }


def _save_state(path: str, state):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
        f.write("\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _as_bytes(v) -> bytes:
    return v if isinstance(v, (bytes, bytearray)) else base64.b64decode(str(v).strip())


def _run_self_test() -> int:
    key = bytes(range(16))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = aes128_ecb_encrypt(key, pt)
    assert ct.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert aes128_ecb_decrypt(key, ct) == pt
    iv = bytes(range(1, 17))
    assert aes128_cbc_decrypt(key, iv, aes128_cbc_encrypt(key, iv, pt + pt)) == pt + pt
    assert sum(len(load_asset(k)) for k in _PINNED_MAP) == 1616
    u = bytes(range(1, 17))
    mid = provisioning_machine_id(u)
    assert len(mid) == 20 and mid == provisioning_machine_id(u)
    # Full synthetic SPIM -> CPIM -> PTM -> IDM1 -> MID/OTP -> SRM
    t0, tk = 1_700_000_000, bytes([0x42]) * 16
    spim = bytearray(PROVISIONING_SPIM_SIZE)
    struct.pack_into(">II", spim, 0, 4, 240)
    spim[8:248] = bytes((i * 17 + 3) & 0xFF for i in range(240))
    spim[248:264] = bytes((i + 0xA0) & 0xFF for i in range(16))
    struct.pack_into(">I", spim, 264, 52)
    spim[268:320] = bytes((i + 0x30) & 0xFF for i in range(52))
    struct.pack_into(">I", spim, 320, PROVISIONING_FOOTER)
    spim[324:344] = sync_checksum(bytes(spim[4:324]))
    fill = lambda n: bytes((i + 11) & 0xFF for i in range(n))
    prov = IdmsProvisioning(bytes(spim), u, t0, fill)
    ctx_key = _derive_ctx_key(bytes(spim[8:248]))
    pk = aes128_ecb_encrypt(load_asset("context.bin")[144:160], aes128_ecb_encrypt(ctx_key, tk))
    kd = bytes((i * 19 + 5) & 0xFF for i in range(400))
    plain = bytearray(448)
    struct.pack_into(">I", plain, 0, 400)
    plain[4:404] = kd
    struct.pack_into(">I", plain, 404, 32)
    plain[408:440] = fill(32)
    struct.pack_into(">I", plain, 440, t0)
    piv = bytes([0x55]) * 16
    pct = aes128_cbc_encrypt(pk, piv, bytes(plain))
    ptm = bytearray(PROVISIONING_PTM_SIZE)
    struct.pack_into(">I", ptm, 0, 4)
    ptm[4:20] = piv
    struct.pack_into(">I", ptm, 20, len(pct))
    ptm[24 : 24 + len(pct)] = pct
    struct.pack_into(">I", ptm, 24 + len(pct), PROVISIONING_FOOTER)
    ptm[28 + len(pct) : 48 + len(pct)] = sync_checksum(bytes(ptm[4 : 28 + len(pct)]))
    idms = prov.finish(bytes(ptm), tk)
    raw = idms.marshal_binary()
    assert len(raw) == 4 + SOFTWARE_RECORD_SIZE and raw[:4] == b"IDM1"
    m, o = Idms.parse(raw).headers(t0)
    assert len(m) == 60 and len(o) == 28
    sim = struct.pack(">III", 4, 0, t0 // 30) + bytes(20)
    _, srm = Idms.parse(raw).synchronize(sim, t0, bytes([0x77]) * 13)
    assert len(srm) == 121
    print("OK: all Python Anisette self-tests passed")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Standalone Anisette-only CLI (a-Shell mini / Python 3)")
    ap.add_argument("--state", default="anisette_state.json")
    ap.add_argument("--sync", default=None, help="Base64 SIM from HTTP 434 X-Apple-MD-DATA")
    ap.add_argument("--cafile", default=None, help="Optional CA bundle path")
    ap.add_argument("--force-reprovision", action="store_true")
    ap.add_argument("--assets-dir", default="assets", help="Directory for the 8 cached IdMS assets")
    ap.add_argument("--assets-only", action="store_true", help="Only download and verify the 8 IdMS assets")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    ensure_assets(args.assets_dir)
    if args.assets_only:
        print(f"All 8 IdMS assets verified in {args.assets_dir}/")
        return
    if args.self_test:
        sys.exit(_run_self_test())

    now = int(time.time())
    state = _load_or_init_state(args.state)
    if not state.get("idmsState") or args.force_reprovision:
        print(f"Provisioning once against {LOOKUP_URL} ...", file=sys.stderr)
        lookup = _gsa_request(state, "GET", LOOKUP_URL, unix_sec=now, cafile=args.cafile, state_path=args.state)
        urls = lookup.get("urls") or {}
        start_resp = _gsa_request(state, "POST", urls["midStartProvisioning"], params={}, unix_sec=now, cafile=args.cafile, state_path=args.state)
        spim = _as_bytes(start_resp["Response"]["spim"])
        prov = IdmsProvisioning(spim, uuid.UUID(state["hostUuid"]).bytes, now)
        fin_resp = _gsa_request(
            state,
            "POST",
            urls["midFinishProvisioning"],
            params={"cpim": base64.b64encode(prov.cpim).decode("ascii")},
            unix_sec=now,
            cafile=args.cafile,
        )
        rf = fin_resp["Response"]
        idms = prov.finish(_as_bytes(rf["ptm"]), _as_bytes(rf["tk"]))
        state["idmsState"] = base64.b64encode(idms.marshal_binary()).decode("ascii")
        if "X-Apple-I-MD-RINFO" in rf:
            state["routing"] = str(rf["X-Apple-I-MD-RINFO"])
        _save_state(args.state, state)
        print(f"Saved provisioned state to {args.state} (chmod 0600)", file=sys.stderr)

    idms = Idms.parse(base64.b64decode(state["idmsState"]))
    if args.sync:
        mid, payload = idms.synchronize(base64.b64decode(args.sync), now, _fill_nonzero(13))
        key_name = "srm"
    else:
        mid, payload = idms.headers(now)
        key_name = "X-Apple-I-MD"

    print(json.dumps({
        "X-Apple-I-MD-M": base64.b64encode(mid).decode("ascii"),
        key_name: base64.b64encode(payload).decode("ascii"),
        "X-Apple-I-MD-LU": state["localUser"],
        "X-Apple-I-MD-RINFO": state["routing"],
        "X-Mme-Device-Id": state["deviceId"],
        "X-MMe-Client-Info": state["clientInfo"],
        "X-Apple-I-Client-Time": _iso_utc(now),
        "X-Apple-Locale": state["locale"],
        "X-Apple-I-TimeZone": state["timeZone"],
    }, indent=2))


if __name__ == "__main__":
    main()

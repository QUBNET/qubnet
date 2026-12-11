"""Quantum-exposure scanner for Bitcoin addresses (read-only, defensive).

Bitcoin uses secp256k1. Unlike Solana, most Bitcoin address types hide the
public key behind a hash until the coins are spent. So exposure depends on the
address TYPE and on whether the address has ever SPENT:

  P2TR  (bc1p...)   the output key is written on-chain          -> exposed at rest
  P2PK  (raw key)   the public key is the output itself         -> exposed at rest
  P2PKH (1...)      key hidden behind HASH160 until first spend
  P2WPKH(bc1q, 20B) key hidden behind HASH160 until first spend
  P2SH  (3...)      script hidden until first spend (keys inside it too)
  P2WSH (bc1q, 32B) script hidden until first spend

A hashed address that has spent before AND still holds coins (address reuse) has
already revealed its key, so it is exposed at rest. A hashed address that never
spent is safe at rest, but its key becomes public in the mempool when it spends:
the "on-spend" window. Khattar et al. (arXiv:2612.13694) estimate a networked
fleet of quantum computers could recover a secp256k1 key in about 21 seconds,
well inside Bitcoin's ~10-minute block time.

This module reads and classifies public data. It cannot recover any key.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, asdict

import base58

ESPLORA = "https://blockstream.info/api"

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data: list[int], frombits: int, tobits: int) -> list[int] | None:
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def decode_segwit(addr: str) -> tuple[int, bytes] | None:
    """Decode a bech32/bech32m segwit address -> (witness version, program)."""
    if addr.lower() != addr and addr.upper() != addr:
        return None
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1 or pos + 7 > len(addr):
        return None
    hrp, rest = addr[:pos], addr[pos + 1:]
    if hrp not in ("bc", "tb"):
        return None
    try:
        data = [_CHARSET.index(c) for c in rest]
    except ValueError:
        return None
    const = _polymod(_hrp_expand(hrp) + data)
    if const not in (_BECH32_CONST, _BECH32M_CONST):
        return None
    version = data[0]
    program = _convertbits(data[1:-6], 5, 8)
    if program is None or not (2 <= len(program) <= 40) or version > 16:
        return None
    # v0 must use bech32; v1+ must use bech32m (BIP350).
    if (version == 0) != (const == _BECH32_CONST):
        return None
    return version, bytes(program)


def address_type(addr: str) -> str | None:
    """Return P2PKH, P2SH, P2WPKH, P2WSH, P2TR, or None if not a valid address."""
    seg = decode_segwit(addr)
    if seg:
        version, program = seg
        if version == 0 and len(program) == 20:
            return "P2WPKH"
        if version == 0 and len(program) == 32:
            return "P2WSH"
        if version == 1 and len(program) == 32:
            return "P2TR"
        return None
    try:
        raw = base58.b58decode_check(addr)
    except Exception:
        return None
    if len(raw) != 21:
        return None
    if raw[0] in (0x00, 0x6F):
        return "P2PKH"
    if raw[0] in (0x05, 0xC4):
        return "P2SH"
    return None


@dataclass
class BtcReport:
    chain: str
    address: str
    kind: str
    balance_sats: int
    has_spent: bool
    exposure: str
    note: str

    def to_dict(self) -> dict:
        return asdict(self)


def classify_btc(address: str, balance_sats: int = 0, has_spent: bool = False,
                 script_type: str | None = None) -> BtcReport:
    """Classify one address from public fields. Pure and offline.

    script_type="P2PK" lets a caller flag a raw pay-to-public-key output, which
    has no address form.
    """
    kind = script_type or address_type(address)
    if kind is None:
        return BtcReport("bitcoin", address, "UNKNOWN", balance_sats, has_spent,
                         "INVALID", "not a recognised Bitcoin address")
    funded = balance_sats > 0
    if kind in ("P2TR", "P2PK"):
        exposure = "EXPOSED_AT_REST" if funded else "EXPOSED_EMPTY"
        note = ("public key is on-chain in the output itself"
                + ("" if funded else "; nothing at stake now"))
    elif has_spent:
        exposure = "EXPOSED_AT_REST" if funded else "EXPOSED_EMPTY"
        note = ("address reuse: an earlier spend revealed the key"
                + (" and coins remain" if funded else "; nothing at stake now"))
    else:
        exposure = "HASHED_ON_SPEND_RISK" if funded else "HASHED_EMPTY"
        note = ("key hidden behind a hash; exposed only in the mempool when spent"
                if funded else "key hidden behind a hash; nothing at stake now")
    return BtcReport("bitcoin", address, kind, balance_sats, has_spent, exposure, note)


def scan_btc(records: list[dict]) -> list[BtcReport]:
    return [classify_btc(r["address"], r.get("balance_sats", 0),
                         r.get("has_spent", False), r.get("script_type"))
            for r in records]


# --- Optional live lookup (public Esplora API). Run on your own machine. ---

def fetch_btc(address: str, api: str = ESPLORA, timeout: float = 10.0) -> dict:
    with urllib.request.urlopen(f"{api}/address/{address}", timeout=timeout) as resp:
        data = json.loads(resp.read())
    cs = data["chain_stats"]
    return {
        "address": address,
        "balance_sats": cs["funded_txo_sum"] - cs["spent_txo_sum"],
        "has_spent": cs["spent_txo_count"] > 0,
    }

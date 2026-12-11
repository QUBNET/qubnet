"""Quantum-exposure scanner for Solana accounts (read-only, defensive).

What it does: reads public account data and classifies how exposed each account
is to a *future* quantum attacker. What it does NOT do: recover any private key,
forge any signature, or move any funds. It can't -- no such capability exists,
and nothing here attempts it.

The finding that matters for Solana: an address IS its ed25519 public key. There
is no public-key hashing the way Bitcoin's P2PKH hides a key until spend. So the
moment an ordinary account is funded, its public key is on-chain and permanently
harvestable. That is exactly the exposure a post-quantum migration has to close.

Exposure classes:
  OFF_CURVE_PDA    no private key exists; program-controlled. Not key-breakable.
  SYSTEM/BURN      well-known off-curve or sentinel addresses.
  ON_CURVE_FUNDED  a real keypair controls real lamports; key is public. At risk.
  ON_CURVE_EMPTY   a real keypair, but nothing at stake right now.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, asdict

import base58

from .curve import is_on_curve

MAINNET_RPC = "https://api.mainnet-beta.solana.com"

# A few well-known off-curve / sentinel addresses.
SENTINELS = {
    "11111111111111111111111111111111": "System Program",
    "So11111111111111111111111111111111111111112": "Wrapped SOL mint",
    "1nc1nerator11111111111111111111111111111111": "Incinerator (burn)",
}


@dataclass
class AccountReport:
    address: str
    on_curve: bool
    lamports: int
    owner: str | None
    exposure: str
    note: str

    def to_dict(self) -> dict:
        return asdict(self)


def classify(address: str, lamports: int, owner: str | None = None) -> AccountReport:
    """Classify one account from its public fields. Pure and offline."""
    raw = base58.b58decode(address)
    if len(raw) != 32:
        return AccountReport(address, False, lamports, owner, "INVALID",
                             "not a 32-byte Solana address")
    if address in SENTINELS:
        return AccountReport(address, False, lamports, owner, "SYSTEM",
                             SENTINELS[address])
    on_curve = is_on_curve(raw)
    if not on_curve:
        return AccountReport(address, False, lamports, owner, "OFF_CURVE_PDA",
                             "off-curve: no private key exists, not key-breakable")
    if lamports > 0:
        return AccountReport(address, True, lamports, owner, "ON_CURVE_FUNDED",
                             "ed25519 key controls funds and is public on-chain")
    return AccountReport(address, True, lamports, owner, "ON_CURVE_EMPTY",
                         "ed25519 key is public but nothing is at stake now")


def scan_accounts(accounts: list[dict]) -> list[AccountReport]:
    """Classify a list of {address, lamports, owner?} records. Offline."""
    out = []
    for a in accounts:
        out.append(classify(a["address"], a.get("lamports", 0), a.get("owner")))
    return out


def summarize(reports: list[AccountReport]) -> dict:
    total = len(reports)
    at_risk = [r for r in reports if r.exposure == "ON_CURVE_FUNDED"]
    lamports_at_risk = sum(r.lamports for r in at_risk)
    buckets: dict[str, int] = {}
    for r in reports:
        buckets[r.exposure] = buckets.get(r.exposure, 0) + 1
    return {
        "accounts_scanned": total,
        "at_risk_count": len(at_risk),
        "sol_at_risk": round(lamports_at_risk / 1e9, 4),
        "by_exposure": buckets,
    }


# --- Optional live lookup. Only runs where the shell can reach Solana RPC
#     (e.g. on the user's own machine), and only reads public data. ---

def fetch_account(address: str, rpc: str = MAINNET_RPC, timeout: float = 10.0) -> dict:
    body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "getAccountInfo",
        "params": [address, {"encoding": "base64"}],
    }).encode()
    req = urllib.request.Request(rpc, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read())
    value = data.get("result", {}).get("value")
    if value is None:
        return {"address": address, "lamports": 0, "owner": None}
    return {"address": address, "lamports": value["lamports"], "owner": value["owner"]}

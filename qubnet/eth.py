"""Quantum-exposure scanner for Ethereum accounts (read-only, defensive).

Ethereum uses secp256k1. An address is the last 20 bytes of keccak256(pubkey),
so the public key is hidden until the account SENDS a transaction: every
signature lets anyone recover the public key. So:

  EOA, nonce > 0   has signed before -> public key recoverable -> exposed at rest
  EOA, nonce == 0  never sent        -> key hidden behind a hash; exposed on first send
  contract         controlled by code, no private key of its own. Its owner or
                   admin keys are ordinary accounts and should be scanned too.

Accounts are reused by design on Ethereum, so most active accounts are exposed
at rest. For never-sent accounts the risk is the on-spend window: Khattar et al.
(arXiv:2612.13694) say a ~21-second key recovery extends on-spend attacks to
Ethereum.

This module reads and classifies public data. It cannot recover any key.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, asdict

from .keccak import keccak256


def is_valid_address(addr: str) -> bool:
    """40 hex chars after 0x; if mixed-case, the EIP-55 checksum must match."""
    if not (isinstance(addr, str) and addr.startswith("0x") and len(addr) == 42):
        return False
    body = addr[2:]
    try:
        int(body, 16)
    except ValueError:
        return False
    if body == body.lower() or body == body.upper():
        return True  # no checksum encoded
    return addr == to_checksum(addr)


def to_checksum(addr: str) -> str:
    body = addr[2:].lower()
    digest = keccak256(body.encode()).hex()
    return "0x" + "".join(c.upper() if int(digest[i], 16) >= 8 else c
                          for i, c in enumerate(body))


def is_delegation(code_hex: str) -> bool:
    """EIP-7702: an EOA that delegates to code. Still controlled by its key."""
    c = code_hex[2:] if code_hex.startswith("0x") else code_hex
    return len(c) == 46 and c.lower().startswith("ef0100")


@dataclass
class EthReport:
    chain: str
    address: str
    kind: str
    balance_wei: int
    nonce: int
    exposure: str
    note: str

    def to_dict(self) -> dict:
        return asdict(self)


def classify_eth(address: str, balance_wei: int = 0, nonce: int = 0,
                 is_contract: bool = False) -> EthReport:
    """Classify one account from public fields. Pure and offline."""
    if not is_valid_address(address):
        return EthReport("ethereum", address, "UNKNOWN", balance_wei, nonce,
                         "INVALID", "not a valid Ethereum address")
    if is_contract:
        return EthReport("ethereum", address, "CONTRACT", balance_wei, nonce,
                         "NO_KEY", "controlled by code; scan its owner/admin keys instead")
    funded = balance_wei > 0
    if nonce > 0:
        exposure = "EXPOSED_AT_REST" if funded else "EXPOSED_EMPTY"
        note = ("has sent transactions, so its public key is recoverable"
                + ("" if funded else "; no ETH at stake now (tokens not checked)"))
    else:
        exposure = "HASHED_ON_SPEND_RISK" if funded else "HASHED_EMPTY"
        note = ("never sent: key hidden behind a hash until its first transaction"
                + ("" if funded else "; no ETH at stake now"))
    return EthReport("ethereum", address, "EOA", balance_wei, nonce, exposure, note)


def scan_eth(records: list[dict]) -> list[EthReport]:
    return [classify_eth(r["address"], int(r.get("balance_wei", 0)),
                         int(r.get("nonce", 0)), bool(r.get("is_contract", False)))
            for r in records]


# --- Optional live lookup. Needs an Ethereum JSON-RPC URL you supply. ---

def _rpc(url: str, method: str, params: list, timeout: float):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                       "params": params}).encode()
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())["result"]


def fetch_eth(address: str, rpc_url: str, timeout: float = 10.0) -> dict:
    balance = int(_rpc(rpc_url, "eth_getBalance", [address, "latest"], timeout), 16)
    nonce = int(_rpc(rpc_url, "eth_getTransactionCount", [address, "latest"], timeout), 16)
    code = _rpc(rpc_url, "eth_getCode", [address, "latest"], timeout)
    is_contract = code not in ("0x", "0x0", "") and not is_delegation(code)
    return {"address": address, "balance_wei": balance, "nonce": nonce,
            "is_contract": is_contract}

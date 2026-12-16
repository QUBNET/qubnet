"""Client helpers for the Qubnet hybrid-account program.

Builds the raw instruction-data bytes for each instruction, matching the layout
the Rust program parses. It reuses qubnet/pqsig.py to produce PQ signatures, so a
signature made here verifies in-program.

This module builds instruction DATA only. Wrap it in a Solana transaction with
solana-py or @solana/web3.js on your own machine (both need network access this
sandbox does not have). For AuthorizeEcc you must also add the native ed25519
precompile instruction at index 0 of the transaction (see notes at the bottom).
"""

from __future__ import annotations

import struct
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qubnet.pqsig import XmssKey, xmss_verify  # noqa: E402
from qubnet_pqc.solana_v1 import (  # noqa: E402
    build_authorize_ix as ix_authorize_mldsa44,
    build_register_pubkey_ix as ix_register_mldsa44,
    parse_authorize_ix as parse_authorize_mldsa44,
    parse_register_pubkey_ix as parse_register_mldsa44,
    verify_authorize_ix as verify_authorize_mldsa44,
)

CHAINS = 67


def ix_init(ed25519_pubkey: bytes, pq_root: bytes, bump: int) -> bytes:
    assert len(ed25519_pubkey) == 32 and len(pq_root) == 32
    return bytes([0]) + ed25519_pubkey + pq_root + bytes([bump])


def ix_authorize_ecc(message: bytes) -> bytes:
    return bytes([1]) + message


def _serialize_pq(tag: int, message: bytes, sig: dict) -> bytes:
    index = sig["index"]
    seed = sig["wots_seed"]
    wots = sig["wots_sig"]
    auth = sig["auth_path"]
    assert len(seed) == 32 and len(wots) == CHAINS
    out = bytes([tag])
    out += struct.pack("<I", index)
    out += seed
    for c in wots:
        assert len(c) == 32
        out += c
    out += bytes([len(auth)])
    for a in auth:
        assert len(a) == 32
        out += a
    out += message
    return out


def ix_authorize_pq(message: bytes, sig: dict) -> bytes:
    return _serialize_pq(2, message, sig)


def ix_trip(message: bytes, sig: dict) -> bytes:
    return _serialize_pq(3, message, sig)


def _parse_pq_like_program(data: bytes):
    """Re-parse a PQ blob exactly as the Rust program does, for a round-trip test."""
    off = 1  # skip tag
    index = struct.unpack_from("<I", data, off)[0]; off += 4
    seed = data[off:off + 32]; off += 32
    wots = []
    for _ in range(CHAINS):
        wots.append(data[off:off + 32]); off += 32
    auth_len = data[off]; off += 1
    auth = []
    for _ in range(auth_len):
        auth.append(data[off:off + 32]); off += 32
    message = data[off:]
    return index, seed, wots, auth, message


def _selftest() -> None:
    key = XmssKey.generate(height=4)
    msg = b"qubnet: authorize transfer of 1 SOL"
    sig = key.sign(msg)
    blob = ix_authorize_pq(msg, sig)
    print(f"PQ instruction size: {len(blob)} bytes "
          f"(fits Transaction v1's 4096-byte limit: {len(blob) <= 4096})")

    # Re-parse the way the program will, then verify with the shared verifier.
    index, seed, wots, auth, message = _parse_pq_like_program(blob)
    rebuilt = {"index": index, "wots_seed": seed, "wots_sig": wots, "auth_path": auth}
    ok = xmss_verify(key.root, message, rebuilt)
    print("round-trip parse + verify against the Merkle root:", ok)
    assert ok, "serialization does not round-trip"

    tampered = bytearray(blob)
    tampered[-1] ^= 0x01  # flip a message byte
    i2, s2, w2, a2, m2 = _parse_pq_like_program(bytes(tampered))
    rb2 = {"index": i2, "wots_seed": s2, "wots_sig": w2, "auth_path": a2}
    print("tampered message rejected:", not xmss_verify(key.root, m2, rb2))

    init = ix_init(os.urandom(32), key.root, bump=255)
    print("init instruction size:", len(init), "bytes")


if __name__ == "__main__":
    _selftest()

# --- Wrapping these in a transaction (on your own machine) ---
#
# pip install solana
#
# from solana.rpc.api import Client
# from solders.instruction import Instruction, AccountMeta
# from solders.sysvar import INSTRUCTIONS as SYSVAR_INSTRUCTIONS
# For AuthorizeEcc, add the ed25519 precompile instruction at index 0:
#   from solders.ed25519_program import ed25519_instruction_...  (or build manually)
# then your AuthorizeEcc Instruction at index 1, with accounts:
#   [AccountMeta(state_pda, is_signer=False, is_writable=True),
#    AccountMeta(SYSVAR_INSTRUCTIONS, is_signer=False, is_writable=False)]
#
# For AuthorizePq / Trip, request extra compute units first, because in-program
# SHA-256 over the WOTS+ chains is heavy:
#   from solders.compute_budget import set_compute_unit_limit
#   tx.add(set_compute_unit_limit(1_400_000))

"""Stock Solana Transaction v1 (4,096 B) ML-DSA-44 program-authorization adapter.

On stock Solana today (without forking Agave), native transaction fee payers
must still be Ed25519 keys. This adapter lets applications protect high-value
program actions with finalized FIPS 204 ML-DSA-44 signatures verified inside an
on-chain program against a registered 1,312-byte public key account, while an
Ed25519 fee payer or relayer wraps and submits the Transaction v1 envelope.

Wire layout (matching ``program/src/lib.rs``):
    - Tag ``4`` (Register ML-DSA-44 public key):
        ``[4u8] || public_key[1312] || bump[1]``  (1,314 bytes)
    - Tag ``5`` (Authorize action with ML-DSA-44):
        ``[5u8] || counter[u64 LE] || signature[2420] || intent_len[u16 LE] || intent[intent_len]``
        (2,431 + len(intent) bytes)

Domain-separated signing message:
    ``b"qubnet-solana-v1-mldsa44-auth-v1" || program_id[32] || authority_account[32] || counter[u64 LE] || intent_len[u32 LE] || intent``
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .signer import MlDsaKeypair, PqcError, PqcScheme, verify_signature

SOLANA_V1_MAX_TX_BYTES = 4096
# Conservative default Transaction v1 envelope overhead (header + config mask +
# blockhash + 3 accounts + 1 ix header + 1 Ed25519 fee-payer signature = ~208 B).
DEFAULT_V1_ENVELOPE_OVERHEAD = 256
MAX_V1_AUTHORIZE_IX_BYTES = SOLANA_V1_MAX_TX_BYTES - DEFAULT_V1_ENVELOPE_OVERHEAD

AUTH_DOMAIN_PREFIX = b"qubnet-solana-v1-mldsa44-auth-v1"

TAG_REGISTER_MLDSA44 = 4
TAG_AUTHORIZE_MLDSA44 = 5

ML_DSA_44_PK_LEN = PqcScheme.ML_DSA_44.public_key_len  # 1312
ML_DSA_44_SIG_LEN = PqcScheme.ML_DSA_44.signature_len  # 2420

REGISTER_IX_LEN = 1 + ML_DSA_44_PK_LEN + 1  # 1314
AUTHORIZE_IX_FIXED_LEN = 1 + 8 + ML_DSA_44_SIG_LEN + 2  # 2431


@dataclass(frozen=True)
class RegisterPubkeyInstruction:
    """Parsed Tag 4 instruction registering an ML-DSA-44 public key on-chain."""

    public_key: bytes
    bump: int


@dataclass(frozen=True)
class AuthorizeMlDsa44Instruction:
    """Parsed Tag 5 instruction authorizing an action with an ML-DSA-44 signature."""

    counter: int
    signature: bytes
    intent: bytes


def estimate_v1_tx_size(
    ix_data_len: int,
    *,
    num_accounts: int = 3,
    num_ed25519_signers: int = 1,
    num_config_values: int = 0,
) -> int:
    """Estimate total Solana Transaction v1 (SIMD-0385) wire size in bytes.

    Accounts for:
      - VersionByte (1) + LegacyHeader (3) + ConfigMask (4) + Blockhash (32)
      - NumInstructions (1) + NumAddresses (1)
      - Addresses (32 * num_accounts) + ConfigValues (4 * num_config_values)
      - 1 InstructionHeader (4) + account indices (num_accounts) + ix_data_len
      - Ed25519 signatures (64 * num_ed25519_signers)
    """
    if ix_data_len < 0 or num_accounts < 1 or num_ed25519_signers < 1 or num_config_values < 0:
        raise PqcError("Invalid Transaction v1 size estimation parameters")
    return (
        1
        + 3
        + 4
        + 32
        + 1
        + 1
        + (32 * num_accounts)
        + (4 * num_config_values)
        + 4
        + num_accounts
        + ix_data_len
        + (64 * num_ed25519_signers)
    )


def build_signing_message(
    program_id: bytes,
    authority_account: bytes,
    counter: int,
    intent: bytes,
) -> bytes:
    """Build the domain-separated message signed by the ML-DSA-44 authority."""
    if len(program_id) != 32:
        raise PqcError(f"program_id must be 32 bytes, got {len(program_id)}")
    if len(authority_account) != 32:
        raise PqcError(f"authority_account must be 32 bytes, got {len(authority_account)}")
    if not (0 <= counter < (1 << 64)):
        raise PqcError("counter must fit in u64")
    if len(intent) > 0xFFFF:
        raise PqcError("intent length exceeds u16 maximum")
    return (
        AUTH_DOMAIN_PREFIX
        + bytes(program_id)
        + bytes(authority_account)
        + struct.pack("<Q", counter)
        + struct.pack("<I", len(intent))
        + bytes(intent)
    )


def build_register_pubkey_ix(public_key: bytes, bump: int) -> bytes:
    """Build Tag 4 instruction data to register an ML-DSA-44 public key account."""
    if len(public_key) != ML_DSA_44_PK_LEN:
        raise PqcError(
            f"ML-DSA-44 public key must be {ML_DSA_44_PK_LEN} bytes, got {len(public_key)}"
        )
    if not (0 <= bump <= 255):
        raise PqcError("bump must be in [0, 255]")
    return bytes([TAG_REGISTER_MLDSA44]) + bytes(public_key) + bytes([bump])


def parse_register_pubkey_ix(data: bytes) -> RegisterPubkeyInstruction:
    """Parse Tag 4 ML-DSA-44 public-key registration instruction data."""
    if len(data) != REGISTER_IX_LEN:
        raise PqcError(
            f"Register instruction must be {REGISTER_IX_LEN} bytes, got {len(data)}"
        )
    if data[0] != TAG_REGISTER_MLDSA44:
        raise PqcError(f"Expected tag {TAG_REGISTER_MLDSA44}, got {data[0]}")
    return RegisterPubkeyInstruction(
        public_key=bytes(data[1 : 1 + ML_DSA_44_PK_LEN]),
        bump=data[1 + ML_DSA_44_PK_LEN],
    )


def build_authorize_ix(
    keypair: MlDsaKeypair,
    program_id: bytes,
    authority_account: bytes,
    counter: int,
    intent: bytes,
    *,
    deterministic: bool = True,
    max_tx_bytes: int = SOLANA_V1_MAX_TX_BYTES,
    num_accounts: int = 3,
    num_ed25519_signers: int = 1,
) -> bytes:
    """Build and sign a Tag 5 ML-DSA-44 authorization instruction for Solana v1.

    Enforces that the resulting instruction plus Transaction v1 envelope
    (including the Ed25519 fee payer) fits within ``max_tx_bytes`` (4,096 B).
    """
    if keypair.scheme is not PqcScheme.ML_DSA_44:
        raise PqcError(
            "Stock Solana v1 authorization requires ML-DSA-44 to fit within 4,096 bytes"
        )
    ix_len = AUTHORIZE_IX_FIXED_LEN + len(intent)
    est_tx_size = estimate_v1_tx_size(
        ix_len,
        num_accounts=num_accounts,
        num_ed25519_signers=num_ed25519_signers,
    )
    if est_tx_size > max_tx_bytes:
        raise PqcError(
            f"Authorization payload overflows Solana Transaction v1 limit: "
            f"estimated {est_tx_size} bytes > {max_tx_bytes} bytes"
        )

    msg = build_signing_message(program_id, authority_account, counter, intent)
    sig = keypair.sign(msg, deterministic=deterministic)
    return (
        bytes([TAG_AUTHORIZE_MLDSA44])
        + struct.pack("<Q", counter)
        + sig
        + struct.pack("<H", len(intent))
        + bytes(intent)
    )


def parse_authorize_ix(data: bytes) -> AuthorizeMlDsa44Instruction:
    """Parse Tag 5 ML-DSA-44 authorization instruction data."""
    if len(data) < AUTHORIZE_IX_FIXED_LEN:
        raise PqcError(
            f"Authorize instruction too short: {len(data)} < {AUTHORIZE_IX_FIXED_LEN}"
        )
    if len(data) > SOLANA_V1_MAX_TX_BYTES:
        raise PqcError(
            f"Authorize instruction exceeds Solana v1 max size ({len(data)} > {SOLANA_V1_MAX_TX_BYTES})"
        )
    if data[0] != TAG_AUTHORIZE_MLDSA44:
        raise PqcError(f"Expected tag {TAG_AUTHORIZE_MLDSA44}, got {data[0]}")
    off = 1
    counter = struct.unpack_from("<Q", data, off)[0]
    off += 8
    signature = bytes(data[off : off + ML_DSA_44_SIG_LEN])
    off += ML_DSA_44_SIG_LEN
    intent_len = struct.unpack_from("<H", data, off)[0]
    off += 2
    if off + intent_len != len(data):
        raise PqcError(
            f"Authorize instruction length mismatch: expected {off + intent_len} bytes, got {len(data)}"
        )
    intent = bytes(data[off : off + intent_len])
    return AuthorizeMlDsa44Instruction(
        counter=counter,
        signature=signature,
        intent=intent,
    )


def verify_authorize_ix(
    data: bytes,
    public_key: bytes,
    program_id: bytes,
    authority_account: bytes,
    expected_counter: int,
) -> bool:
    """Parse and verify a Tag 5 ML-DSA-44 authorization instruction."""
    try:
        parsed = parse_authorize_ix(data)
    except PqcError:
        return False
    if parsed.counter != expected_counter:
        return False
    try:
        msg = build_signing_message(
            program_id, authority_account, parsed.counter, parsed.intent
        )
    except PqcError:
        return False
    return verify_signature(PqcScheme.ML_DSA_44, public_key, msg, parsed.signature)

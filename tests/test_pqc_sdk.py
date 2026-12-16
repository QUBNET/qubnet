"""Comprehensive Python + cross-language conformance tests for qubnet_pqc."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from qubnet_pqc import (
    SCHEME_ML_DSA_44,
    SCHEME_ML_DSA_65,
    SOLANA_V1_MAX_TX_BYTES,
    SYSTEM_PROGRAM_ID,
    V2_MAX_TX_BYTES,
    V2_VERSION_BYTE,
    MlDsaKeypair,
    PqcError,
    PqcScheme,
    PqcSigner,
    V2Instruction,
    V2Message,
    build_and_sign_v2_transaction,
    build_authorize_ix,
    build_register_pubkey_ix,
    build_signing_message,
    create_typed_signer_address,
    decode_v2_transaction,
    derive_typed_signer_pda,
    derive_xi,
    encode_v2_transaction,
    estimate_v1_tx_size,
    is_on_curve,
    parse_authorize_ix,
    parse_register_pubkey_ix,
    v2_transaction_id,
    verify_authorize_ix,
    verify_signature,
    verify_v2_transaction,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
RUST_SDK_DIR = REPO_ROOT / "sdk" / "rust"
VECTORS_PATH = REPO_ROOT / "sdk" / "vectors" / "cross_language_vectors.json"


@pytest.mark.parametrize("scheme", [PqcScheme.ML_DSA_44, PqcScheme.ML_DSA_65])
def test_fips204_deterministic_keygen_sign_verify(scheme: PqcScheme) -> None:
    seed = bytes([0x42]) * 32
    kp1 = MlDsaKeypair.from_seed(seed, scheme=scheme)
    kp2 = MlDsaKeypair.from_seed(seed, scheme=scheme)

    assert isinstance(kp1, PqcSigner)
    assert kp1.public_key == kp2.public_key
    assert kp1.secret_key == kp2.secret_key
    assert len(kp1.public_key) == scheme.public_key_len
    assert len(kp1.secret_key) == scheme.secret_key_len

    msg = b"fips204-empty-context-check"
    sig1 = kp1.sign(msg, deterministic=True)
    sig2 = kp2.sign(msg, deterministic=True)
    assert sig1 == sig2
    assert len(sig1) == scheme.signature_len
    assert kp1.verify(msg, sig1)

    # Hedged (randomized) signing also verifies
    sig_hedged = kp1.sign(msg, deterministic=False)
    assert kp1.verify(msg, sig_hedged)

    # Non-empty context string must be rejected
    assert not verify_signature(scheme, kp1.public_key, msg, sig1, context=b"ctx")

    # Tampered message & tampered signature must fail
    assert not verify_signature(scheme, kp1.public_key, b"tampered", sig1)
    bad_sig = bytearray(sig1)
    bad_sig[0] ^= 0xFF
    assert not verify_signature(scheme, kp1.public_key, msg, bytes(bad_sig))


def test_invalid_seed_length_rejected() -> None:
    with pytest.raises(PqcError):
        MlDsaKeypair.from_seed(b"too-short", scheme=PqcScheme.ML_DSA_44)


def test_solana_v1_register_authorize_tamper_and_oversize() -> None:
    kp = MlDsaKeypair.from_seed(bytes([0x55]) * 32, scheme=PqcScheme.ML_DSA_44)
    program_id = bytes([0x01]) * 32
    authority = bytes([0x02]) * 32
    intent = b"swap:100:USDC:SOL"

    reg = build_register_pubkey_ix(kp.public_key, bump=252)
    parsed_reg = parse_register_pubkey_ix(reg)
    assert parsed_reg.public_key == kp.public_key
    assert parsed_reg.bump == 252

    ix = build_authorize_ix(kp, program_id, authority, counter=7, intent=intent)
    assert estimate_v1_tx_size(len(ix)) <= SOLANA_V1_MAX_TX_BYTES
    parsed = parse_authorize_ix(ix)
    assert parsed.counter == 7
    assert parsed.intent == intent
    assert verify_authorize_ix(ix, kp.public_key, program_id, authority, expected_counter=7)

    # Replay counter mismatch rejected
    assert not verify_authorize_ix(ix, kp.public_key, program_id, authority, expected_counter=8)
    # Wrong program_id or authority rejected
    assert not verify_authorize_ix(ix, kp.public_key, bytes([0xFF]) * 32, authority, expected_counter=7)
    assert not verify_authorize_ix(ix, kp.public_key, program_id, bytes([0xFF]) * 32, expected_counter=7)

    # Tampered intent byte rejected
    tampered = bytearray(ix)
    tampered[-1] ^= 0x01
    assert not verify_authorize_ix(bytes(tampered), kp.public_key, program_id, authority, expected_counter=7)

    # Oversize payload (>4096 B v1 cap) rejected
    with pytest.raises(PqcError, match="4096"):
        build_authorize_ix(kp, program_id, authority, counter=7, intent=b"\xAB" * 2000)

    # ML-DSA-65 rejected for stock Solana v1
    kp65 = MlDsaKeypair.from_seed(bytes([0x55]) * 32, scheme=PqcScheme.ML_DSA_65)
    with pytest.raises(PqcError):
        build_authorize_ix(kp65, program_id, authority, counter=0, intent=intent)


def test_simd0759_v2_roundtrip_tamper_oversize_and_txid() -> None:
    kp44 = MlDsaKeypair.from_seed(bytes([0x10]) * 32, scheme=PqcScheme.ML_DSA_44)
    kp44_b = MlDsaKeypair.from_seed(bytes([0x20]) * 32, scheme=PqcScheme.ML_DSA_44)
    kp65 = MlDsaKeypair.from_seed(bytes([0x30]) * 32, scheme=PqcScheme.ML_DSA_65)

    pda44, bump44 = derive_typed_signer_pda(PqcScheme.ML_DSA_44, kp44.public_key)
    pda44_b, _ = derive_typed_signer_pda(PqcScheme.ML_DSA_44, kp44_b.public_key)
    pda65, bump65 = derive_typed_signer_pda(PqcScheme.ML_DSA_65, kp65.public_key)

    assert not is_on_curve(pda44)
    assert not is_on_curve(pda65)
    assert create_typed_signer_address(SCHEME_ML_DSA_44, kp44.public_key, bump44) == pda44
    assert create_typed_signer_address(SCHEME_ML_DSA_65, kp65.public_key, bump65) == pda65

    msg44 = V2Message(
        num_required_signatures=1,
        num_readonly_signed_accounts=0,
        num_readonly_unsigned_accounts=1,
        recent_blockhash=bytes([0x99]) * 32,
        addresses=(pda44, bytes([0x77]) * 32, SYSTEM_PROGRAM_ID),
        instructions=(
            V2Instruction(program_id_index=2, account_indices=(0, 1), data=b"hello-v2"),
        ),
    )
    tx44, wire44 = build_and_sign_v2_transaction(msg44, [kp44], deterministic=True)
    assert wire44[0] == V2_VERSION_BYTE
    assert len(wire44) <= V2_MAX_TX_BYTES
    assert decode_v2_transaction(wire44) == tx44
    assert verify_v2_transaction(wire44)

    # Hedged signature produces the exact same SHA-512 transaction ID
    tx44_hedged, wire44_hedged = build_and_sign_v2_transaction(msg44, [kp44], deterministic=False)
    assert verify_v2_transaction(wire44_hedged)
    assert len(v2_transaction_id(tx44)) == 64
    assert v2_transaction_id(tx44) == v2_transaction_id(tx44_hedged)
    assert v2_transaction_id(tx44) == v2_transaction_id(wire44)

    # Wrong version byte rejected
    bad_ver = bytearray(wire44)
    bad_ver[0] = 129
    with pytest.raises(PqcError):
        decode_v2_transaction(bytes(bad_ver))
    assert not verify_v2_transaction(bytes(bad_ver))

    # Trailing byte rejected
    with pytest.raises(PqcError):
        decode_v2_transaction(wire44 + b"\x00")

    # Tampered signature byte rejected
    bad_sig = bytearray(wire44)
    bad_sig[-1] ^= 0x80
    assert not verify_v2_transaction(bytes(bad_sig))

    # 2-signer ML-DSA-44 fits within 8,192 B
    msg2 = V2Message(
        num_required_signatures=2,
        num_readonly_signed_accounts=1,
        num_readonly_unsigned_accounts=1,
        recent_blockhash=bytes([0x88]) * 32,
        addresses=(pda44, pda44_b, bytes([0x77]) * 32, SYSTEM_PROGRAM_ID),
        instructions=(
            V2Instruction(program_id_index=3, account_indices=(0, 1, 2), data=b"multisig"),
        ),
    )
    tx2, wire2 = build_and_sign_v2_transaction(msg2, [kp44, kp44_b], deterministic=True)
    assert len(wire2) <= V2_MAX_TX_BYTES
    assert verify_v2_transaction(tx2)

    # 2-signer ML-DSA-65 exceeds 8,192 B and is rejected
    kp65_b = MlDsaKeypair.from_seed(bytes([0x31]) * 32, scheme=PqcScheme.ML_DSA_65)
    pda65_b, _ = derive_typed_signer_pda(PqcScheme.ML_DSA_65, kp65_b.public_key)
    msg_over = V2Message(
        num_required_signatures=2,
        num_readonly_signed_accounts=0,
        num_readonly_unsigned_accounts=1,
        recent_blockhash=bytes([0x88]) * 32,
        addresses=(pda65, pda65_b, SYSTEM_PROGRAM_ID),
        instructions=(
            V2Instruction(program_id_index=2, account_indices=(0, 1), data=b""),
        ),
    )
    with pytest.raises(PqcError, match="8192"):
        build_and_sign_v2_transaction(msg_over, [kp65, kp65_b], deterministic=True)

    # >2 signers rejected
    with pytest.raises(PqcError):
        V2Message(
            num_required_signatures=3,
            num_readonly_signed_accounts=0,
            num_readonly_unsigned_accounts=0,
            recent_blockhash=bytes([0x88]) * 32,
            addresses=(pda44, pda44_b, pda65, SYSTEM_PROGRAM_ID),
            instructions=(),
        )


def test_verify_rust_emitted_vectors_byte_for_byte_in_python() -> None:
    """Run Rust SDK's emit_vectors example and verify every artifact byte-for-byte in Python."""
    proc = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "emit_vectors"],
        cwd=str(RUST_SDK_DIR),
        capture_output=True,
        text=True,
        check=True,
    )
    rust_v = json.loads(proc.stdout)

    seed_44 = bytes.fromhex(rust_v["seed_44_hex"])
    seed_44_b = bytes.fromhex(rust_v["seed_44_b_hex"])
    seed_65 = bytes.fromhex(rust_v["seed_65_hex"])
    msg = b"qubnet-fips204-cross-language-test"

    # 1. Key derivation & signatures byte-for-byte
    assert derive_xi(PqcScheme.ML_DSA_44, seed_44).hex() == rust_v["xi_44_hex"]
    kp_44 = MlDsaKeypair.from_seed(seed_44, scheme=PqcScheme.ML_DSA_44)
    assert kp_44.public_key.hex() == rust_v["pk_44_hex"]
    assert kp_44.secret_key.hex() == rust_v["sk_44_hex"]
    sig_44 = kp_44.sign(msg, deterministic=True)
    assert sig_44.hex() == rust_v["sig_44_hex"]
    assert verify_signature(PqcScheme.ML_DSA_44, kp_44.public_key, msg, bytes.fromhex(rust_v["sig_44_hex"]))

    assert derive_xi(PqcScheme.ML_DSA_65, seed_65).hex() == rust_v["xi_65_hex"]
    kp_65 = MlDsaKeypair.from_seed(seed_65, scheme=PqcScheme.ML_DSA_65)
    assert kp_65.public_key.hex() == rust_v["pk_65_hex"]
    assert kp_65.secret_key.hex() == rust_v["sk_65_hex"]
    sig_65 = kp_65.sign(msg, deterministic=True)
    assert sig_65.hex() == rust_v["sig_65_hex"]
    assert verify_signature(PqcScheme.ML_DSA_65, kp_65.public_key, msg, bytes.fromhex(rust_v["sig_65_hex"]))

    # 2. SIMD-0759 typed-signer PDAs byte-for-byte
    kp_44_b = MlDsaKeypair.from_seed(seed_44_b, scheme=PqcScheme.ML_DSA_44)
    pda_44, bump_44 = derive_typed_signer_pda(PqcScheme.ML_DSA_44, kp_44.public_key)
    pda_44_b, bump_44_b = derive_typed_signer_pda(PqcScheme.ML_DSA_44, kp_44_b.public_key)
    pda_65, bump_65 = derive_typed_signer_pda(PqcScheme.ML_DSA_65, kp_65.public_key)

    assert pda_44.hex() == rust_v["pda_44_hex"] and bump_44 == rust_v["bump_44"]
    assert pda_44_b.hex() == rust_v["pda_44_b_hex"] and bump_44_b == rust_v["bump_44_b"]
    assert pda_65.hex() == rust_v["pda_65_hex"] and bump_65 == rust_v["bump_65"]

    # 3. Stock Solana v1 register & authorize payloads byte-for-byte
    program_id = bytes.fromhex(rust_v["v1_program_id_hex"])
    authority = bytes.fromhex(rust_v["v1_authority_hex"])
    counter = rust_v["v1_counter"]
    intent = bytes.fromhex(rust_v["v1_intent_hex"])

    assert build_register_pubkey_ix(kp_44.public_key, 253).hex() == rust_v["v1_register_ix_hex"]
    assert build_signing_message(program_id, authority, counter, intent).hex() == rust_v["v1_signing_msg_hex"]
    assert (
        build_authorize_ix(kp_44, program_id, authority, counter, intent, deterministic=True).hex()
        == rust_v["v1_authorize_ix_hex"]
    )
    assert verify_authorize_ix(
        bytes.fromhex(rust_v["v1_authorize_ix_hex"]),
        kp_44.public_key,
        program_id,
        authority,
        counter,
    )

    # 4. SIMD-0759 v2 transactions & SHA-512 tx IDs byte-for-byte
    for tx_key, id_key in [
        ("v2_tx_44_hex", "v2_tx_44_id_hex"),
        ("v2_tx_65_hex", "v2_tx_65_id_hex"),
        ("v2_tx_2signer_hex", "v2_tx_2signer_id_hex"),
    ]:
        wire = bytes.fromhex(rust_v[tx_key])
        decoded = decode_v2_transaction(wire)
        assert encode_v2_transaction(decoded) == wire
        assert verify_v2_transaction(wire)
        assert v2_transaction_id(wire).hex() == rust_v[id_key]

    # 5. Also confirm committed cross_language_vectors.json matches Rust byte-for-byte
    if VECTORS_PATH.exists():
        committed = json.loads(VECTORS_PATH.read_text())
        assert committed == rust_v

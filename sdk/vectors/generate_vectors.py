"""Generate deterministic cross-language FIPS 204 / Solana v1 / SIMD-0759 v2 test vectors."""

from __future__ import annotations

import json
from pathlib import Path

from qubnet_pqc import (
    SYSTEM_PROGRAM_ID,
    MlDsaKeypair,
    PqcScheme,
    V2Instruction,
    V2Message,
    build_and_sign_v2_transaction,
    build_authorize_ix,
    build_register_pubkey_ix,
    build_signing_message,
    derive_typed_signer_pda,
    derive_xi,
    v2_transaction_id,
)


def main() -> None:
    seed_44 = bytes([0x11]) * 32
    seed_44_b = bytes([0x22]) * 32
    seed_65 = bytes([0x33]) * 32
    msg = b"qubnet-fips204-cross-language-test"

    xi_44 = derive_xi(PqcScheme.ML_DSA_44, seed_44)
    kp_44 = MlDsaKeypair.from_seed(seed_44, scheme=PqcScheme.ML_DSA_44)
    sig_44 = kp_44.sign(msg, deterministic=True)

    kp_44_b = MlDsaKeypair.from_seed(seed_44_b, scheme=PqcScheme.ML_DSA_44)

    xi_65 = derive_xi(PqcScheme.ML_DSA_65, seed_65)
    kp_65 = MlDsaKeypair.from_seed(seed_65, scheme=PqcScheme.ML_DSA_65)
    sig_65 = kp_65.sign(msg, deterministic=True)

    pda_44, bump_44 = derive_typed_signer_pda(PqcScheme.ML_DSA_44, kp_44.public_key)
    pda_44_b, bump_44_b = derive_typed_signer_pda(PqcScheme.ML_DSA_44, kp_44_b.public_key)
    pda_65, bump_65 = derive_typed_signer_pda(PqcScheme.ML_DSA_65, kp_65.public_key)

    program_id = bytes([0xAA]) * 32
    authority = bytes([0xBB]) * 32
    counter = 42
    intent = b"qubnet:v1:authorize:transfer:500000"

    register_ix = build_register_pubkey_ix(kp_44.public_key, bump=253)
    signing_msg = build_signing_message(program_id, authority, counter, intent)
    authorize_ix = build_authorize_ix(
        kp_44, program_id, authority, counter, intent, deterministic=True
    )

    blockhash = bytes([0xCC]) * 32
    recipient = bytes([0xDD]) * 32

    msg_v2_44 = V2Message(
        num_required_signatures=1,
        num_readonly_signed_accounts=0,
        num_readonly_unsigned_accounts=1,
        config_mask=0b100,
        recent_blockhash=blockhash,
        addresses=(pda_44, recipient, SYSTEM_PROGRAM_ID),
        config_values=(200_000,),
        instructions=(
            V2Instruction(
                program_id_index=2,
                account_indices=(0, 1),
                data=b"transfer-1-sol",
            ),
        ),
    )
    tx_44, wire_44 = build_and_sign_v2_transaction(msg_v2_44, [kp_44], deterministic=True)
    id_44 = v2_transaction_id(tx_44)

    msg_v2_65 = V2Message(
        num_required_signatures=1,
        num_readonly_signed_accounts=0,
        num_readonly_unsigned_accounts=1,
        config_mask=0,
        recent_blockhash=blockhash,
        addresses=(pda_65, recipient, SYSTEM_PROGRAM_ID),
        config_values=(),
        instructions=(
            V2Instruction(
                program_id_index=2,
                account_indices=(0, 1),
                data=b"ml-dsa-65-action",
            ),
        ),
    )
    tx_65, wire_65 = build_and_sign_v2_transaction(msg_v2_65, [kp_65], deterministic=True)
    id_65 = v2_transaction_id(tx_65)

    msg_v2_2s = V2Message(
        num_required_signatures=2,
        num_readonly_signed_accounts=1,
        num_readonly_unsigned_accounts=1,
        config_mask=0,
        recent_blockhash=blockhash,
        addresses=(pda_44, pda_44_b, recipient, SYSTEM_PROGRAM_ID),
        config_values=(),
        instructions=(
            V2Instruction(
                program_id_index=3,
                account_indices=(0, 1, 2),
                data=b"two-signer-v2",
            ),
        ),
    )
    tx_2s, wire_2s = build_and_sign_v2_transaction(
        msg_v2_2s, [kp_44, kp_44_b], deterministic=True
    )
    id_2s = v2_transaction_id(tx_2s)

    vectors = {
        "seed_44_hex": seed_44.hex(),
        "seed_44_b_hex": seed_44_b.hex(),
        "seed_65_hex": seed_65.hex(),
        "xi_44_hex": xi_44.hex(),
        "pk_44_hex": kp_44.public_key.hex(),
        "sk_44_hex": kp_44.secret_key.hex(),
        "sig_44_hex": sig_44.hex(),
        "xi_65_hex": xi_65.hex(),
        "pk_65_hex": kp_65.public_key.hex(),
        "sk_65_hex": kp_65.secret_key.hex(),
        "sig_65_hex": sig_65.hex(),
        "pda_44_hex": pda_44.hex(),
        "bump_44": bump_44,
        "pda_44_b_hex": pda_44_b.hex(),
        "bump_44_b": bump_44_b,
        "pda_65_hex": pda_65.hex(),
        "bump_65": bump_65,
        "v1_program_id_hex": program_id.hex(),
        "v1_authority_hex": authority.hex(),
        "v1_counter": counter,
        "v1_intent_hex": intent.hex(),
        "v1_register_ix_hex": register_ix.hex(),
        "v1_signing_msg_hex": signing_msg.hex(),
        "v1_authorize_ix_hex": authorize_ix.hex(),
        "v2_tx_44_hex": wire_44.hex(),
        "v2_tx_44_id_hex": id_44.hex(),
        "v2_tx_65_hex": wire_65.hex(),
        "v2_tx_65_id_hex": id_65.hex(),
        "v2_tx_2signer_hex": wire_2s.hex(),
        "v2_tx_2signer_id_hex": id_2s.hex(),
    }

    out_path = Path(__file__).resolve().parent / "cross_language_vectors.json"
    out_path.write_text(json.dumps(vectors, indent=2) + "\n")
    print(f"Wrote {out_path} ({out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

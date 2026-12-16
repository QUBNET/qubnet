//! Emit deterministic PQC signing vectors from the Rust SDK as JSON on stdout
//! so the Python test suite can verify Rust-produced artifacts byte-for-byte.

use qubnet_pqc::{
    build_and_sign_v2_transaction, build_authorize_ix, build_register_pubkey_ix,
    build_signing_message, derive_typed_signer_pda, derive_xi, v2_transaction_id, MlDsaKeypair,
    PqcScheme, PqcSigner, V2Instruction, V2Message, SYSTEM_PROGRAM_ID,
};
use serde::Serialize;

#[derive(Serialize)]
struct Vectors {
    seed_44_hex: String,
    seed_44_b_hex: String,
    seed_65_hex: String,
    xi_44_hex: String,
    pk_44_hex: String,
    sk_44_hex: String,
    sig_44_hex: String,
    xi_65_hex: String,
    pk_65_hex: String,
    sk_65_hex: String,
    sig_65_hex: String,
    pda_44_hex: String,
    bump_44: u8,
    pda_44_b_hex: String,
    bump_44_b: u8,
    pda_65_hex: String,
    bump_65: u8,
    v1_program_id_hex: String,
    v1_authority_hex: String,
    v1_counter: u64,
    v1_intent_hex: String,
    v1_register_ix_hex: String,
    v1_signing_msg_hex: String,
    v1_authorize_ix_hex: String,
    v2_tx_44_hex: String,
    v2_tx_44_id_hex: String,
    v2_tx_65_hex: String,
    v2_tx_65_id_hex: String,
    v2_tx_2signer_hex: String,
    v2_tx_2signer_id_hex: String,
}

fn main() {
    let seed_44 = [0x11u8; 32];
    let seed_44_b = [0x22u8; 32];
    let seed_65 = [0x33u8; 32];
    let msg = b"qubnet-fips204-cross-language-test";

    let xi_44 = derive_xi(PqcScheme::MlDsa44, &seed_44).unwrap();
    let kp_44 = MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &seed_44).unwrap();
    let sig_44 = kp_44.sign_deterministic(msg).unwrap();

    let kp_44_b = MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &seed_44_b).unwrap();

    let xi_65 = derive_xi(PqcScheme::MlDsa65, &seed_65).unwrap();
    let kp_65 = MlDsaKeypair::from_seed(PqcScheme::MlDsa65, &seed_65).unwrap();
    let sig_65 = kp_65.sign_deterministic(msg).unwrap();

    let (pda_44, bump_44) = derive_typed_signer_pda(PqcScheme::MlDsa44, kp_44.public_key()).unwrap();
    let (pda_44_b, bump_44_b) =
        derive_typed_signer_pda(PqcScheme::MlDsa44, kp_44_b.public_key()).unwrap();
    let (pda_65, bump_65) = derive_typed_signer_pda(PqcScheme::MlDsa65, kp_65.public_key()).unwrap();

    let program_id = [0xAAu8; 32];
    let authority = [0xBBu8; 32];
    let counter = 42u64;
    let intent = b"qubnet:v1:authorize:transfer:500000";

    let register_ix = build_register_pubkey_ix(kp_44.public_key(), 253).unwrap();
    let signing_msg = build_signing_message(&program_id, &authority, counter, intent).unwrap();
    let authorize_ix =
        build_authorize_ix(&kp_44, &program_id, &authority, counter, intent, true).unwrap();

    let blockhash = [0xCCu8; 32];
    let recipient = [0xDDu8; 32];

    let msg_v2_44 = V2Message {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
        config_mask: 0b100, // compute-unit-limit bit
        recent_blockhash: blockhash,
        addresses: vec![pda_44, recipient, SYSTEM_PROGRAM_ID],
        config_values: vec![200_000],
        instructions: vec![V2Instruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: b"transfer-1-sol".to_vec(),
        }],
    };
    let (tx_44, wire_44) = build_and_sign_v2_transaction(msg_v2_44, &[&kp_44], true).unwrap();
    let id_44 = v2_transaction_id(&tx_44).unwrap();

    let msg_v2_65 = V2Message {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
        config_mask: 0,
        recent_blockhash: blockhash,
        addresses: vec![pda_65, recipient, SYSTEM_PROGRAM_ID],
        config_values: vec![],
        instructions: vec![V2Instruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: b"ml-dsa-65-action".to_vec(),
        }],
    };
    let (tx_65, wire_65) = build_and_sign_v2_transaction(msg_v2_65, &[&kp_65], true).unwrap();
    let id_65 = v2_transaction_id(&tx_65).unwrap();

    let msg_v2_2signer = V2Message {
        num_required_signatures: 2,
        num_readonly_signed_accounts: 1,
        num_readonly_unsigned_accounts: 1,
        config_mask: 0,
        recent_blockhash: blockhash,
        addresses: vec![pda_44, pda_44_b, recipient, SYSTEM_PROGRAM_ID],
        config_values: vec![],
        instructions: vec![V2Instruction {
            program_id_index: 3,
            account_indices: vec![0, 1, 2],
            data: b"two-signer-v2".to_vec(),
        }],
    };
    let (tx_2s, wire_2s) =
        build_and_sign_v2_transaction(msg_v2_2signer, &[&kp_44, &kp_44_b], true).unwrap();
    let id_2s = v2_transaction_id(&tx_2s).unwrap();

    let out = Vectors {
        seed_44_hex: hex::encode(seed_44),
        seed_44_b_hex: hex::encode(seed_44_b),
        seed_65_hex: hex::encode(seed_65),
        xi_44_hex: hex::encode(xi_44),
        pk_44_hex: hex::encode(kp_44.public_key()),
        sk_44_hex: hex::encode(kp_44.secret_key()),
        sig_44_hex: hex::encode(sig_44),
        xi_65_hex: hex::encode(xi_65),
        pk_65_hex: hex::encode(kp_65.public_key()),
        sk_65_hex: hex::encode(kp_65.secret_key()),
        sig_65_hex: hex::encode(sig_65),
        pda_44_hex: hex::encode(pda_44),
        bump_44,
        pda_44_b_hex: hex::encode(pda_44_b),
        bump_44_b,
        pda_65_hex: hex::encode(pda_65),
        bump_65,
        v1_program_id_hex: hex::encode(program_id),
        v1_authority_hex: hex::encode(authority),
        v1_counter: counter,
        v1_intent_hex: hex::encode(intent),
        v1_register_ix_hex: hex::encode(register_ix),
        v1_signing_msg_hex: hex::encode(signing_msg),
        v1_authorize_ix_hex: hex::encode(authorize_ix),
        v2_tx_44_hex: hex::encode(wire_44),
        v2_tx_44_id_hex: hex::encode(id_44),
        v2_tx_65_hex: hex::encode(wire_65),
        v2_tx_65_id_hex: hex::encode(id_65),
        v2_tx_2signer_hex: hex::encode(wire_2s),
        v2_tx_2signer_id_hex: hex::encode(id_2s),
    };

    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

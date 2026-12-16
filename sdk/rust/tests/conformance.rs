use std::path::Path;

use qubnet_pqc::{
    build_and_sign_v2_transaction, build_authorize_ix, build_register_pubkey_ix,
    build_signing_message, create_typed_signer_address, decode_v2_transaction,
    derive_typed_signer_pda, derive_xi, encode_v2_transaction, estimate_v1_tx_size, is_on_curve,
    parse_authorize_ix, parse_register_pubkey_ix, v2_transaction_id, v2_transaction_id_from_bytes,
    verify_authorize_ix, verify_signature, verify_signature_with_context, verify_v2_transaction,
    verify_v2_transaction_bytes, MlDsaKeypair, PqcError, PqcScheme, PqcSigner, V2Instruction,
    V2Message, SCHEME_ML_DSA_44, SOLANA_V1_MAX_TX_BYTES, SYSTEM_PROGRAM_ID, V2_MAX_TX_BYTES,
    V2_VERSION_BYTE,
};
use serde::Deserialize;

#[test]
fn fips204_deterministic_keygen_sign_verify_and_empty_context() {
    for scheme in [PqcScheme::MlDsa44, PqcScheme::MlDsa65] {
        let seed = [0x42u8; 32];
        let kp1 = MlDsaKeypair::from_seed(scheme, &seed).unwrap();
        let kp2 = MlDsaKeypair::from_seed(scheme, &seed).unwrap();
        assert_eq!(kp1.public_key(), kp2.public_key());
        assert_eq!(kp1.secret_key(), kp2.secret_key());
        assert_eq!(kp1.public_key().len(), scheme.public_key_len());
        assert_eq!(kp1.secret_key().len(), scheme.secret_key_len());

        let msg = b"fips204-empty-context-check";
        let sig1 = kp1.sign_deterministic(msg).unwrap();
        let sig2 = kp2.sign_deterministic(msg).unwrap();
        assert_eq!(sig1, sig2);
        assert_eq!(sig1.len(), scheme.signature_len());
        assert!(kp1.verify(msg, &sig1));

        // Hedged signing also verifies
        let sig_hedged = kp1.sign_hedged(msg).unwrap();
        assert!(kp1.verify(msg, &sig_hedged));

        // Non-empty context must be rejected
        assert!(!verify_signature_with_context(
            scheme,
            kp1.public_key(),
            msg,
            &sig1,
            b"non-empty-ctx"
        ));

        // Tampered message & signature must be rejected
        assert!(!verify_signature(scheme, kp1.public_key(), b"tampered", &sig1));
        let mut bad_sig = sig1.clone();
        bad_sig[10] ^= 0x01;
        assert!(!verify_signature(scheme, kp1.public_key(), msg, &bad_sig));
    }

    // Wrong seed length rejected
    assert!(matches!(
        MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &[0u8; 31]),
        Err(PqcError::InvalidSeedLength(31))
    ));
}

#[test]
fn solana_v1_register_authorize_tamper_and_oversize() {
    let kp = MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &[0x55u8; 32]).unwrap();
    let program_id = [0x01u8; 32];
    let authority = [0x02u8; 32];
    let intent = b"swap:100:USDC:SOL";

    let reg = build_register_pubkey_ix(kp.public_key(), 252).unwrap();
    let parsed_reg = parse_register_pubkey_ix(&reg).unwrap();
    assert_eq!(parsed_reg.public_key, kp.public_key());
    assert_eq!(parsed_reg.bump, 252);

    let ix = build_authorize_ix(&kp, &program_id, &authority, 7, intent, true).unwrap();
    assert!(estimate_v1_tx_size(ix.len(), 3, 1, 0).unwrap() <= SOLANA_V1_MAX_TX_BYTES);
    let parsed = parse_authorize_ix(&ix).unwrap();
    assert_eq!(parsed.counter, 7);
    assert_eq!(parsed.intent, intent);
    assert!(verify_authorize_ix(&ix, kp.public_key(), &program_id, &authority, 7));

    // Replay counter mismatch rejected
    assert!(!verify_authorize_ix(&ix, kp.public_key(), &program_id, &authority, 8));
    // Wrong program_id or authority rejected
    assert!(!verify_authorize_ix(&ix, kp.public_key(), &[0xFFu8; 32], &authority, 7));
    assert!(!verify_authorize_ix(&ix, kp.public_key(), &program_id, &[0xFFu8; 32], 7));

    // Tampered intent byte rejected
    let mut tampered = ix.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(!verify_authorize_ix(&tampered, kp.public_key(), &program_id, &authority, 7));

    // Oversize intent (>4096 B v1 cap) rejected
    let huge_intent = vec![0xABu8; 2000];
    assert!(matches!(
        build_authorize_ix(&kp, &program_id, &authority, 7, &huge_intent, true),
        Err(PqcError::TransactionTooLarge { .. })
    ));

    // ML-DSA-65 rejected for stock Solana v1
    let kp65 = MlDsaKeypair::from_seed(PqcScheme::MlDsa65, &[0x55u8; 32]).unwrap();
    assert!(build_authorize_ix(&kp65, &program_id, &authority, 0, intent, true).is_err());
}

#[test]
fn simd0759_v2_roundtrip_pda_tamper_oversize_and_txid() {
    let kp44 = MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &[0x10u8; 32]).unwrap();
    let kp44_b = MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &[0x20u8; 32]).unwrap();
    let kp65 = MlDsaKeypair::from_seed(PqcScheme::MlDsa65, &[0x30u8; 32]).unwrap();

    let (pda44, bump44) = derive_typed_signer_pda(PqcScheme::MlDsa44, kp44.public_key()).unwrap();
    let (pda44_b, _) = derive_typed_signer_pda(PqcScheme::MlDsa44, kp44_b.public_key()).unwrap();
    let (pda65, bump65) = derive_typed_signer_pda(PqcScheme::MlDsa65, kp65.public_key()).unwrap();

    assert!(!is_on_curve(&pda44));
    assert!(!is_on_curve(&pda65));
    assert_eq!(
        create_typed_signer_address(SCHEME_ML_DSA_44, kp44.public_key(), bump44).unwrap(),
        pda44
    );
    assert_eq!(
        create_typed_signer_address(0x02, kp65.public_key(), bump65).unwrap(),
        pda65
    );

    let msg44 = V2Message {
        num_required_signatures: 1,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
        config_mask: 0,
        recent_blockhash: [0x99u8; 32],
        addresses: vec![pda44, [0x77u8; 32], SYSTEM_PROGRAM_ID],
        config_values: vec![],
        instructions: vec![V2Instruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: b"hello-v2".to_vec(),
        }],
    };
    let (tx44, wire44) = build_and_sign_v2_transaction(msg44.clone(), &[&kp44], true).unwrap();
    assert_eq!(wire44[0], V2_VERSION_BYTE);
    assert!(wire44.len() <= V2_MAX_TX_BYTES);
    assert!(verify_v2_transaction(&tx44));
    assert!(verify_v2_transaction_bytes(&wire44));

    // Hedged signature yields identical SHA-512 transaction ID (message-derived)
    let (tx44_hedged, wire44_hedged) = build_and_sign_v2_transaction(msg44, &[&kp44], false).unwrap();
    assert!(verify_v2_transaction_bytes(&wire44_hedged));
    assert_eq!(
        v2_transaction_id(&tx44).unwrap(),
        v2_transaction_id(&tx44_hedged).unwrap()
    );
    assert_eq!(
        v2_transaction_id(&tx44).unwrap(),
        v2_transaction_id_from_bytes(&wire44).unwrap()
    );

    // Wrong version byte rejected
    let mut bad_ver = wire44.clone();
    bad_ver[0] = 129;
    assert!(decode_v2_transaction(&bad_ver).is_err());
    assert!(!verify_v2_transaction_bytes(&bad_ver));

    // Trailing byte rejected
    let mut trailing = wire44.clone();
    trailing.push(0x00);
    assert!(decode_v2_transaction(&trailing).is_err());

    // Tampered signature byte rejected
    let mut bad_sig = wire44.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x80;
    assert!(!verify_v2_transaction_bytes(&bad_sig));

    // Two ML-DSA-44 signers fit inside 8,192 B
    let msg2 = V2Message {
        num_required_signatures: 2,
        num_readonly_signed_accounts: 1,
        num_readonly_unsigned_accounts: 1,
        config_mask: 0,
        recent_blockhash: [0x88u8; 32],
        addresses: vec![pda44, pda44_b, [0x77u8; 32], SYSTEM_PROGRAM_ID],
        config_values: vec![],
        instructions: vec![V2Instruction {
            program_id_index: 3,
            account_indices: vec![0, 1, 2],
            data: b"multisig".to_vec(),
        }],
    };
    let (tx2, wire2) = build_and_sign_v2_transaction(msg2, &[&kp44, &kp44_b], true).unwrap();
    assert!(wire2.len() <= V2_MAX_TX_BYTES);
    assert!(verify_v2_transaction(&tx2));

    // Oversize v2 transaction (>8192 B) rejected: two ML-DSA-65 signers exceed 8192 B
    let kp65_b = MlDsaKeypair::from_seed(PqcScheme::MlDsa65, &[0x31u8; 32]).unwrap();
    let (pda65_b, _) = derive_typed_signer_pda(PqcScheme::MlDsa65, kp65_b.public_key()).unwrap();
    let msg_oversize = V2Message {
        num_required_signatures: 2,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 1,
        config_mask: 0,
        recent_blockhash: [0x88u8; 32],
        addresses: vec![pda65, pda65_b, SYSTEM_PROGRAM_ID],
        config_values: vec![],
        instructions: vec![V2Instruction {
            program_id_index: 2,
            account_indices: vec![0, 1],
            data: vec![],
        }],
    };
    assert!(matches!(
        build_and_sign_v2_transaction(msg_oversize, &[&kp65, &kp65_b], true),
        Err(PqcError::TransactionTooLarge { .. })
    ));

    // >2 signers rejected
    let msg_3signers = V2Message {
        num_required_signatures: 3,
        num_readonly_signed_accounts: 0,
        num_readonly_unsigned_accounts: 0,
        config_mask: 0,
        recent_blockhash: [0x88u8; 32],
        addresses: vec![pda44, pda44_b, pda65, SYSTEM_PROGRAM_ID],
        config_values: vec![],
        instructions: vec![],
    };
    assert!(encode_v2_transaction(&qubnet_pqc::V2Transaction {
        message: msg_3signers,
        signatures: vec![],
    })
    .is_err());
}

#[derive(Deserialize)]
struct CrossLangVectors {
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

#[test]
fn verify_python_generated_cross_language_vectors_byte_for_byte() {
    let vector_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/cross_language_vectors.json");
    let raw = std::fs::read_to_string(&vector_path)
        .expect("cross_language_vectors.json must exist (generated by Python SDK)");
    let v: CrossLangVectors = serde_json::from_str(&raw).unwrap();

    let seed_44 = hex::decode(&v.seed_44_hex).unwrap();
    let seed_44_b = hex::decode(&v.seed_44_b_hex).unwrap();
    let seed_65 = hex::decode(&v.seed_65_hex).unwrap();
    let msg = b"qubnet-fips204-cross-language-test";

    // 1. Key derivation & signatures byte-for-byte
    assert_eq!(
        derive_xi(PqcScheme::MlDsa44, &seed_44).unwrap().as_slice(),
        hex::decode(&v.xi_44_hex).unwrap().as_slice()
    );
    let kp_44 = MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &seed_44).unwrap();
    assert_eq!(kp_44.public_key(), hex::decode(&v.pk_44_hex).unwrap().as_slice());
    assert_eq!(kp_44.secret_key(), hex::decode(&v.sk_44_hex).unwrap().as_slice());
    let sig_44 = kp_44.sign_deterministic(msg).unwrap();
    assert_eq!(sig_44, hex::decode(&v.sig_44_hex).unwrap());
    assert!(verify_signature(PqcScheme::MlDsa44, kp_44.public_key(), msg, &sig_44));

    assert_eq!(
        derive_xi(PqcScheme::MlDsa65, &seed_65).unwrap().as_slice(),
        hex::decode(&v.xi_65_hex).unwrap().as_slice()
    );
    let kp_65 = MlDsaKeypair::from_seed(PqcScheme::MlDsa65, &seed_65).unwrap();
    assert_eq!(kp_65.public_key(), hex::decode(&v.pk_65_hex).unwrap().as_slice());
    assert_eq!(kp_65.secret_key(), hex::decode(&v.sk_65_hex).unwrap().as_slice());
    let sig_65 = kp_65.sign_deterministic(msg).unwrap();
    assert_eq!(sig_65, hex::decode(&v.sig_65_hex).unwrap());
    assert!(verify_signature(PqcScheme::MlDsa65, kp_65.public_key(), msg, &sig_65));

    // 2. SIMD-0759 typed-signer PDAs byte-for-byte
    let kp_44_b = MlDsaKeypair::from_seed(PqcScheme::MlDsa44, &seed_44_b).unwrap();
    let (pda_44, bump_44) = derive_typed_signer_pda(PqcScheme::MlDsa44, kp_44.public_key()).unwrap();
    let (pda_44_b, bump_44_b) =
        derive_typed_signer_pda(PqcScheme::MlDsa44, kp_44_b.public_key()).unwrap();
    let (pda_65, bump_65) = derive_typed_signer_pda(PqcScheme::MlDsa65, kp_65.public_key()).unwrap();

    assert_eq!(pda_44.as_slice(), hex::decode(&v.pda_44_hex).unwrap().as_slice());
    assert_eq!(bump_44, v.bump_44);
    assert_eq!(pda_44_b.as_slice(), hex::decode(&v.pda_44_b_hex).unwrap().as_slice());
    assert_eq!(bump_44_b, v.bump_44_b);
    assert_eq!(pda_65.as_slice(), hex::decode(&v.pda_65_hex).unwrap().as_slice());
    assert_eq!(bump_65, v.bump_65);

    // 3. Stock Solana v1 register & authorize payloads byte-for-byte
    let program_id: [u8; 32] = hex::decode(&v.v1_program_id_hex).unwrap().try_into().unwrap();
    let authority: [u8; 32] = hex::decode(&v.v1_authority_hex).unwrap().try_into().unwrap();
    let intent = hex::decode(&v.v1_intent_hex).unwrap();
    let py_reg = hex::decode(&v.v1_register_ix_hex).unwrap();
    let py_msg = hex::decode(&v.v1_signing_msg_hex).unwrap();
    let py_auth = hex::decode(&v.v1_authorize_ix_hex).unwrap();

    assert_eq!(build_register_pubkey_ix(kp_44.public_key(), 253).unwrap(), py_reg);
    assert_eq!(
        build_signing_message(&program_id, &authority, v.v1_counter, &intent).unwrap(),
        py_msg
    );
    assert_eq!(
        build_authorize_ix(&kp_44, &program_id, &authority, v.v1_counter, &intent, true).unwrap(),
        py_auth
    );
    assert!(verify_authorize_ix(
        &py_auth,
        kp_44.public_key(),
        &program_id,
        &authority,
        v.v1_counter
    ));

    // 4. SIMD-0759 v2 transactions & SHA-512 tx IDs byte-for-byte
    for (tx_hex, id_hex) in [
        (&v.v2_tx_44_hex, &v.v2_tx_44_id_hex),
        (&v.v2_tx_65_hex, &v.v2_tx_65_id_hex),
        (&v.v2_tx_2signer_hex, &v.v2_tx_2signer_id_hex),
    ] {
        let wire = hex::decode(tx_hex).unwrap();
        let expected_id = hex::decode(id_hex).unwrap();
        let decoded = decode_v2_transaction(&wire).unwrap();
        assert_eq!(encode_v2_transaction(&decoded).unwrap(), wire);
        assert!(verify_v2_transaction_bytes(&wire));
        assert_eq!(
            v2_transaction_id_from_bytes(&wire).unwrap().as_slice(),
            expected_id.as_slice()
        );
    }
}

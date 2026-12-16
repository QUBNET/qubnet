//! Stock Solana Transaction v1 (4,096 B) ML-DSA-44 program-authorization adapter.
//!
//! Byte-for-byte compatible with the Python `qubnet_pqc.solana_v1` module and the
//! `program/` Solana crate (Tags 4 and 5).

use crate::error::PqcError;
use crate::signer::{verify_signature, MlDsaKeypair, PqcScheme, PqcSigner};

pub const SOLANA_V1_MAX_TX_BYTES: usize = 4096;
pub const DEFAULT_V1_ENVELOPE_OVERHEAD: usize = 256;
pub const MAX_V1_AUTHORIZE_IX_BYTES: usize = SOLANA_V1_MAX_TX_BYTES - DEFAULT_V1_ENVELOPE_OVERHEAD;

pub const AUTH_DOMAIN_PREFIX: &[u8] = b"qubnet-solana-v1-mldsa44-auth-v1";

pub const TAG_REGISTER_MLDSA44: u8 = 4;
pub const TAG_AUTHORIZE_MLDSA44: u8 = 5;

pub const ML_DSA_44_PK_LEN: usize = 1312;
pub const ML_DSA_44_SIG_LEN: usize = 2420;

pub const REGISTER_IX_LEN: usize = 1 + ML_DSA_44_PK_LEN + 1; // 1314
pub const AUTHORIZE_IX_FIXED_LEN: usize = 1 + 8 + ML_DSA_44_SIG_LEN + 2; // 2431

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterPubkeyInstruction {
    pub public_key: Vec<u8>,
    pub bump: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeMlDsa44Instruction {
    pub counter: u64,
    pub signature: Vec<u8>,
    pub intent: Vec<u8>,
}

/// Estimate total Solana Transaction v1 (SIMD-0385) wire size in bytes.
pub fn estimate_v1_tx_size(
    ix_data_len: usize,
    num_accounts: usize,
    num_ed25519_signers: usize,
    num_config_values: usize,
) -> Result<usize, PqcError> {
    if num_accounts < 1 || num_ed25519_signers < 1 {
        return Err(PqcError::InvalidInstruction(
            "num_accounts and num_ed25519_signers must be >= 1".into(),
        ));
    }
    Ok(1 + 3
        + 4
        + 32
        + 1
        + 1
        + (32 * num_accounts)
        + (4 * num_config_values)
        + 4
        + num_accounts
        + ix_data_len
        + (64 * num_ed25519_signers))
}

/// Build the domain-separated message signed by the ML-DSA-44 authority.
pub fn build_signing_message(
    program_id: &[u8; 32],
    authority_account: &[u8; 32],
    counter: u64,
    intent: &[u8],
) -> Result<Vec<u8>, PqcError> {
    if intent.len() > u16::MAX as usize {
        return Err(PqcError::InvalidInstruction(
            "intent length exceeds u16 maximum".into(),
        ));
    }
    let mut out = Vec::with_capacity(AUTH_DOMAIN_PREFIX.len() + 32 + 32 + 8 + 4 + intent.len());
    out.extend_from_slice(AUTH_DOMAIN_PREFIX);
    out.extend_from_slice(program_id);
    out.extend_from_slice(authority_account);
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(&(intent.len() as u32).to_le_bytes());
    out.extend_from_slice(intent);
    Ok(out)
}

/// Build Tag 4 instruction data to register an ML-DSA-44 public key account.
pub fn build_register_pubkey_ix(public_key: &[u8], bump: u8) -> Result<Vec<u8>, PqcError> {
    if public_key.len() != ML_DSA_44_PK_LEN {
        return Err(PqcError::InvalidPublicKeyLength {
            scheme: "ML-DSA-44",
            expected: ML_DSA_44_PK_LEN,
            actual: public_key.len(),
        });
    }
    let mut out = Vec::with_capacity(REGISTER_IX_LEN);
    out.push(TAG_REGISTER_MLDSA44);
    out.extend_from_slice(public_key);
    out.push(bump);
    Ok(out)
}

/// Parse Tag 4 ML-DSA-44 public-key registration instruction data.
pub fn parse_register_pubkey_ix(data: &[u8]) -> Result<RegisterPubkeyInstruction, PqcError> {
    if data.len() != REGISTER_IX_LEN {
        return Err(PqcError::InvalidInstruction(format!(
            "register instruction must be {} bytes, got {}",
            REGISTER_IX_LEN,
            data.len()
        )));
    }
    if data[0] != TAG_REGISTER_MLDSA44 {
        return Err(PqcError::InvalidInstruction(format!(
            "expected tag {}, got {}",
            TAG_REGISTER_MLDSA44, data[0]
        )));
    }
    Ok(RegisterPubkeyInstruction {
        public_key: data[1..1 + ML_DSA_44_PK_LEN].to_vec(),
        bump: data[1 + ML_DSA_44_PK_LEN],
    })
}

/// Build and sign a Tag 5 ML-DSA-44 authorization instruction for Solana v1.
pub fn build_authorize_ix(
    keypair: &MlDsaKeypair,
    program_id: &[u8; 32],
    authority_account: &[u8; 32],
    counter: u64,
    intent: &[u8],
    deterministic: bool,
) -> Result<Vec<u8>, PqcError> {
    build_authorize_ix_with_limits(
        keypair,
        program_id,
        authority_account,
        counter,
        intent,
        deterministic,
        SOLANA_V1_MAX_TX_BYTES,
        3,
        1,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_authorize_ix_with_limits(
    keypair: &MlDsaKeypair,
    program_id: &[u8; 32],
    authority_account: &[u8; 32],
    counter: u64,
    intent: &[u8],
    deterministic: bool,
    max_tx_bytes: usize,
    num_accounts: usize,
    num_ed25519_signers: usize,
) -> Result<Vec<u8>, PqcError> {
    if keypair.scheme() != PqcScheme::MlDsa44 {
        return Err(PqcError::InvalidInstruction(
            "stock Solana v1 authorization requires ML-DSA-44".into(),
        ));
    }
    let ix_len = AUTHORIZE_IX_FIXED_LEN + intent.len();
    let est = estimate_v1_tx_size(ix_len, num_accounts, num_ed25519_signers, 0)?;
    if est > max_tx_bytes {
        return Err(PqcError::TransactionTooLarge {
            actual: est,
            limit: max_tx_bytes,
        });
    }
    let msg = build_signing_message(program_id, authority_account, counter, intent)?;
    let sig = keypair.sign(&msg, deterministic)?;
    let mut out = Vec::with_capacity(ix_len);
    out.push(TAG_AUTHORIZE_MLDSA44);
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(&sig);
    out.extend_from_slice(&(intent.len() as u16).to_le_bytes());
    out.extend_from_slice(intent);
    Ok(out)
}

/// Parse Tag 5 ML-DSA-44 authorization instruction data.
pub fn parse_authorize_ix(data: &[u8]) -> Result<AuthorizeMlDsa44Instruction, PqcError> {
    if data.len() < AUTHORIZE_IX_FIXED_LEN {
        return Err(PqcError::InvalidInstruction(format!(
            "authorize instruction too short: {} < {}",
            data.len(),
            AUTHORIZE_IX_FIXED_LEN
        )));
    }
    if data.len() > SOLANA_V1_MAX_TX_BYTES {
        return Err(PqcError::TransactionTooLarge {
            actual: data.len(),
            limit: SOLANA_V1_MAX_TX_BYTES,
        });
    }
    if data[0] != TAG_AUTHORIZE_MLDSA44 {
        return Err(PqcError::InvalidInstruction(format!(
            "expected tag {}, got {}",
            TAG_AUTHORIZE_MLDSA44, data[0]
        )));
    }
    let mut off = 1;
    let counter = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
    off += 8;
    let signature = data[off..off + ML_DSA_44_SIG_LEN].to_vec();
    off += ML_DSA_44_SIG_LEN;
    let intent_len = u16::from_le_bytes(data[off..off + 2].try_into().unwrap()) as usize;
    off += 2;
    if off + intent_len != data.len() {
        return Err(PqcError::InvalidInstruction(format!(
            "authorize instruction length mismatch: expected {}, got {}",
            off + intent_len,
            data.len()
        )));
    }
    let intent = data[off..off + intent_len].to_vec();
    Ok(AuthorizeMlDsa44Instruction {
        counter,
        signature,
        intent,
    })
}

/// Parse and verify a Tag 5 ML-DSA-44 authorization instruction.
pub fn verify_authorize_ix(
    data: &[u8],
    public_key: &[u8],
    program_id: &[u8; 32],
    authority_account: &[u8; 32],
    expected_counter: u64,
) -> bool {
    let Ok(parsed) = parse_authorize_ix(data) else {
        return false;
    };
    if parsed.counter != expected_counter {
        return false;
    }
    let Ok(msg) = build_signing_message(program_id, authority_account, parsed.counter, &parsed.intent) else {
        return false;
    };
    verify_signature(PqcScheme::MlDsa44, public_key, &msg, &parsed.signature)
}

//! Qubnet PQC Transaction Signing SDK (Rust).
//!
//! Standalone, reusable NIST FIPS 204 (ML-DSA-44 and ML-DSA-65) transaction
//! signing SDK supporting:
//! - Chain-agnostic deterministic FIPS 204 key derivation, signing, and strict
//!   empty-context verification (`signer`).
//! - Stock Solana Transaction v1 (4,096 B) ML-DSA-44 program-authorization
//!   instruction payloads (`solana_v1`) for use with an Ed25519 fee payer or
//!   relayer.
//! - Draft SIMD-0759 v2 typed-signer transactions (`simd0759`) with off-curve
//!   System Program PDAs, version byte `130`, 8,192 B cap, and SHA-512
//!   transaction IDs.
//!
//! **Audit status:** This crate has NOT been independently audited.

pub mod ed25519;
pub mod error;
pub mod signer;
pub mod simd0759;
pub mod solana_v1;

pub use ed25519::is_on_curve;
pub use error::PqcError;
pub use signer::{
    derive_xi, verify_signature, verify_signature_with_context, MlDsaKeypair, PqcScheme,
    PqcSigner, EMPTY_CONTEXT, SEED_LEN,
};
pub use simd0759::{
    build_and_sign_v2_transaction, create_typed_signer_address, decode_v2_message,
    decode_v2_transaction, derive_typed_signer_pda, encode_v2_message, encode_v2_transaction,
    v2_transaction_id, v2_transaction_id_from_bytes, verify_v2_transaction,
    verify_v2_transaction_bytes, TypedSignature, V2Instruction, V2Message, V2Transaction,
    SCHEME_ED25519, SCHEME_ML_DSA_44, SCHEME_ML_DSA_65, SYSTEM_PROGRAM_ID, V2_MAX_SIGNERS,
    V2_MAX_TX_BYTES, V2_VERSION_BYTE,
};
pub use solana_v1::{
    build_authorize_ix, build_authorize_ix_with_limits, build_register_pubkey_ix,
    build_signing_message, estimate_v1_tx_size, parse_authorize_ix, parse_register_pubkey_ix,
    verify_authorize_ix, AuthorizeMlDsa44Instruction, RegisterPubkeyInstruction,
    AUTH_DOMAIN_PREFIX, AUTHORIZE_IX_FIXED_LEN, MAX_V1_AUTHORIZE_IX_BYTES, REGISTER_IX_LEN,
    SOLANA_V1_MAX_TX_BYTES, TAG_AUTHORIZE_MLDSA44, TAG_REGISTER_MLDSA44,
};

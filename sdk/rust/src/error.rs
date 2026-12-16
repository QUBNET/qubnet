//! Error types for the Qubnet PQC transaction signing SDK.

use thiserror::Error;

/// Errors returned by PQC key derivation, signing, encoding, and verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PqcError {
    #[error("invalid seed length: expected 32 bytes, got {0}")]
    InvalidSeedLength(usize),

    #[error("invalid public key length for {scheme}: expected {expected} bytes, got {actual}")]
    InvalidPublicKeyLength {
        scheme: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("invalid secret key length for {scheme}: expected {expected} bytes, got {actual}")]
    InvalidSecretKeyLength {
        scheme: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("invalid signature length for {scheme}: expected {expected} bytes, got {actual}")]
    InvalidSignatureLength {
        scheme: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("unsupported SIMD-0759 scheme id: 0x{0:02x}")]
    UnsupportedScheme(u8),

    #[error("FIPS 204 cryptographic error: {0}")]
    Crypto(String),

    #[error("invalid instruction data: {0}")]
    InvalidInstruction(String),

    #[error("transaction exceeds maximum size: {actual} bytes > {limit} bytes")]
    TransactionTooLarge { actual: usize, limit: usize },

    #[error("invalid SIMD-0759 v2 transaction: {0}")]
    InvalidV2Transaction(String),

    #[error("derived typed-signer address lies on the Ed25519 curve")]
    AddressOnCurve,

    #[error("failed to derive an off-curve typed-signer PDA")]
    PdaDerivationFailed,
}

//! SIMD-0759 v2 typed-signer transaction adapter (ML-DSA-44 and ML-DSA-65).
//!
//! Byte-for-byte compatible with the Python `qubnet_pqc.simd0759` module.
//!
//! **Draft status notice:** SIMD-0759 is an unmerged Solana Improvement Document
//! in Idea/draft status. Scheme `0x01` (ML-DSA-44) is specified in the draft;
//! scheme `0x02` (ML-DSA-65) is a forward-compatible SDK extension.

use sha2::{Digest, Sha256, Sha512};

use crate::ed25519::is_on_curve;
use crate::error::PqcError;
use crate::signer::{verify_signature, MlDsaKeypair, PqcScheme, PqcSigner};

pub const V2_VERSION_BYTE: u8 = 130; // 0x82
pub const V2_MAX_TX_BYTES: usize = 8192;
pub const V2_MAX_SIGNERS: usize = 2;
pub const V2_MAX_ADDRESSES: usize = 64;
pub const V2_MAX_INSTRUCTIONS: usize = 64;

pub const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
pub const PDA_MARKER: &[u8] = b"ProgramDerivedAddress";
pub const TYPED_SIGNER_SEED: &[u8] = b"typed-signer";

pub const SCHEME_ED25519: u8 = 0x00;
pub const SCHEME_ML_DSA_44: u8 = 0x01;
pub const SCHEME_ML_DSA_65: u8 = 0x02;

pub const ED25519_SIG_LEN: usize = 64;

/// Compute a SIMD-0759 typed-signer System Program PDA and assert it is off-curve.
pub fn create_typed_signer_address(
    scheme: u8,
    public_key: &[u8],
    bump: u8,
) -> Result<[u8; 32], PqcError> {
    let pqc_scheme = PqcScheme::from_simd0759_scheme_id(scheme)?;
    if public_key.len() != pqc_scheme.public_key_len() {
        return Err(PqcError::InvalidPublicKeyLength {
            scheme: pqc_scheme.name(),
            expected: pqc_scheme.public_key_len(),
            actual: public_key.len(),
        });
    }
    let pk_hash = Sha256::digest(public_key);
    let mut hasher = Sha256::new();
    hasher.update(TYPED_SIGNER_SEED);
    hasher.update([scheme]);
    hasher.update(pk_hash);
    hasher.update([bump]);
    hasher.update(SYSTEM_PROGRAM_ID);
    hasher.update(PDA_MARKER);
    let digest = hasher.finalize();
    let mut candidate = [0u8; 32];
    candidate.copy_from_slice(&digest);
    if is_on_curve(&candidate) {
        return Err(PqcError::AddressOnCurve);
    }
    Ok(candidate)
}

/// Derive the canonical off-curve SIMD-0759 `typed-signer` PDA and bump (255 down to 0).
pub fn derive_typed_signer_pda(
    scheme: PqcScheme,
    public_key: &[u8],
) -> Result<([u8; 32], u8), PqcError> {
    let scheme_id = scheme.simd0759_scheme_id();
    if public_key.len() != scheme.public_key_len() {
        return Err(PqcError::InvalidPublicKeyLength {
            scheme: scheme.name(),
            expected: scheme.public_key_len(),
            actual: public_key.len(),
        });
    }
    let pk_hash = Sha256::digest(public_key);
    for bump in (0u8..=255u8).rev() {
        let mut hasher = Sha256::new();
        hasher.update(TYPED_SIGNER_SEED);
        hasher.update([scheme_id]);
        hasher.update(pk_hash);
        hasher.update([bump]);
        hasher.update(SYSTEM_PROGRAM_ID);
        hasher.update(PDA_MARKER);
        let digest = hasher.finalize();
        let mut candidate = [0u8; 32];
        candidate.copy_from_slice(&digest);
        if !is_on_curve(&candidate) {
            return Ok((candidate, bump));
        }
    }
    Err(PqcError::PdaDerivationFailed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Instruction {
    pub program_id_index: u8,
    pub account_indices: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Message {
    pub num_required_signatures: u8,
    pub num_readonly_signed_accounts: u8,
    pub num_readonly_unsigned_accounts: u8,
    pub config_mask: u32,
    pub recent_blockhash: [u8; 32],
    pub addresses: Vec<[u8; 32]>,
    pub config_values: Vec<u32>,
    pub instructions: Vec<V2Instruction>,
}

impl V2Message {
    pub fn validate(&self) -> Result<(), PqcError> {
        let req = self.num_required_signatures as usize;
        if req < 1 || req > V2_MAX_SIGNERS {
            return Err(PqcError::InvalidV2Transaction(format!(
                "num_required_signatures must be in [1, {}], got {}",
                V2_MAX_SIGNERS, req
            )));
        }
        if self.num_readonly_signed_accounts > self.num_required_signatures {
            return Err(PqcError::InvalidV2Transaction(
                "num_readonly_signed_accounts exceeds num_required_signatures".into(),
            ));
        }
        if self.addresses.len() > V2_MAX_ADDRESSES {
            return Err(PqcError::InvalidV2Transaction(format!(
                "too many addresses: {} > {}",
                self.addresses.len(),
                V2_MAX_ADDRESSES
            )));
        }
        if self.addresses.len() < req {
            return Err(PqcError::InvalidV2Transaction(
                "addresses length smaller than num_required_signatures".into(),
            ));
        }
        let unsigned = self.addresses.len() - req;
        if (self.num_readonly_unsigned_accounts as usize) > unsigned {
            return Err(PqcError::InvalidV2Transaction(
                "num_readonly_unsigned_accounts exceeds unsigned account count".into(),
            ));
        }
        let expected_cfg = self.config_mask.count_ones() as usize;
        if self.config_values.len() != expected_cfg {
            return Err(PqcError::InvalidV2Transaction(format!(
                "config_values count ({}) must match popcount(config_mask) ({})",
                self.config_values.len(),
                expected_cfg
            )));
        }
        if self.instructions.len() > V2_MAX_INSTRUCTIONS {
            return Err(PqcError::InvalidV2Transaction(format!(
                "too many instructions: {} > {}",
                self.instructions.len(),
                V2_MAX_INSTRUCTIONS
            )));
        }
        let n_addrs = self.addresses.len();
        for ix in &self.instructions {
            if (ix.program_id_index as usize) >= n_addrs {
                return Err(PqcError::InvalidV2Transaction(
                    "instruction program_id_index out of range".into(),
                ));
            }
            if ix.account_indices.len() > 255 {
                return Err(PqcError::InvalidV2Transaction(
                    "instruction references more than 255 accounts".into(),
                ));
            }
            for &acc in &ix.account_indices {
                if (acc as usize) >= n_addrs {
                    return Err(PqcError::InvalidV2Transaction(
                        "instruction account index out of range".into(),
                    ));
                }
            }
            if ix.data.len() > u16::MAX as usize {
                return Err(PqcError::InvalidV2Transaction(
                    "instruction data exceeds u16 maximum".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedSignature {
    pub scheme: u8,
    pub bump: Option<u8>,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl TypedSignature {
    pub fn validate(&self) -> Result<(), PqcError> {
        if self.scheme == SCHEME_ED25519 {
            if self.bump.is_some() || !self.public_key.is_empty() {
                return Err(PqcError::InvalidV2Transaction(
                    "Ed25519 typed signature must not carry bump or public_key".into(),
                ));
            }
            if self.signature.len() != ED25519_SIG_LEN {
                return Err(PqcError::InvalidSignatureLength {
                    scheme: "Ed25519",
                    expected: ED25519_SIG_LEN,
                    actual: self.signature.len(),
                });
            }
            return Ok(());
        }
        let pqc_scheme = PqcScheme::from_simd0759_scheme_id(self.scheme)?;
        if self.bump.is_none() {
            return Err(PqcError::InvalidV2Transaction(
                "post-quantum typed signature requires a u8 bump".into(),
            ));
        }
        if self.public_key.len() != pqc_scheme.public_key_len() {
            return Err(PqcError::InvalidPublicKeyLength {
                scheme: pqc_scheme.name(),
                expected: pqc_scheme.public_key_len(),
                actual: self.public_key.len(),
            });
        }
        if self.signature.len() != pqc_scheme.signature_len() {
            return Err(PqcError::InvalidSignatureLength {
                scheme: pqc_scheme.name(),
                expected: pqc_scheme.signature_len(),
                actual: self.signature.len(),
            });
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PqcError> {
        self.validate()?;
        if self.scheme == SCHEME_ED25519 {
            let mut out = Vec::with_capacity(1 + ED25519_SIG_LEN);
            out.push(SCHEME_ED25519);
            out.extend_from_slice(&self.signature);
            return Ok(out);
        }
        let mut out = Vec::with_capacity(2 + self.public_key.len() + self.signature.len());
        out.push(self.scheme);
        out.push(self.bump.unwrap());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Transaction {
    pub message: V2Message,
    pub signatures: Vec<TypedSignature>,
}

/// Serialize a SIMD-0759 v2 message (bytes signed by every signer).
pub fn encode_v2_message(message: &V2Message) -> Result<Vec<u8>, PqcError> {
    message.validate()?;
    let mut out = Vec::new();
    out.push(V2_VERSION_BYTE);
    out.push(message.num_required_signatures);
    out.push(message.num_readonly_signed_accounts);
    out.push(message.num_readonly_unsigned_accounts);
    out.extend_from_slice(&message.config_mask.to_le_bytes());
    out.extend_from_slice(&message.recent_blockhash);
    out.push(message.instructions.len() as u8);
    out.push(message.addresses.len() as u8);
    for addr in &message.addresses {
        out.extend_from_slice(addr);
    }
    for val in &message.config_values {
        out.extend_from_slice(&val.to_le_bytes());
    }
    for ix in &message.instructions {
        out.push(ix.program_id_index);
        out.push(ix.account_indices.len() as u8);
        out.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
    }
    for ix in &message.instructions {
        out.extend_from_slice(&ix.account_indices);
        out.extend_from_slice(&ix.data);
    }
    Ok(out)
}

/// Decode a SIMD-0759 v2 message prefix from `raw`, returning `(message, offset)`.
pub fn decode_v2_message(raw: &[u8]) -> Result<(V2Message, usize), PqcError> {
    if raw.len() < 42 {
        return Err(PqcError::InvalidV2Transaction(format!(
            "v2 message too short: {} bytes",
            raw.len()
        )));
    }
    if raw.len() > V2_MAX_TX_BYTES {
        return Err(PqcError::TransactionTooLarge {
            actual: raw.len(),
            limit: V2_MAX_TX_BYTES,
        });
    }
    if raw[0] != V2_VERSION_BYTE {
        return Err(PqcError::InvalidV2Transaction(format!(
            "expected SIMD-0759 v2 version byte {}, got {}",
            V2_VERSION_BYTE, raw[0]
        )));
    }
    let num_req = raw[1];
    let num_ro_signed = raw[2];
    let num_ro_unsigned = raw[3];
    let config_mask = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let mut recent_blockhash = [0u8; 32];
    recent_blockhash.copy_from_slice(&raw[8..40]);
    let num_ix = raw[40] as usize;
    let num_addrs = raw[41] as usize;
    let mut off = 42usize;

    if num_addrs > V2_MAX_ADDRESSES {
        return Err(PqcError::InvalidV2Transaction(format!(
            "too many addresses: {}",
            num_addrs
        )));
    }
    if num_ix > V2_MAX_INSTRUCTIONS {
        return Err(PqcError::InvalidV2Transaction(format!(
            "too many instructions: {}",
            num_ix
        )));
    }

    let addrs_bytes = 32 * num_addrs;
    if off + addrs_bytes > raw.len() {
        return Err(PqcError::InvalidV2Transaction(
            "truncated addresses array in v2 message".into(),
        ));
    }
    let mut addresses = Vec::with_capacity(num_addrs);
    for i in 0..num_addrs {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[off + i * 32..off + (i + 1) * 32]);
        addresses.push(addr);
    }
    off += addrs_bytes;

    let cfg_count = config_mask.count_ones() as usize;
    let cfg_bytes = 4 * cfg_count;
    if off + cfg_bytes > raw.len() {
        return Err(PqcError::InvalidV2Transaction(
            "truncated config_values array in v2 message".into(),
        ));
    }
    let mut config_values = Vec::with_capacity(cfg_count);
    for i in 0..cfg_count {
        config_values.push(u32::from_le_bytes(
            raw[off + i * 4..off + (i + 1) * 4].try_into().unwrap(),
        ));
    }
    off += cfg_bytes;

    let ix_hdr_bytes = 4 * num_ix;
    if off + ix_hdr_bytes > raw.len() {
        return Err(PqcError::InvalidV2Transaction(
            "truncated instruction headers in v2 message".into(),
        ));
    }
    let mut ix_headers = Vec::with_capacity(num_ix);
    for i in 0..num_ix {
        let base = off + i * 4;
        let prog_idx = raw[base];
        let acc_len = raw[base + 1] as usize;
        let data_len = u16::from_le_bytes([raw[base + 2], raw[base + 3]]) as usize;
        ix_headers.push((prog_idx, acc_len, data_len));
    }
    off += ix_hdr_bytes;

    let mut instructions = Vec::with_capacity(num_ix);
    for (prog_idx, acc_len, data_len) in ix_headers {
        if off + acc_len + data_len > raw.len() {
            return Err(PqcError::InvalidV2Transaction(
                "truncated instruction payload in v2 message".into(),
            ));
        }
        let account_indices = raw[off..off + acc_len].to_vec();
        off += acc_len;
        let data = raw[off..off + data_len].to_vec();
        off += data_len;
        instructions.push(V2Instruction {
            program_id_index: prog_idx,
            account_indices,
            data,
        });
    }

    let msg = V2Message {
        num_required_signatures: num_req,
        num_readonly_signed_accounts: num_ro_signed,
        num_readonly_unsigned_accounts: num_ro_unsigned,
        config_mask,
        recent_blockhash,
        addresses,
        config_values,
        instructions,
    };
    msg.validate()?;
    Ok((msg, off))
}

/// Serialize a SIMD-0759 v2 transaction and enforce the 8,192-byte cap.
pub fn encode_v2_transaction(tx: &V2Transaction) -> Result<Vec<u8>, PqcError> {
    if tx.signatures.len() != tx.message.num_required_signatures as usize {
        return Err(PqcError::InvalidV2Transaction(format!(
            "expected {} signatures, got {}",
            tx.message.num_required_signatures,
            tx.signatures.len()
        )));
    }
    let mut out = encode_v2_message(&tx.message)?;
    for sig in &tx.signatures {
        out.extend_from_slice(&sig.encode()?);
    }
    if out.len() > V2_MAX_TX_BYTES {
        return Err(PqcError::TransactionTooLarge {
            actual: out.len(),
            limit: V2_MAX_TX_BYTES,
        });
    }
    Ok(out)
}

/// Decode and sanitize a SIMD-0759 v2 transaction from raw wire bytes.
pub fn decode_v2_transaction(raw: &[u8]) -> Result<V2Transaction, PqcError> {
    if raw.len() > V2_MAX_TX_BYTES {
        return Err(PqcError::TransactionTooLarge {
            actual: raw.len(),
            limit: V2_MAX_TX_BYTES,
        });
    }
    let (message, mut off) = decode_v2_message(raw)?;
    let mut signatures = Vec::with_capacity(message.num_required_signatures as usize);
    for _ in 0..message.num_required_signatures {
        if off >= raw.len() {
            return Err(PqcError::InvalidV2Transaction(
                "truncated signatures array in v2 transaction".into(),
            ));
        }
        let scheme = raw[off];
        off += 1;
        if scheme == SCHEME_ED25519 {
            if off + ED25519_SIG_LEN > raw.len() {
                return Err(PqcError::InvalidV2Transaction(
                    "truncated Ed25519 signature in v2 transaction".into(),
                ));
            }
            let sig = raw[off..off + ED25519_SIG_LEN].to_vec();
            off += ED25519_SIG_LEN;
            signatures.push(TypedSignature {
                scheme: SCHEME_ED25519,
                bump: None,
                public_key: Vec::new(),
                signature: sig,
            });
        } else {
            let pqc_scheme = PqcScheme::from_simd0759_scheme_id(scheme)?;
            let needed = 1 + pqc_scheme.public_key_len() + pqc_scheme.signature_len();
            if off + needed > raw.len() {
                return Err(PqcError::InvalidV2Transaction(format!(
                    "truncated {} typed signature in v2 transaction",
                    pqc_scheme.name()
                )));
            }
            let bump = raw[off];
            off += 1;
            let pk = raw[off..off + pqc_scheme.public_key_len()].to_vec();
            off += pqc_scheme.public_key_len();
            let sig = raw[off..off + pqc_scheme.signature_len()].to_vec();
            off += pqc_scheme.signature_len();
            signatures.push(TypedSignature {
                scheme,
                bump: Some(bump),
                public_key: pk,
                signature: sig,
            });
        }
    }
    if off != raw.len() {
        return Err(PqcError::InvalidV2Transaction(format!(
            "trailing bytes after v2 signatures: consumed {}, total {}",
            off,
            raw.len()
        )));
    }
    Ok(V2Transaction {
        message,
        signatures,
    })
}

/// Sign a SIMD-0759 v2 message with 1 or 2 ML-DSA keypairs and return `(tx, wire_bytes)`.
pub fn build_and_sign_v2_transaction(
    message: V2Message,
    signers: &[&MlDsaKeypair],
    deterministic: bool,
) -> Result<(V2Transaction, Vec<u8>), PqcError> {
    message.validate()?;
    if signers.len() != message.num_required_signatures as usize {
        return Err(PqcError::InvalidV2Transaction(format!(
            "expected {} signers, got {}",
            message.num_required_signatures,
            signers.len()
        )));
    }
    let msg_bytes = encode_v2_message(&message)?;
    let mut signatures = Vec::with_capacity(signers.len());
    for (idx, signer) in signers.iter().enumerate() {
        let (pda, bump) = derive_typed_signer_pda(signer.scheme(), signer.public_key())?;
        if message.addresses[idx] != pda {
            return Err(PqcError::InvalidV2Transaction(format!(
                "signer {} typed-signer PDA does not match message.addresses[{}]",
                idx, idx
            )));
        }
        let sig_bytes = signer.sign(&msg_bytes, deterministic)?;
        signatures.push(TypedSignature {
            scheme: signer.scheme().simd0759_scheme_id(),
            bump: Some(bump),
            public_key: signer.public_key().to_vec(),
            signature: sig_bytes,
        });
    }
    let tx = V2Transaction {
        message,
        signatures,
    };
    let wire = encode_v2_transaction(&tx)?;
    Ok((tx, wire))
}

/// Verify all post-quantum typed signatures and PDA bindings in a v2 transaction.
pub fn verify_v2_transaction(tx: &V2Transaction) -> bool {
    let Ok(wire) = encode_v2_transaction(tx) else {
        return false;
    };
    if wire.len() > V2_MAX_TX_BYTES {
        return false;
    }
    let Ok(msg_bytes) = encode_v2_message(&tx.message) else {
        return false;
    };
    for (idx, tsig) in tx.signatures.iter().enumerate() {
        if tsig.scheme == SCHEME_ED25519 {
            return false;
        }
        let Ok(pqc_scheme) = PqcScheme::from_simd0759_scheme_id(tsig.scheme) else {
            return false;
        };
        let Some(bump) = tsig.bump else {
            return false;
        };
        let Ok(derived) = create_typed_signer_address(tsig.scheme, &tsig.public_key, bump) else {
            return false;
        };
        if derived != tx.message.addresses[idx] {
            return false;
        }
        if !verify_signature(pqc_scheme, &tsig.public_key, &msg_bytes, &tsig.signature) {
            return false;
        }
    }
    true
}

/// Decode and verify raw SIMD-0759 v2 wire bytes.
pub fn verify_v2_transaction_bytes(raw: &[u8]) -> bool {
    let Ok(tx) = decode_v2_transaction(raw) else {
        return false;
    };
    verify_v2_transaction(&tx)
}

/// Compute the 64-byte SHA-512 transaction ID over the v2 message bytes.
pub fn v2_transaction_id(tx: &V2Transaction) -> Result<[u8; 64], PqcError> {
    let msg_bytes = encode_v2_message(&tx.message)?;
    let digest = Sha512::digest(&msg_bytes);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Decode raw v2 wire bytes and compute the 64-byte SHA-512 transaction ID.
pub fn v2_transaction_id_from_bytes(raw: &[u8]) -> Result<[u8; 64], PqcError> {
    let tx = decode_v2_transaction(raw)?;
    v2_transaction_id(&tx)
}

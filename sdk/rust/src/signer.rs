//! Chain-agnostic NIST FIPS 204 (ML-DSA-44 and ML-DSA-65) signer core.
//!
//! Uses the `fips204` crate's finalized NIST FIPS 204 implementation rather than
//! hand-rolled lattice primitives. All signing and verification enforce an empty
//! context string (`b""`) per SIMD-0759 and disallow pre-hashed HashML-DSA.
//!
//! **Security notice:** This SDK has NOT been independently audited.

use fips204::ml_dsa_44;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::error::PqcError;

/// Required byte length of deterministic seeds and FIPS 204 `xi` seeds.
pub const SEED_LEN: usize = 32;

/// Strict empty context string enforced by FIPS 204 / SIMD-0759.
pub const EMPTY_CONTEXT: &[u8] = b"";

/// Supported finalized NIST FIPS 204 parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqcScheme {
    MlDsa44,
    MlDsa65,
}

impl PqcScheme {
    pub const fn name(self) -> &'static str {
        match self {
            PqcScheme::MlDsa44 => "ML-DSA-44",
            PqcScheme::MlDsa65 => "ML-DSA-65",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            PqcScheme::MlDsa44 => ml_dsa_44::PK_LEN, // 1312
            PqcScheme::MlDsa65 => ml_dsa_65::PK_LEN, // 1952
        }
    }

    pub const fn secret_key_len(self) -> usize {
        match self {
            PqcScheme::MlDsa44 => ml_dsa_44::SK_LEN, // 2560
            PqcScheme::MlDsa65 => ml_dsa_65::SK_LEN, // 4032
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            PqcScheme::MlDsa44 => ml_dsa_44::SIG_LEN, // 2420
            PqcScheme::MlDsa65 => ml_dsa_65::SIG_LEN, // 3309
        }
    }

    pub const fn key_derive_domain(self) -> &'static [u8] {
        match self {
            PqcScheme::MlDsa44 => b"solana-ml-dsa-44-key-derive-v1",
            PqcScheme::MlDsa65 => b"solana-ml-dsa-65-key-derive-v1",
        }
    }

    pub const fn simd0759_scheme_id(self) -> u8 {
        match self {
            PqcScheme::MlDsa44 => 0x01,
            PqcScheme::MlDsa65 => 0x02,
        }
    }

    pub fn from_simd0759_scheme_id(id: u8) -> Result<Self, PqcError> {
        match id {
            0x01 => Ok(PqcScheme::MlDsa44),
            0x02 => Ok(PqcScheme::MlDsa65),
            other => Err(PqcError::UnsupportedScheme(other)),
        }
    }
}

/// Derive a 32-byte FIPS 204 `xi` seed from a 32-byte master seed per SIMD-0759:
/// `xi = sha256(domain || seed)`.
pub fn derive_xi(scheme: PqcScheme, seed: &[u8]) -> Result<[u8; SEED_LEN], PqcError> {
    if seed.len() != SEED_LEN {
        return Err(PqcError::InvalidSeedLength(seed.len()));
    }
    let mut hasher = Sha256::new();
    hasher.update(scheme.key_derive_domain());
    hasher.update(seed);
    let digest = hasher.finalize();
    let mut out = [0u8; SEED_LEN];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Chain-agnostic post-quantum signer trait.
pub trait PqcSigner {
    fn scheme(&self) -> PqcScheme;
    fn public_key(&self) -> &[u8];
    fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, PqcError>;
    fn sign_hedged(&self, message: &[u8]) -> Result<Vec<u8>, PqcError>;
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}

/// Deterministic NIST FIPS 204 ML-DSA-44 or ML-DSA-65 keypair.
#[derive(Clone)]
pub struct MlDsaKeypair {
    scheme: PqcScheme,
    public_key: Vec<u8>,
    secret_key: Vec<u8>,
}

impl std::fmt::Debug for MlDsaKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaKeypair")
            .field("scheme", &self.scheme)
            .field("public_key_len", &self.public_key.len())
            .field("secret_key", &"<redacted>")
            .finish()
    }
}

impl MlDsaKeypair {
    /// Generate a fresh random keypair using OS entropy.
    pub fn generate(scheme: PqcScheme) -> Result<Self, PqcError> {
        let mut seed = [0u8; SEED_LEN];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(scheme, &seed)
    }

    /// Deterministically derive a keypair from a 32-byte seed per SIMD-0759.
    pub fn from_seed(scheme: PqcScheme, seed: &[u8]) -> Result<Self, PqcError> {
        let xi = derive_xi(scheme, seed)?;
        Self::from_xi(scheme, &xi)
    }

    /// Deterministically derive a keypair directly from a 32-byte FIPS 204 `xi`.
    pub fn from_xi(scheme: PqcScheme, xi: &[u8]) -> Result<Self, PqcError> {
        if xi.len() != SEED_LEN {
            return Err(PqcError::InvalidSeedLength(xi.len()));
        }
        let mut xi_arr = [0u8; SEED_LEN];
        xi_arr.copy_from_slice(xi);
        match scheme {
            PqcScheme::MlDsa44 => {
                let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi_arr);
                Ok(Self {
                    scheme,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
            PqcScheme::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi_arr);
                Ok(Self {
                    scheme,
                    public_key: pk.into_bytes().to_vec(),
                    secret_key: sk.into_bytes().to_vec(),
                })
            }
        }
    }

    /// Construct a keypair from raw serialized public and secret key bytes.
    pub fn from_bytes(
        scheme: PqcScheme,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Result<Self, PqcError> {
        if public_key.len() != scheme.public_key_len() {
            return Err(PqcError::InvalidPublicKeyLength {
                scheme: scheme.name(),
                expected: scheme.public_key_len(),
                actual: public_key.len(),
            });
        }
        if secret_key.len() != scheme.secret_key_len() {
            return Err(PqcError::InvalidSecretKeyLength {
                scheme: scheme.name(),
                expected: scheme.secret_key_len(),
                actual: secret_key.len(),
            });
        }
        Ok(Self {
            scheme,
            public_key,
            secret_key,
        })
    }

    pub fn secret_key(&self) -> &[u8] {
        &self.secret_key
    }

    /// Sign `message` with FIPS 204 empty context string (`b""`).
    /// When `deterministic` is `true`, uses all-zero `rnd` per FIPS 204 deterministic mode.
    pub fn sign(&self, message: &[u8], deterministic: bool) -> Result<Vec<u8>, PqcError> {
        let mut rnd = [0u8; 32];
        if !deterministic {
            OsRng.fill_bytes(&mut rnd);
        }
        match self.scheme {
            PqcScheme::MlDsa44 => {
                let sk_arr: [u8; ml_dsa_44::SK_LEN] = self
                    .secret_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| PqcError::InvalidSecretKeyLength {
                        scheme: self.scheme.name(),
                        expected: ml_dsa_44::SK_LEN,
                        actual: self.secret_key.len(),
                    })?;
                let sk = ml_dsa_44::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|e| PqcError::Crypto(e.to_string()))?;
                let sig = sk
                    .try_sign_with_seed(&rnd, message, EMPTY_CONTEXT)
                    .map_err(|e| PqcError::Crypto(e.to_string()))?;
                Ok(sig.to_vec())
            }
            PqcScheme::MlDsa65 => {
                let sk_arr: [u8; ml_dsa_65::SK_LEN] = self
                    .secret_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| PqcError::InvalidSecretKeyLength {
                        scheme: self.scheme.name(),
                        expected: ml_dsa_65::SK_LEN,
                        actual: self.secret_key.len(),
                    })?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|e| PqcError::Crypto(e.to_string()))?;
                let sig = sk
                    .try_sign_with_seed(&rnd, message, EMPTY_CONTEXT)
                    .map_err(|e| PqcError::Crypto(e.to_string()))?;
                Ok(sig.to_vec())
            }
        }
    }
}

impl PqcSigner for MlDsaKeypair {
    fn scheme(&self) -> PqcScheme {
        self.scheme
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, PqcError> {
        self.sign(message, true)
    }

    fn sign_hedged(&self, message: &[u8]) -> Result<Vec<u8>, PqcError> {
        self.sign(message, false)
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify_signature(self.scheme, &self.public_key, message, signature)
    }
}

/// Verify a FIPS 204 ML-DSA signature strictly under an empty context string (`b""`).
pub fn verify_signature(
    scheme: PqcScheme,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    verify_signature_with_context(scheme, public_key, message, signature, EMPTY_CONTEXT)
}

/// Verify a FIPS 204 ML-DSA signature, rejecting any non-empty context string.
pub fn verify_signature_with_context(
    scheme: PqcScheme,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> bool {
    if !context.is_empty() {
        return false;
    }
    match scheme {
        PqcScheme::MlDsa44 => {
            let Ok(pk_arr) = <[u8; ml_dsa_44::PK_LEN]>::try_from(public_key) else {
                return false;
            };
            let Ok(sig_arr) = <[u8; ml_dsa_44::SIG_LEN]>::try_from(signature) else {
                return false;
            };
            let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            pk.verify(message, &sig_arr, EMPTY_CONTEXT)
        }
        PqcScheme::MlDsa65 => {
            let Ok(pk_arr) = <[u8; ml_dsa_65::PK_LEN]>::try_from(public_key) else {
                return false;
            };
            let Ok(sig_arr) = <[u8; ml_dsa_65::SIG_LEN]>::try_from(signature) else {
                return false;
            };
            let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            pk.verify(message, &sig_arr, EMPTY_CONTEXT)
        }
    }
}

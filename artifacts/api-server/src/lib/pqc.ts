import type { PqcAssessment } from "@workspace/api-zod";

/**
 * Qubnet's authoritative NIST PQC standards matrix and arXiv:2612.13694 curve framing.
 * Strictly separates secp256k1 numerical estimates from Ed25519 qualitative expectations,
 * and distinguishes off-curve Solana PDAs from on-curve Ed25519 keys.
 */
export function buildPqcAssessment(): PqcAssessment {
  return {
    curveAnalysis: {
      curveName: "Ed25519 (edwards25519, RFC 8032)",
      addressIsPublicKey: true,
      pdaOffCurveProtection:
        "Solana Program Derived Addresses (PDAs) are constructed to be off the Ed25519 curve and have no private key. Shor's algorithm cannot recover a PDA private key; PDA security depends instead on the owning program's authorization logic and upgrade authority.",
      arxiv261213694Summary:
        "Khattar et al. (arXiv:2612.13694, Dec 2026) show that priming a networked fleet of fault-tolerant quantum computers splits Shor's discrete-log computation into a reusable pre-key phase and a single windowed point addition post-key phase. Their numerical ~21-second estimate is calculated specifically for secp256k1. The authors explicitly expect similar performance for comparable-size curves including Curve25519/Ed25519 (and address cofactor c=8 via parent-group superpositions), but do not provide a separate Ed25519 machine count or recovery time.",
      secp256k1RecoverySeconds: 21,
      secp256k1QuantumMachines: 13,
      secp256k1ClassicalMachines: 37,
      ed25519EstimateStatus:
        "Qualitatively expected to have comparable complexity to secp256k1 (with cofactor-8 handling), but no Ed25519-specific recovery time is calculated in arXiv:2612.13694. Because Solana wallet addresses are raw Ed25519 public keys exposed at rest, migration cannot wait for an on-spend window.",
      hardwareCaveat:
        "All estimates assume hypothetical fast-clock fault-tolerant superconducting quantum computers (~1 us error-correction cycle, ~10 us reaction time) that do not exist today. They motivate proactive migration planning, not claims of an active exploit.",
    },
    standards: [
      {
        standardId: "NIST FIPS 204",
        algorithm: "ML-DSA (ML-DSA-44 / 65 / 87)",
        role: "signature",
        stateful: false,
        signatureBytes: "2,420 – 4,627 bytes (ML-DSA-44: 2,420 B)",
        publicKeyBytes: "1,312 – 2,592 bytes (ML-DSA-44: 1,312 B)",
        solanaTxFit: "fits_v1_4096",
        auditStatus:
          "Standardized by NIST (FIPS 204). RustCrypto ml-dsa and Solana-specific ML-DSA-44 verifiers (e.g. solana-ml-dsa) currently disclaim independent security audits; non-FIPS TurboSHAKE variants are not FIPS 204 compliant.",
        guidance:
          "Primary stateless post-quantum signature candidate for future Solana authorization. ML-DSA-44 (2,420 B) exceeds Solana's 1,232 B legacy packet limit but fits inside the documented 4,096 B v1 transaction limit once cluster, wallet, and compute-budget support are verified and independently audited.",
      },
      {
        standardId: "NIST SP 800-208",
        algorithm: "XMSS / LMS (Stateful Hash-Based Signatures)",
        role: "signature",
        stateful: true,
        signatureBytes: "~2,500 – 4,963 bytes (parameter-dependent)",
        publicKeyBytes: "64 bytes (root + seed)",
        solanaTxFit: "fits_v1_4096",
        auditStatus:
          "Standardized by NIST SP 800-208 / RFC 8391. Qubnet's bundled XMSS/WOTS+ code is teaching-only, and RustCrypto's xmss crate is pre-release (0.1.0-pre.0) and unaudited.",
        guidance:
          "Compact public keys and hash-only security assumptions, but strictly stateful: reusing a one-time leaf key compromises security. Requires durable, rollback-safe state management and on-chain anti-reuse tracking before any production use.",
      },
      {
        standardId: "NIST FIPS 205",
        algorithm: "SLH-DSA (Stateless Hash-Based Signatures)",
        role: "signature",
        stateful: false,
        signatureBytes: "7,856 – 49,856 bytes",
        publicKeyBytes: "32 – 64 bytes",
        solanaTxFit: "exceeds_v1_4096",
        auditStatus:
          "Standardized by NIST (FIPS 205). RustCrypto slh-dsa warns about high stack usage and lacks an independent audit.",
        guidance:
          "Eliminates one-time signing state, but even its smallest parameter set (7,856 B) exceeds Solana's 4,096 B v1 transaction limit. Unsuitable for single-transaction Solana signature payloads without multi-transaction chunking or off-chain aggregation.",
      },
      {
        standardId: "NIST FIPS 203",
        algorithm: "ML-KEM (Key Encapsulation Mechanism)",
        role: "key_establishment",
        stateful: false,
        signatureBytes: "N/A (Ciphertext: 768 – 1,568 bytes)",
        publicKeyBytes: "800 – 1,568 bytes",
        solanaTxFit: "not_applicable",
        auditStatus:
          "Standardized by NIST (FIPS 203). Not a digital signature algorithm.",
        guidance:
          "Used for encrypted key establishment and confidentiality (e.g., encrypted off-chain backups or RPC transport), NOT for authorizing Solana transactions. Do not confuse ML-KEM with transaction-signing PQC migration.",
      },
    ],
    solanaLimits: {
      legacyTxBytes: 1232,
      v1TxBytes: 4096,
      note: "Solana's standard legacy transaction packet limit is 1,232 bytes; Solana documentation specifies a 4,096-byte v1 transaction format. Post-quantum signature adoption requires end-to-end validation of transaction size, account overhead, compute units, and wallet signing support.",
    },
  };
}

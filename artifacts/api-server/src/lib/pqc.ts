import type { PqcAssessment } from "@workspace/api-zod";

/**
 * Qubnet's authoritative NIST PQC standards matrix, Solana PQ roadmap
 * (Anza / Solana Foundation Dec 2026), Blueshift Vector schemes, and
 * arXiv:2612.13694 curve framing.
 */
export function buildPqcAssessment(): PqcAssessment {
  return {
    curveAnalysis: {
      curveName: "Ed25519 (edwards25519, RFC 8032 / SIMD-0376)",
      addressIsPublicKey: true,
      pdaOffCurveProtection:
        "Solana Program Derived Addresses (PDAs) are constructed to be off the Ed25519 curve and have no private key. Shor's algorithm cannot recover a PDA private key; PDA security depends instead on the owning program's authorization logic and upgrade authority.",
      arxiv261213694Summary:
        "Khattar et al. (arXiv:2612.13694) estimate ~21 seconds for networked secp256k1 recovery only, assuming hypothetical fast-clock fault-tolerant hardware. This is not an experimental result.",
      secp256k1RecoverySeconds: 21,
      secp256k1QuantumMachines: 13,
      secp256k1ClassicalMachines: 37,
      ed25519EstimateStatus:
        "Curve25519/Ed25519 performance is expected to be qualitatively similar with cofactor-8 handling. The paper provides no Ed25519-specific recovery time. Standard Solana wallet addresses expose the public key at rest.",
      hardwareCaveat:
        "No such fault-tolerant network has been demonstrated. These estimates inform migration planning, not a current compromise.",
    },
    standards: [
      {
        standardId: "NIST FIPS 206 (Draft)",
        algorithm: "FN-DSA / Falcon-512 (Lattice)",
        role: "signature",
        stateful: false,
        signatureBytes: "666 bytes (zero-padded compressed)",
        publicKeyBytes: "897 bytes (1,024 B prepared on-chain)",
        solanaTxFit: "fits_v1_4096",
        auditStatus:
          "NIST FN-DSA draft standard. Used in Anza's live 18.4k TPS Agave PQ prototype cluster, the demo PQ key registry, and Blueshift Vector (solana-falcon512, ~170k CU advance; verify-only port, no independent audit).",
        guidance:
          "Most compact post-quantum signature scheme on Solana: fits comfortably inside both legacy (1,232 B) for simple txs and v1 (4,096 B) for complex txs. A hash-based backup adds a second mathematical family.",
      },
      {
        standardId: "NIST FIPS 204",
        algorithm: "ML-DSA (ML-DSA-44 / 65 / 87)",
        role: "signature",
        stateful: false,
        signatureBytes: "2,420 – 4,627 bytes (ML-DSA-44: 2,420 B)",
        publicKeyBytes: "1,312 – 2,592 bytes (ML-DSA-44: 1,312 B)",
        solanaTxFit: "fits_v1_4096",
        auditStatus:
          "Finalized NIST federal standard (FIPS 204). Used by the demo PQ key registry and live in Blueshift Vector (solana-ml-dsa, ~262k CU advance, 21,932 B account); Solana verifiers currently lack independent audits.",
        guidance:
          "Primary finalized stateless lattice signature standard. ML-DSA-44 (2,420 B) exceeds Solana's 1,232 B legacy limit and fits inside v1 (4,096 B) when static account counts stay within budget (note: v1 does not support ALTs). That assumes the 1,312 B public key is already stored on-chain; carrying it too uses 3,732 B and leaves 364 B for everything else.",
      },
      {
        standardId: "Solana / Vector (DKKW25)",
        algorithm: "Winternitz & Generalized XMSS (Keccak-256)",
        role: "signature",
        stateful: true,
        signatureBytes: "849 B (Winternitz) / 1,037 B (XMSS h=8)",
        publicKeyBytes: "41 bytes",
        solanaTxFit: "fits_v1_4096",
        auditStatus:
          "Deployed on-chain via Blueshift Vector (solana-winternitz / solana-xmss). Not compatible with RFC 8391 / NIST SP 800-208; unaudited and strictly stateful.",
        guidance:
          "Compact hash-only security with no lattice assumptions. Strictly stateful: a broadcast signature burns its key or leaf even if the transaction fails or expires; re-signing a different digest under one leaf drops forgery to ~2^45 Keccak-256 hashes.",
      },
      {
        standardId: "NIST SP 800-208",
        algorithm: "XMSS / LMS (RFC 8391 Stateful Hash-Based)",
        role: "signature",
        stateful: true,
        signatureBytes: "~2,500 – 4,963 bytes (parameter-dependent)",
        publicKeyBytes: "64 bytes (root + seed)",
        solanaTxFit: "fits_v1_4096",
        auditStatus:
          "Standardized by NIST SP 800-208 / RFC 8391. Quantumglow's consensus scheme Ax is modeled on XMSS. Qubnet's bundled XMSS code is teaching-only; RustCrypto xmss is pre-release and unaudited.",
        guidance:
          "Conservative hash-only security assumptions. Requires durable, rollback-safe leaf state management and on-chain anti-reuse tracking before any production wallet use.",
      },
      {
        standardId: "NIST FIPS 205",
        algorithm: "SLH-DSA (Stateless Hash-Based Signatures)",
        role: "signature",
        stateful: false,
        signatureBytes: "7,856 – 49,856 bytes (128s: 7,856 B)",
        publicKeyBytes: "32 – 64 bytes (128s: 32 B)",
        solanaTxFit: "exceeds_v1_4096",
        auditStatus:
          "Finalized NIST federal standard (FIPS 205). Used as the hash-based option in the demo PQ key registry; RustCrypto slh-dsa warns of high stack usage and is unaudited.",
        guidance:
          "Zero signing state and pure hash-function assumptions, making it the strongest hedge against lattice cryptanalysis. Even SLH-DSA-128s (7,856 B) exceeds today's 4,096 B v1 cap, motivating Anza's planned post-4,096 B transaction size increase.",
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
          "Finalized NIST federal standard (FIPS 203). Used in Anza's Agave PQ prototype cluster for validator-to-validator transport key exchange alongside Falcon authentication.",
        guidance:
          "Used for encrypted key establishment and validator/RPC transport confidentiality, NOT for authorizing Solana user transactions.",
      },
    ],
    solanaLimits: {
      legacyTxBytes: 1232,
      v1TxBytes: 4096,
      note: "Solana legacy/v0 transactions cap at 1,232 bytes. Transaction v1 (SIMD-0385, live on Mainnet since epoch 1035 / Sept 2026) raises the limit to 4,096 bytes and embeds compute, heap, loaded-data, and priority-fee limits in the message header — however, v1 transactions do NOT support Address Lookup Tables (ALTs). Solana's roadmap targets 8 KB in January 2027 and 12 KB in February 2027.",
    },
    registryStatus:
      "Do not register anything yet. The PQ key registry is an unaudited demo with no fixed program ID. SIMD-0782, a separate proposal that would have used it for a Q-Day cutover, was closed without merging on 22 Dec 2026. Treat any site, message or person asking you to register keys, or for a seed phrase, as a likely scam.",
    solanaRoadmap: [
      {
        phase: "Shipped",
        title: "Transaction v1 (SIMD-0385) & Agave PQ Prototype",
        target: "Sept – Dec 2026",
        status: "live",
        detail:
          "4,096 B v1 transactions went live at epoch 1035. Anza's 8-validator Agave PQ prototype runs Falcon-512 txs/gossip, Ax consensus votes, and ML-KEM transport at ~18,400 TPS.",
      },
      {
        phase: "Phase 1 — Assets",
        title: "PQ Signatures, Key Registry + Larger Tx Cap",
        target: "February 2027",
        status: "planned",
        detail:
          "A proposed registry would let wallets commit a 32-byte Merkle root of backup keys (Falcon-512, ML-DSA-44, SLH-DSA-128s). Today it is an unaudited demo: do not register anything yet.",
      },
      {
        phase: "Phase 1 — Recovery",
        title: "Ed25519-PoKoS Seed-Derived Migration",
        target: "Q1 2027",
        status: "prototype",
        detail:
          "Zero-knowledge proof (~400 kB, ~55 ms) proves knowledge of a wallet's SHA-512 seed so seed-derived Ed25519 accounts can bind PQ keys without changing addresses, even post-Q-day. Non-seed imported keys require a separate migration.",
      },
      {
        phase: "Consensus safety",
        title: "Post-quantum finality (SIMD-0772)",
        target: "February 2027",
        status: "planned",
        detail:
          "Adds ML-DSA-44 finality votes beside Alpenglow so a finalized block cannot be reverted even if elliptic-curve cryptography is broken.",
      },
      {
        phase: "Phase 2 — Liveness",
        title: "Quantumglow Consensus (BLS12-381 -> Ax)",
        target: "End of 2027",
        status: "planned",
        detail:
          "Replaces Alpenglow's BLS12-381 validator consensus votes with Ax (a hash-based XMSS-family scheme) and migrates Stake and Vote accounts to post-quantum identities.",
      },
    ],
    aiThreatNote:
      "Dual Quantum + AI Threat (Nov-Dec 2026): Anthropic's Nov 30, 2026 AI-discovered lattice cryptanalysis shows an asymptotically faster quantum attack on structured lattices (Falcon / ML-DSA family). While concrete cost remains far too large to threaten current parameters today and does not affect Ed25519, BLS12-381, or hash-based schemes, it prompted the Dec 1 NSA advisory, Dec 2 joint tech statement, and interest in keeping both lattice and hash-based (SLH-DSA) options rather than relying on one mathematical family.",
  };
}

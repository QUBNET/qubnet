# qubnet-pqc (Python SDK)

Standalone NIST FIPS 204 (**ML-DSA-44** and **ML-DSA-65**) post-quantum transaction signing SDK for Solana, completely decoupled from the read-only `qubnet` chain scanners and quantum simulation demos.

## Important Notices

- **Audit status:** This SDK has **not** been independently audited. Do not use it to custody live Mainnet funds without an independent security review.
- **Stock Solana Ed25519 fee-payer requirement:** On stock Solana today (without forking Agave), every transaction still requires an Ed25519 fee payer. The `solana_v1` adapter protects program-level actions with an on-chain ML-DSA-44 public key account and signature payload that fits inside Solana's 4,096-byte Transaction v1 limit alongside an Ed25519 fee payer or relayer.
- **SIMD-0759 draft status:** SIMD-0759 (*Typed Transaction Signers*) is an unmerged Solana Improvement Document in **Idea/draft** status. Scheme `0x01` (ML-DSA-44) is defined in the draft; scheme `0x02` (ML-DSA-65) is provided here as a forward-compatible SDK extension. Wire formats, scheme identifiers, and SHA-512 transaction ID rules may change prior to validator activation.

## Installation

```bash
pip install -e sdk/python
```

Runtime dependencies are minimal: `dilithium-py>=1.5.1` (finalized NIST FIPS 204) and `base58>=2.1.1`. No `qiskit` or scanner dependencies are required.

## Quickstart

### 1. Deterministic FIPS 204 key derivation, signing, and verification

```python
from qubnet_pqc import MlDsaKeypair, PqcScheme, verify_signature

seed = bytes([0x11]) * 32
kp = MlDsaKeypair.from_seed(seed, scheme=PqcScheme.ML_DSA_44)
sig = kp.sign(b"hello post-quantum world", deterministic=True)
assert verify_signature(PqcScheme.ML_DSA_44, kp.public_key, b"hello post-quantum world", sig)
```

All signing and verification enforce an empty context string (`b""`) per FIPS 204 and SIMD-0759.

### 2. Stock Solana Transaction v1 (4,096 B) ML-DSA-44 program authorization

```python
from qubnet_pqc import (
    MlDsaKeypair, PqcScheme,
    build_register_pubkey_ix, build_authorize_ix, verify_authorize_ix,
)

kp = MlDsaKeypair.from_seed(bytes([0x11]) * 32, scheme=PqcScheme.ML_DSA_44)
program_id = bytes([0xAA]) * 32
authority_account = bytes([0xBB]) * 32

# Tag 4: Register the 1,312-byte ML-DSA-44 public key in a program-owned account
register_ix = build_register_pubkey_ix(kp.public_key, bump=253)

# Tag 5: Sign a domain-separated, replay-protected action intent (fits in 4,096 B v1 tx)
auth_ix = build_authorize_ix(
    kp, program_id, authority_account, counter=0, intent=b"transfer:1000000"
)
assert verify_authorize_ix(auth_ix, kp.public_key, program_id, authority_account, expected_counter=0)
```

Wrap `register_ix` or `auth_ix` in a standard Solana Transaction v1 signed by an Ed25519 fee payer or relayer.

### 3. Draft SIMD-0759 v2 typed-signer transactions (version byte 130, 8,192 B cap)

```python
from qubnet_pqc import (
    MlDsaKeypair, PqcScheme, SYSTEM_PROGRAM_ID,
    V2Instruction, V2Message,
    derive_typed_signer_pda, build_and_sign_v2_transaction,
    decode_v2_transaction, verify_v2_transaction, v2_transaction_id,
)

kp = MlDsaKeypair.from_seed(bytes([0x11]) * 32, scheme=PqcScheme.ML_DSA_44)
signer_pda, bump = derive_typed_signer_pda(PqcScheme.ML_DSA_44, kp.public_key)

msg = V2Message(
    num_required_signatures=1,
    num_readonly_signed_accounts=0,
    num_readonly_unsigned_accounts=1,
    recent_blockhash=bytes([0xCC]) * 32,
    addresses=(signer_pda, bytes([0xDD]) * 32, SYSTEM_PROGRAM_ID),
    instructions=(V2Instruction(program_id_index=2, account_indices=(0, 1), data=b"transfer"),),
)
tx, wire = build_and_sign_v2_transaction(msg, [kp])
assert verify_v2_transaction(wire)
tx_id = v2_transaction_id(wire)  # 64-byte SHA-512 over message bytes
```

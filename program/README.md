# Qubnet hybrid-account program

A native Solana program (Rust) for the SHRINCSnet-style hybrid account: an
ed25519 ECC leaf, a hash-based PQ leaf, and a one-way tripwire.

**Not compiled or audited in this session.** The XMSS verifier is a faithful port
of `qubnet/pqsig.py`, and the client's serialization round-trips against the
shared Python verifier, but the on-chain behaviour must be confirmed on a
validator.

## Instructions

| Tag | Name | Accounts | Effect |
| --- | --- | --- | --- |
| 0 | `Init` | state PDA (w) | Store ed25519 key, PQ root; enable ECC leaf |
| 1 | `AuthorizeEcc` | state PDA (w), Instructions sysvar | Verify ed25519 via the precompile at ix 0; rejected if tripwire fired |
| 2 | `AuthorizePq` | state PDA (w) | Verify XMSS signature in-program against the stored root |
| 3 | `Trip` | state PDA (w) | Verify a PQ signature, then disable the ECC leaf for good |

## Build and test

```bash
# build
cd program
cargo build-sbf

# run a local validator and deploy
solana-test-validator            # in another terminal
solana program deploy target/deploy/qubnet_hybrid.so
```

Build the instruction data with `client/qubnet_client.py`, wrap it in a
transaction (solana-py or @solana/web3.js), and send it.

## Two things to measure first

1. **Compute units.** `AuthorizePq` and `Trip` run many SHA-256 syscalls (67
   WOTS+ chains, up to 15 hashes each, plus the Merkle path). Request extra CUs:
   `set_compute_unit_limit(1_400_000)`. Measure the real cost on devnet; if it is
   too high, switch the PQ leaf to lean.directory's leanSig.
2. **Transaction size.** A PQ instruction is ~2,345 bytes. That exceeds the
   legacy 1,232-byte limit, so use **Transaction v1** (4,096-byte limit).

## Fire the tripwire early

`Trip` is a planned migration step, not an alarm. Khattar et al.
(arXiv:2612.13694) estimate a networked quantum fleet could recover a secp256k1
key in about 21 seconds (their estimate, on assumed hardware; no ed25519 figure
is given). A switch pulled after an attack is seen would be too late.

## ed25519 leaf

`AuthorizeEcc` does not verify ed25519 itself. Solana's native precompile does,
as a separate instruction at index 0 of the same transaction. The program reads
the Instructions sysvar and confirms that precompile signed the expected message
under the account's stored key. Add that precompile instruction client-side.

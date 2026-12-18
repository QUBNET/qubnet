# Qubnet

A SHRINCSnet-style quantum-exposure toolkit for Solana, Bitcoin and Ethereum.
(`qubnet` is the Python package; Qubnet is the project.) It borrows SHRINCSnet's
theme — a test network for post-quantum signatures, with a hybrid account that
carries a quantum-safe leaf and a breakable elliptic-curve leaf — and applies it
to Solana.

**It is read-only and defensive.** It classifies how exposed Solana accounts are
to a *future* quantum attacker, demonstrates period finding on a tiny factoring
example in a quantum simulator (or IBM hardware), and shows the hash-based fix.
The factoring demo is not an elliptic-curve attack circuit. **It never recovers a private
key, forges a signature, or moves funds, and it cannot.** No quantum computer
today can break ed25519; the quantum parts here are a mechanism demo and a
resource estimate, not an attack.

## The core finding

On Solana, an address *is* its ed25519 public key. There is no public-key hashing
the way Bitcoin hides a key behind an address until the coins are spent. So every
funded ordinary account has its public key on-chain from the first moment —
permanently harvestable by a "harvest now, decrypt later" attacker. That is the
exposure a post-quantum migration has to close. Program Derived Addresses (PDAs)
are off the curve and have no private key, so they are not key-breakable.

## Three chains, three exposure rules

| Chain | Curve | When the public key becomes public | Scanner input |
| --- | --- | --- | --- |
| Solana | ed25519 | Always: the address is the key | address, lamports |
| Bitcoin | secp256k1 | Taproot (bc1p) and P2PK: always. Other types: at first spend | address, balance, has it spent |
| Ethereum | secp256k1 | At the account's first sent transaction | address, balance, nonce, is it a contract |

Exposure classes for Bitcoin and Ethereum:

- `EXPOSED_AT_REST`: the key is public and funds are there. Harvestable now.
- `HASHED_ON_SPEND_RISK`: the key is hidden behind a hash, but shows in the
  mempool when the owner spends. This is the on-spend window.
- `NO_KEY`: an Ethereum contract. Scan its owner or admin keys instead.
- `EXPOSED_EMPTY` / `HASHED_EMPTY`: nothing at stake now.

## The networked-attack paper

Khattar, Zalcman, Ekera, Babbush and Gidney (arXiv:2612.13694, December 2026)
estimate that 13 quantum-networked or 37 classically-networked machines could
recover a secp256k1 key in about 21 seconds, lifting on-spend attack success on
Bitcoin from about 61% to about 96% and extending it to Ethereum. Those are the
paper's own estimates on assumed hardware, for secp256k1 only; it gives no
separate Ed25519 machine count or recovery time. The paper discusses
Curve25519/Ed25519 as qualitatively similar, but its 21-second figure and
derived block counts do not apply to Solana. `python -m qubnet estimate --fleet`
prints the estimates and their scope. The design consequence: a tripwire cannot
be reactive. Migrate, or pre-arm it, early.

## Install

Install only the base package for offline scanning and estimates:

```bash
python -m pip install .
```

Optional dependency groups:

```bash
# Tests and development
python -m pip install -e ".[dev]"

# Run the tiny Shor demo locally with Qiskit Aer
python -m pip install ".[aer]"
python -m qubnet shor

# Use IBM Quantum hardware (requires your separately saved IBM account)
python -m pip install ".[ibm]"
python -m qubnet shor --ibm
```

`dev` installs pytest only; `aer` installs Qiskit and its Aer simulator;
`ibm` installs Qiskit and the IBM Runtime client. Scanning does not install or
import any quantum-computing packages. Shor supports only modulus `N=15` and
bases `a=2, 7, 8, 11, 13`; other inputs are rejected before optional backends
are imported.

## Separate web workspace

The React/Vite web app lives in `artifacts/qubnet-web/` and has its own
artifact-managed preview workflow. It is independent of the Python CLI sample
scan workflow; this scaffold does not connect a wallet or manage assets.

## Standalone PQC Transaction Signing SDKs

Reusable Python and Rust post-quantum transaction signing SDKs (finalized NIST
FIPS 204 **ML-DSA-44** and **ML-DSA-65**) live independently from the read-only
chain scanners and quantum demos:

- `sdk/python/` (`qubnet-pqc`) — Python SDK with zero `qiskit` dependency
- `sdk/rust/` (`qubnet-pqc`) — Rust crate using `fips204`, `sha2`, and `curve25519-dalek`
- `sdk/vectors/` — Deterministic cross-language conformance vectors verified byte-for-byte in both languages

Both SDKs support stock Solana Transaction v1 (4,096 B) ML-DSA-44 program
authorization (wrapped by an Ed25519 fee payer or relayer, matching Tags 4–5 in
`program/`) and draft SIMD-0759 v2 typed-signer transactions (version byte 130,
8,192 B cap, off-curve System Program PDAs, SHA-512 transaction IDs). See
`sdk/python/README.md` and `sdk/rust/README.md` for audit status, Ed25519
fee-payer requirements, and SIMD-0759 draft notices.

## Commands

```bash
# Classify accounts by quantum exposure (offline, from a JSON file)
python -m qubnet scan samples/accounts.json

# Bitcoin and Ethereum (sample balances are illustrative, not real)
python -m qubnet scan samples/btc.json --chain btc
python -m qubnet scan samples/eth.json --chain eth

# Rough Shor resource heuristic for 255-bit Ed25519
python -m qubnet estimate

# Networked secp256k1 fleet estimate per arXiv:2612.13694
python -m qubnet estimate --fleet

# A genuine but tiny Shor run (factors 15) on the Aer simulator
python -m qubnet shor

# The same tiny circuit on real IBM hardware (needs your account, see below)
python -m qubnet shor --ibm

# Hybrid account: PQ leaf + ECC leaf + one-way tripwire
python -m qubnet hybrid-demo
```

Each chain also has a live lookup that reads public data: `fetch_account`
(Solana RPC), `fetch_btc` (Esplora API) and `fetch_eth` (an Ethereum JSON-RPC
URL you supply). Run it on your own machine;
this repo's sample file lets you test the classifier with no network.

## Modules

| File | What it is |
| --- | --- |
| `curve.py` | ed25519 point decompression: on-curve (has a key) vs off-curve (PDA) |
| `scan.py` | the read-only Solana exposure classifier and summary |
| `btc.py` | Bitcoin: address-type decoding (base58, bech32, bech32m) and exposure rules |
| `eth.py` | Ethereum: EIP-55 validation, EOA vs contract, exposure rules |
| `keccak.py` | pure-Python Keccak-256 for Ethereum checksums |
| `quantum.py` | Shor resource estimate, networked-fleet estimate, tiny Shor demo (Aer or IBM) |
| `pqsig.py` | a minimal WOTS+/XMSS hash-based signature — the safe leaf |
| `hybrid.py` | a SHRINCSnet-style hybrid account with a tripwire |
| `cli.py` | the command line |
| `program/` | the Solana hybrid-account program (Rust) + build/test notes |
| `client/qubnet_client.py` | builds the program's instruction data from a PQ signature |

## The safe leaf and lean.directory

`pqsig.py` is a short, readable XMSS for teaching. For production, use
[lean.directory](https://lean.directory)'s **leanSig** — a Rust XMSS library built
for Ethereum's post-quantum consensus and tested across client teams — or an
RFC 8391 / NIST SP 800-208 XMSS/LMS library. Hash-based keys are **stateful**:
each one-time leaf signs exactly once, and reuse is catastrophic. This toolkit
tracks the index and refuses to sign past it; a real deployment must manage that
state carefully.

## Running on IBM Quantum

`shor --ibm` runs the same tiny circuit on real hardware at
<https://quantum.cloud.ibm.com/>. You supply your own account; the tool never
sees or stores credentials.

```python
from qiskit_ibm_runtime import QiskitRuntimeService
QiskitRuntimeService.save_account(channel="ibm_quantum", token="YOUR_TOKEN")
```

Then `python -m qubnet shor --ibm`. On real hardware, noise usually smears the
result, which is itself the lesson: today's machines cannot even cleanly factor
15, let alone touch a 255-bit key.

## Tests

```bash
python -m pip install -e ".[dev]" -e sdk/python
python -m pytest tests/ -q
```

The root package's `dev` extra provides pytest; `sdk/python` is needed for the
cross-language SDK tests. The test suite checks quantum parameter validation
without requiring either quantum extra. Run `python -m qubnet shor` after
installing `.[aer]` to exercise the simulator path.

## What this is not

- Not a key-recovery tool. It reads public data and classifies it.
- Not a trading system.
- Not audited. The signature code is a teaching implementation.

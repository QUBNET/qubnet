# Qubnet

Qubnet is a read-only Python toolkit for classifying quantum exposure in Solana, Bitcoin, and Ethereum accounts. The original Python CLI and Rust program remain separate from the new React/Vite web artifact.

## Run & Operate

- `python -m qubnet scan samples/accounts.json` — run the offline Solana sample scan
- `python -m pytest tests/ -q` — run the Python tests
- `pnpm run typecheck` — check the JavaScript workspace
- The `Qubnet sample scan` workflow runs the CLI sample scan.
- The `artifacts/qubnet-web: web` workflow serves the separate web artifact.

- `SOLANA_RPC_URL` (secret, optional) — dedicated Mainnet RPC for the web API; falls back to the public endpoint. `SOLANA_RPC_MAX_RPS` overrides request pacing (default 8, public 4).

## Where things live

- `qubnet/` — Python CLI and chain classification modules
- `sdk/python/` and `sdk/rust/` — standalone FIPS 204 (ML-DSA-44/65) transaction signing SDKs for Solana v1 authorization and draft SIMD-0759 v2 transactions
- `samples/` and `tests/` — sample scan inputs and Python tests
- `program/` and `client/` — Rust Solana program (including Tags 4–5 ML-DSA-44 verification) and its Python instruction client
- `artifacts/qubnet-web/` — independent React/Vite web app scaffold
- `artifacts/`, `lib/`, and `scripts/` — pnpm workspace and shared scaffold

## Architecture decisions

- The Python CLI and Rust program are preserved in their original languages.
- The web app is a separate workspace artifact; it does not replace or launch the CLI.
- This migration adds no wallet connection, vault behavior, asset movement, or backend integration.

## Product

The CLI demonstrates read-only quantum-exposure classification and sample scans. The web artifact is reserved for separate wallet-client work.

## Gotchas

- Keep the Python sample-scan workflow available when changing the workspace run button.
- Use the artifact-managed web workflow to preview the React/Vite app.

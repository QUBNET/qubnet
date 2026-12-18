"""Command line for qubnet.

    python -m qubnet scan     samples/accounts.json
    python -m qubnet estimate
    python -m qubnet shor      [--ibm]
    python -m qubnet hybrid-demo
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import (classify, scan_accounts, summarize, resource_estimate,
               distributed_estimate, shor_demo, HybridAccount, scan_btc, scan_eth)


def _cmd_scan_other(args, records) -> None:
    if args.chain == "btc":
        reports = scan_btc(records)
        amount = lambda r: f"{r.balance_sats / 1e8:.8f} BTC"
        unit, total = "btc_at_rest", lambda rs: round(sum(r.balance_sats for r in rs) / 1e8, 8)
    else:
        reports = scan_eth(records)
        amount = lambda r: f"{r.balance_wei / 1e18:.4f} ETH"
        unit, total = "eth_at_rest", lambda rs: round(sum(r.balance_wei for r in rs) / 1e18, 6)
    buckets: dict[str, int] = {}
    for r in reports:
        buckets[r.exposure] = buckets.get(r.exposure, 0) + 1
        print(f"  {r.exposure:21} {r.kind:8} {r.address:62} {amount(r):>20}  {r.note}")
    at_rest = [r for r in reports if r.exposure == "EXPOSED_AT_REST"]
    on_spend = [r for r in reports if r.exposure == "HASHED_ON_SPEND_RISK"]
    print()
    print(json.dumps({
        "chain": reports[0].chain if reports else args.chain,
        "accounts_scanned": len(reports),
        "exposed_at_rest_count": len(at_rest),
        unit: total(at_rest),
        "on_spend_risk_count": len(on_spend),
        "by_exposure": buckets,
    }, indent=2))


def _cmd_scan(args) -> None:
    with open(args.path) as f:
        accounts = json.load(f)
    if args.chain != "sol":
        _cmd_scan_other(args, accounts)
        return
    reports = scan_accounts(accounts)
    for r in reports:
        sol = f"{r.lamports / 1e9:.4f} SOL  " if r.lamports else ""
        print(f"  {r.exposure:16} {r.address:44} {sol}{r.note}")
    print()
    print(json.dumps(summarize(reports), indent=2))


def _cmd_estimate(args) -> None:
    if args.fleet:
        print(json.dumps(distributed_estimate(), indent=2))
        return
    e = resource_estimate(args.bits)
    print(json.dumps({
        "target": e.target,
        "classical_bits": e.classical_bits,
        "logical_qubits_needed": e.logical_qubits_needed,
        "toffoli_gates_needed": f"{e.toffoli_gates_needed:.2e}",
        "today_best_physical_qubits": e.today_best_physical_qubits,
        "verdict": e.verdict,
        "source": e.source,
        "source_scope": e.source_scope,
        "assumptions": e.assumptions,
    }, indent=2))


def _cmd_shor(args) -> None:
    backend = "ibm" if args.ibm else "aer"
    print(f"Running tiny Shor on {backend} ...", file=sys.stderr)
    print(json.dumps(shor_demo(backend=backend), indent=2))


def _cmd_hybrid(args) -> None:
    ed = os.urandom(32)
    acct = HybridAccount.generate(ed, pq_height=4)
    print("commitment:", acct.address_commitment())
    msg = b"transfer 1 SOL to Alice"
    auth = acct.authorize_pq(msg)
    print("PQ-signed, verifies:", acct.verify(msg, auth))
    print("ECC leaf accepted (precompile says ok):",
          acct.verify(msg, {"leaf": "ecc"}, ed25519_ok=True))
    acct.trip()
    print("after tripwire, ECC leaf accepted:",
          acct.verify(msg, {"leaf": "ecc"}, ed25519_ok=True))
    print("after tripwire, PQ leaf still verifies:", acct.verify(msg, auth))


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="qubnet")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="classify accounts from a JSON file")
    s.add_argument("path")
    s.add_argument("--chain", choices=["sol", "btc", "eth"], default="sol")
    s.set_defaults(func=_cmd_scan)

    e = sub.add_parser("estimate", help="rough Shor resource heuristic for Ed25519")
    e.add_argument("--bits", type=int, choices=[255], default=255,
                   help="curve size in bits (only 255-bit Ed25519 is modeled)")
    e.add_argument("--fleet", action="store_true",
                   help="networked-attack latency per arXiv:2612.13694")
    e.set_defaults(func=_cmd_estimate)

    sh = sub.add_parser("shor", help="tiny Shor demo (simulator or --ibm)")
    sh.add_argument("--ibm", action="store_true")
    sh.set_defaults(func=_cmd_shor)

    h = sub.add_parser("hybrid-demo", help="hybrid account + tripwire demo")
    h.set_defaults(func=_cmd_hybrid)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

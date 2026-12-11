"""qubnet: a SHRINCSnet-style quantum-exposure toolkit for Solana.

Read-only, defensive. It classifies how exposed Solana accounts are to a future
quantum attacker, demonstrates the threat on a quantum simulator (or IBM
hardware), and shows the hash-based fix via a hybrid account. It never recovers
a private key or moves funds.
"""

from .curve import is_on_curve
from .scan import classify, scan_accounts, summarize, fetch_account, AccountReport
from .quantum import resource_estimate, distributed_estimate, shor_demo, Estimate
from .btc import classify_btc, scan_btc, fetch_btc, address_type, BtcReport
from .eth import classify_eth, scan_eth, fetch_eth, is_valid_address, EthReport
from .keccak import keccak256
from .pqsig import XmssKey, xmss_verify, WotsKey, wots_verify
from .hybrid import HybridAccount

__all__ = [
    "is_on_curve", "classify", "scan_accounts", "summarize", "fetch_account",
    "AccountReport", "resource_estimate", "distributed_estimate", "shor_demo",
    "Estimate", "classify_btc", "scan_btc", "fetch_btc", "address_type",
    "BtcReport", "classify_eth", "scan_eth", "fetch_eth", "is_valid_address",
    "EthReport", "keccak256",
    "XmssKey", "xmss_verify", "WotsKey", "wots_verify", "HybridAccount",
]

"""Offline tests. Run: python -m pytest tests/ -q  (from the qsol/ dir)."""

import base58
import pytest

from qubnet import (is_on_curve, classify, scan_accounts, summarize,
                       XmssKey, xmss_verify, WotsKey, wots_verify,
                       HybridAccount, resource_estimate)


def test_off_curve_value_detected():
    # Find a 32-byte value that is genuinely off the curve (as a PDA is).
    # ~50% of random strings decompress; we search for one that does not.
    import os
    off = None
    for _ in range(64):
        cand = os.urandom(32)
        if not is_on_curve(cand):
            off = cand
            break
    assert off is not None and is_on_curve(off) is False


def test_known_wallet_on_curve():
    # A real token-account style address that is a valid ed25519 point.
    raw = base58.b58decode("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM")
    assert is_on_curve(raw) is True


def test_classify_buckets():
    r = classify("GDDMwNyyx8uB6zrqwBFHjLLG3TBYk2F8Az4yrQC5RzMp", 5_000)
    assert r.on_curve in (True, False)
    assert r.exposure in {"ON_CURVE_FUNDED", "ON_CURVE_EMPTY", "OFF_CURVE_PDA"}


def test_summary_counts():
    accts = [
        {"address": "11111111111111111111111111111111", "lamports": 1},
        {"address": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", "lamports": 2_000_000},
    ]
    s = summarize(scan_accounts(accts))
    assert s["accounts_scanned"] == 2


def test_wots_sign_verify():
    k = WotsKey.generate()
    sig = k.sign(b"hello")
    assert wots_verify(k.public_root(), k.seed, b"hello", sig)
    assert not wots_verify(k.public_root(), k.seed, b"tampered", sig)


def test_xmss_sign_verify_and_index():
    k = XmssKey.generate(height=3)  # 8 one-time leaves
    msg = b"transfer 1 SOL"
    sig = k.sign(msg)
    assert sig["index"] == 0
    assert xmss_verify(k.root, msg, sig)
    sig2 = k.sign(b"second message")
    assert sig2["index"] == 1
    assert xmss_verify(k.root, b"second message", sig2)


def test_xmss_exhaustion():
    k = XmssKey.generate(height=1)  # only 2 leaves
    k.sign(b"a"); k.sign(b"b")
    with pytest.raises(RuntimeError):
        k.sign(b"c")


def test_hybrid_tripwire():
    import os
    acct = HybridAccount.generate(os.urandom(32), pq_height=2)
    msg = b"pay"
    auth = acct.authorize_pq(msg)
    assert acct.verify(msg, auth) is True
    assert acct.verify(msg, {"leaf": "ecc"}, ed25519_ok=True) is True
    acct.trip()
    assert acct.verify(msg, {"leaf": "ecc"}, ed25519_ok=True) is False  # disabled
    assert acct.verify(msg, auth) is True  # PQ leaf survives


def test_resource_estimate_shape():
    e = resource_estimate(255)
    assert e.logical_qubits_needed > 1000
    assert e.today_best_physical_qubits < e.logical_qubits_needed * 1000
    assert "arXiv:1706.06752" in e.source
    assert "not a quoted" in e.source_scope


def test_resource_estimate_rejects_unsupported_curve_sizes():
    import pytest
    for value in (0, 256, -1, 255.0, True):
        with pytest.raises(ValueError, match="must be 255"):
            resource_estimate(value)

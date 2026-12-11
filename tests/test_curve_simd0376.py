"""Tests for SIMD-0376 Ed25519 small-order torsion & non-canonical encoding checks."""

from qubnet.curve import P, inspect_ed25519_point, is_on_curve, is_small_order


def test_identity_point_is_small_order_torsion():
    # Identity point (0, 1) encoded in little-endian: 0x01 followed by 31 zero bytes
    identity = (1).to_bytes(32, "little")
    info = inspect_ed25519_point(identity)
    assert info["on_curve"] is True
    assert info["canonical_encoding"] is True
    assert info["is_small_order"] is True
    assert info["status"] == "small_order_torsion"
    assert is_small_order(identity) is True
    assert is_on_curve(identity) is True


def test_order_two_point_is_small_order_torsion():
    # Order-2 point (0, -1) = (0, P - 1)
    order2 = (P - 1).to_bytes(32, "little")
    info = inspect_ed25519_point(order2)
    assert info["on_curve"] is True
    assert info["is_small_order"] is True
    assert info["status"] == "small_order_torsion"


def test_non_canonical_y_encoding_flagged():
    # y = P (non-canonical: y >= P, rejected by SIMD-0376)
    non_canonical = P.to_bytes(32, "little")
    info = inspect_ed25519_point(non_canonical)
    assert info["on_curve"] is False
    assert info["canonical_encoding"] is False
    assert info["is_small_order"] is False
    assert info["status"] == "non_canonical_encoding"
    assert is_on_curve(non_canonical) is False


def test_canonical_basepoint_is_prime_order():
    # RFC 8032 Ed25519 basepoint B has y = 4 * 5^-1 mod P
    y_b = (4 * pow(5, P - 2, P)) % P
    b_bytes = y_b.to_bytes(32, "little")
    info = inspect_ed25519_point(b_bytes)
    assert info["on_curve"] is True
    assert info["canonical_encoding"] is True
    assert info["is_small_order"] is False
    assert info["status"] == "canonical_on_curve"
    assert is_small_order(b_bytes) is False

"""ed25519 point math, just enough to tell a Solana address apart.

Every Solana address is 32 bytes. A normal wallet address is a *compressed
ed25519 public key*: a real point on the curve, with a matching private key
somewhere. A Program Derived Address (PDA) is deliberately chosen to be
*off the curve*, so no private key exists for it at all.

That distinction is the whole game for quantum exposure:

  - on-curve  -> a private key exists, and Shor's algorithm could in principle
                 recover it from the public key (which on Solana is the address
                 itself, public from the first moment the account is funded).
  - off-curve -> no private key exists, so there is nothing for Shor to find.
                 A PDA is controlled by its owning program, not by a keypair.

This module only *reads and classifies* public data. It does not and can not
recover any private key.
"""

from __future__ import annotations

# Curve25519 / ed25519 constants (RFC 8032).
P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P  # curve parameter d
I = pow(2, (P - 1) // 4, P)                # sqrt(-1) mod p


def _recover_x(y: int, sign: int) -> int | None:
    """Return an x such that (x, y) is on the curve, or None if none exists."""
    if y >= P:
        return None
    # x^2 = (y^2 - 1) / (d*y^2 + 1)
    yy = (y * y) % P
    u = (yy - 1) % P
    v = (D * yy + 1) % P
    xx = (u * pow(v, P - 2, P)) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if (x * x - xx) % P != 0:
        return None  # not a square -> point is not on the curve
    if (x & 1) != sign:
        x = (P - x) % P
    return x


def _ed_add(p1: tuple[int, int], p2: tuple[int, int]) -> tuple[int, int]:
    """Twisted Edwards point addition on Ed25519 (a = -1)."""
    x1, y1 = p1
    x2, y2 = p2
    x1x2 = (x1 * x2) % P
    y1y2 = (y1 * y2) % P
    dx1x2y1y2 = (D * x1x2 * y1y2) % P
    x3 = ((x1 * y2 + y1 * x2) * pow((1 + dx1x2y1y2) % P, P - 2, P)) % P
    y3 = ((y1y2 + x1x2) * pow((1 - dx1x2y1y2) % P, P - 2, P)) % P
    return (x3, y3)


def _is_small_order_point(x: int, y: int) -> bool:
    """True if 8 * P == (0, 1) (the 8-torsion subgroup rejected by SIMD-0376)."""
    p2 = _ed_add((x, y), (x, y))
    p4 = _ed_add(p2, p2)
    p8 = _ed_add(p4, p4)
    return p8 == (0, 1)


def inspect_ed25519_point(pubkey_bytes: bytes) -> dict[str, object]:
    """Inspect a 32-byte Solana address under RFC 8032 + SIMD-0376 rules.

    Distinguishes:
      - canonical_on_curve: prime-order Ed25519 public key
      - small_order_torsion: one of the 8 small-order torsion points (rejected by SIMD-0376)
      - non_canonical_encoding: y >= P (rejected by SIMD-0376)
      - off_curve_pda: genuine off-curve Program Derived Address
    """
    if len(pubkey_bytes) != 32:
        raise ValueError("ed25519 keys are 32 bytes")
    y = int.from_bytes(pubkey_bytes, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1

    if y >= P:
        return {
            "on_curve": False,
            "canonical_encoding": False,
            "is_small_order": False,
            "status": "non_canonical_encoding",
        }

    x = _recover_x(y, sign)
    if x is None:
        return {
            "on_curve": False,
            "canonical_encoding": True,
            "is_small_order": False,
            "status": "off_curve_pda",
        }

    if _is_small_order_point(x, y):
        return {
            "on_curve": True,
            "canonical_encoding": True,
            "is_small_order": True,
            "status": "small_order_torsion",
        }

    return {
        "on_curve": True,
        "canonical_encoding": True,
        "is_small_order": False,
        "status": "canonical_on_curve",
    }


def is_small_order(pubkey_bytes: bytes) -> bool:
    """True if the 32-byte key decodes to one of Ed25519's 8 small-order torsion points."""
    return bool(inspect_ed25519_point(pubkey_bytes)["is_small_order"])


def is_on_curve(pubkey_bytes: bytes) -> bool:
    """True if the 32-byte value decodes to a valid ed25519 point.

    On-curve means a keypair can exist for it (an ordinary wallet).
    Off-curve means it can only be a PDA (program-controlled, no key).
    """
    return bool(inspect_ed25519_point(pubkey_bytes)["on_curve"])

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


def is_on_curve(pubkey_bytes: bytes) -> bool:
    """True if the 32-byte value decodes to a valid ed25519 point.

    On-curve means a keypair can exist for it (an ordinary wallet).
    Off-curve means it can only be a PDA (program-controlled, no key).
    """
    if len(pubkey_bytes) != 32:
        raise ValueError("ed25519 keys are 32 bytes")
    y = int.from_bytes(pubkey_bytes, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    return _recover_x(y, sign) is not None

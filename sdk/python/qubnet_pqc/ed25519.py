"""Standalone Ed25519 point decompression check for PDA derivation.

Kept self-contained inside ``qubnet_pqc`` so the signing SDK has zero dependency
on the read-only ``qubnet`` scanner package.
"""

from __future__ import annotations

# Curve25519 / Ed25519 constants (RFC 8032).
P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)


def _recover_x(y: int, sign: int) -> int | None:
    yy = (y * y) % P
    u = (yy - 1) % P
    v = (D * yy + 1) % P
    xx = (u * pow(v, P - 2, P)) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if (x * x - xx) % P != 0:
        return None
    if (x & 1) != sign:
        x = (P - x) % P
    return x


def is_on_curve(pubkey_bytes: bytes) -> bool:
    """Return True if the 32-byte value decompresses to an Ed25519 curve point.

    Matches ``curve25519_dalek::edwards::CompressedEdwardsY::decompress().is_some()``
    used by Solana's ``create_program_address`` / ``find_program_address``.
    """
    if len(pubkey_bytes) != 32:
        raise ValueError("Ed25519 public keys must be exactly 32 bytes")
    raw = int.from_bytes(pubkey_bytes, "little")
    sign = (raw >> 255) & 1
    y = (raw & ((1 << 255) - 1)) % P
    return _recover_x(y, sign) is not None

"""Chain-agnostic NIST FIPS 204 (ML-DSA-44 and ML-DSA-65) signer core.

Uses ``dilithium-py``'s finalized NIST FIPS 204 implementation rather than
hand-rolled lattice primitives. All signing and verification enforce an empty
context string (``b""``) per SIMD-0759 and disallow pre-hashed HashML-DSA.

Security notice:
    This SDK has NOT been independently audited. Use for development,
    conformance testing, and post-quantum prototyping.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65

SEED_LEN = 32
EMPTY_CONTEXT = b""


class PqcError(ValueError):
    """Base error for PQC signing, encoding, and verification failures."""


class PqcScheme(str, Enum):
    """Supported finalized NIST FIPS 204 parameter sets."""

    ML_DSA_44 = "ML-DSA-44"
    ML_DSA_65 = "ML-DSA-65"

    @property
    def public_key_len(self) -> int:
        return 1312 if self is PqcScheme.ML_DSA_44 else 1952

    @property
    def secret_key_len(self) -> int:
        return 2560 if self is PqcScheme.ML_DSA_44 else 4032

    @property
    def signature_len(self) -> int:
        return 2420 if self is PqcScheme.ML_DSA_44 else 3309

    @property
    def key_derive_domain(self) -> bytes:
        if self is PqcScheme.ML_DSA_44:
            # Exact domain string specified by SIMD-0759.
            return b"solana-ml-dsa-44-key-derive-v1"
        return b"solana-ml-dsa-65-key-derive-v1"

    @property
    def simd0759_scheme_id(self) -> int:
        if self is PqcScheme.ML_DSA_44:
            return 0x01
        return 0x02

    @classmethod
    def from_simd0759_scheme_id(cls, scheme_id: int) -> "PqcScheme":
        if scheme_id == 0x01:
            return cls.ML_DSA_44
        if scheme_id == 0x02:
            return cls.ML_DSA_65
        raise PqcError(f"Unsupported FIPS 204 SIMD-0759 scheme id: 0x{scheme_id:02x}")


def _backend(scheme: PqcScheme):
    return ML_DSA_44 if scheme is PqcScheme.ML_DSA_44 else ML_DSA_65


def derive_xi(scheme: PqcScheme, seed: bytes) -> bytes:
    """Derive a 32-byte FIPS 204 ``xi`` seed from a 32-byte master seed.

    Follows SIMD-0759:
        ``xi = sha256(domain || seed)``
    """
    if len(seed) != SEED_LEN:
        raise PqcError(f"Seed must be {SEED_LEN} bytes, got {len(seed)}")
    return hashlib.sha256(scheme.key_derive_domain + seed).digest()


@runtime_checkable
class PqcSigner(Protocol):
    """Chain-agnostic post-quantum signer protocol."""

    @property
    def scheme(self) -> PqcScheme: ...

    @property
    def public_key(self) -> bytes: ...

    def sign(self, message: bytes, *, deterministic: bool = True) -> bytes: ...

    def verify(self, message: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True)
class MlDsaKeypair:
    """Deterministic NIST FIPS 204 ML-DSA-44 or ML-DSA-65 keypair."""

    scheme: PqcScheme
    public_key: bytes
    secret_key: bytes

    def __post_init__(self) -> None:
        if len(self.public_key) != self.scheme.public_key_len:
            raise PqcError(
                f"{self.scheme.value} public key must be {self.scheme.public_key_len} bytes, "
                f"got {len(self.public_key)}"
            )
        if len(self.secret_key) != self.scheme.secret_key_len:
            raise PqcError(
                f"{self.scheme.value} secret key must be {self.scheme.secret_key_len} bytes, "
                f"got {len(self.secret_key)}"
            )

    @classmethod
    def generate(cls, scheme: PqcScheme = PqcScheme.ML_DSA_44) -> "MlDsaKeypair":
        """Generate a fresh random keypair using OS entropy."""
        return cls.from_seed(os.urandom(SEED_LEN), scheme=scheme)

    @classmethod
    def from_seed(
        cls,
        seed: bytes,
        scheme: PqcScheme = PqcScheme.ML_DSA_44,
    ) -> "MlDsaKeypair":
        """Deterministically derive a keypair from a 32-byte seed per SIMD-0759.

        Computes ``xi = sha256(domain || seed)`` then ``ML-DSA.KeyGen_internal(xi)``
        (FIPS 204 Algorithm 6).
        """
        xi = derive_xi(scheme, seed)
        return cls.from_xi(xi, scheme=scheme)

    @classmethod
    def from_xi(
        cls,
        xi: bytes,
        scheme: PqcScheme = PqcScheme.ML_DSA_44,
    ) -> "MlDsaKeypair":
        """Deterministically derive a keypair directly from a 32-byte FIPS 204 ``xi``."""
        if len(xi) != SEED_LEN:
            raise PqcError(f"FIPS 204 xi seed must be {SEED_LEN} bytes, got {len(xi)}")
        pk, sk = _backend(scheme)._keygen_internal(xi)
        return cls(scheme=scheme, public_key=pk, secret_key=sk)

    def sign(self, message: bytes, *, deterministic: bool = True) -> bytes:
        """Sign ``message`` under FIPS 204 with an empty context string (``b""``)."""
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise PqcError("Message must be bytes-like")
        sig = _backend(self.scheme).sign(
            self.secret_key,
            bytes(message),
            ctx=EMPTY_CONTEXT,
            deterministic=deterministic,
        )
        if len(sig) != self.scheme.signature_len:
            raise PqcError(f"Unexpected signature length {len(sig)}")
        return sig

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify ``signature`` over ``message`` with this keypair's public key."""
        return verify_signature(self.scheme, self.public_key, message, signature)


def keygen_from_seed(
    seed: bytes,
    scheme: PqcScheme = PqcScheme.ML_DSA_44,
) -> MlDsaKeypair:
    """Convenience function to derive a deterministic ML-DSA keypair from a 32-byte seed."""
    return MlDsaKeypair.from_seed(seed, scheme=scheme)


def verify_signature(
    scheme: PqcScheme,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    context: bytes = EMPTY_CONTEXT,
) -> bool:
    """Verify a FIPS 204 ML-DSA signature, strictly enforcing an empty context string."""
    if context != EMPTY_CONTEXT:
        return False
    if len(public_key) != scheme.public_key_len:
        return False
    if len(signature) != scheme.signature_len:
        return False
    try:
        return bool(
            _backend(scheme).verify(
                bytes(public_key),
                bytes(message),
                bytes(signature),
                ctx=EMPTY_CONTEXT,
            )
        )
    except Exception:
        return False

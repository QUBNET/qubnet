"""A SHRINCSnet-style hybrid account for Solana.

SHRINCSnet's wallet receives to a P2MR address whose script tree has a
post-quantum leaf and an elliptic-curve leaf. We mirror that idea for Solana as
a *design*: an account authorized by EITHER leaf, with a tripwire that can
disable the breakable leaf once a quantum threat is credible.

  - PQ leaf:  a hash-based (XMSS / leanSig) public root. Quantum-safe.
  - ECC leaf: the ordinary ed25519 key. Convenient today, breakable later.
  - Tripwire: a one-way switch that turns off the ECC leaf, leaving only the
              PQ leaf in control. The safe analogue of SHRINCS' P-521 tripwire.

The tripwire must be fired AHEAD of a credible threat, never in response to an
attack in progress. Khattar et al. (arXiv:2612.13694) estimate that a networked
fleet could recover a secp256k1 key in about 21 seconds. A switch that waits to
see an attack loses that race, so treat the tripwire as a planned migration
step, or pre-arm it.

On Solana this maps naturally onto a small program with a PDA vault: the program
checks the PQ signature in-program (e.g. with lean.directory's leanSig verifier)
and the ed25519 signature via the native ed25519 precompile, and honours the
tripwire flag. This module builds and verifies the *authorization object* so the
logic can be tested end to end off-chain before any program is written.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .pqsig import XmssKey, xmss_verify


def _h(*p: bytes) -> bytes:
    m = hashlib.sha256()
    for x in p:
        m.update(x)
    return m.digest()


@dataclass
class HybridAccount:
    ed25519_pubkey: bytes          # 32-byte ordinary Solana key (the ECC leaf)
    pq_root: bytes                 # XMSS Merkle root (the PQ leaf)
    ecc_enabled: bool = True       # tripwire: False means ECC leaf disabled
    _pq_key: XmssKey | None = field(default=None, repr=False)

    @classmethod
    def generate(cls, ed25519_pubkey: bytes, pq_height: int = 4) -> "HybridAccount":
        key = XmssKey.generate(height=pq_height)
        acct = cls(ed25519_pubkey=ed25519_pubkey, pq_root=key.root)
        acct._pq_key = key
        return acct

    def address_commitment(self) -> str:
        """A single commitment over both leaves and the tripwire state.

        Like SHRINCSnet's script-tree root: one value that binds the whole
        account. (A real deployment would also mix in the program id and a
        version tag.)
        """
        flag = b"\x01" if self.ecc_enabled else b"\x00"
        return _h(b"hybrid-v1", self.ed25519_pubkey, self.pq_root, flag).hex()

    def trip(self) -> None:
        """Fire the tripwire: disable the breakable ed25519 leaf for good."""
        self.ecc_enabled = False

    # --- authorization ---

    def authorize_pq(self, message: bytes) -> dict:
        if self._pq_key is None:
            raise RuntimeError("no private PQ key held here")
        return {"leaf": "pq", "sig": self._pq_key.sign(message)}

    def verify(self, message: bytes, auth: dict,
               ed25519_ok: bool | None = None) -> bool:
        """Verify an authorization against this account's rules.

        PQ leaf: verified here against the XMSS root.
        ECC leaf: ed25519 verification is delegated (on Solana, to the native
                  precompile). Pass the precompile's result as ed25519_ok. If the
                  tripwire has fired, the ECC leaf is rejected no matter what.
        """
        if auth["leaf"] == "pq":
            return xmss_verify(self.pq_root, message, auth["sig"])
        if auth["leaf"] == "ecc":
            if not self.ecc_enabled:
                return False
            return bool(ed25519_ok)
        return False

"""A minimal hash-based signature (WOTS+ and a small XMSS tree).

This is the *safe leaf* of the hybrid account: a signature whose security rests
only on SHA-256, which no quantum algorithm is known to break outright (Grover
only halves the work, so 256-bit hashes keep ~128-bit post-quantum strength).

This is a teaching implementation, kept short and readable. For production,
use lean.directory's leanSig (a Rust XMSS library built for Ethereum's
post-quantum consensus) or an RFC 8391 / NIST SP 800-208 XMSS/LMS library.
A hash-based key is STATEFUL: each one-time key signs exactly once, and reuse
is catastrophic. Real libraries manage that state for you; this one tracks an
index and refuses to sign past it.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

W = 16          # Winternitz parameter (chain length)
N = 32          # hash output bytes
LOG_W = 4       # bits per chain
MSG_CHAINS = 64  # 256-bit digest / 4 bits
CKSUM_CHAINS = 3
CHAINS = MSG_CHAINS + CKSUM_CHAINS  # 67 WOTS+ chains


def _h(*parts: bytes) -> bytes:
    m = hashlib.sha256()
    for p in parts:
        m.update(p)
    return m.digest()


def _chain(x: bytes, start: int, steps: int, seed: bytes, idx: int) -> bytes:
    """Walk the WOTS+ hash chain `steps` times from position `start`."""
    out = x
    for i in range(start, start + steps):
        out = _h(seed, idx.to_bytes(2, "big"), i.to_bytes(1, "big"), out)
    return out


def _digest_to_chainvals(digest: bytes) -> list[int]:
    vals = []
    for byte in digest:
        vals.append(byte >> 4)
        vals.append(byte & 0xF)
    checksum = sum(W - 1 - v for v in vals)
    vals.append((checksum >> 8) & 0xF)
    vals.append((checksum >> 4) & 0xF)
    vals.append(checksum & 0xF)
    return vals


@dataclass
class WotsKey:
    """A single one-time WOTS+ key."""
    seed: bytes
    sk: list[bytes]
    pk: list[bytes] = field(default_factory=list)

    @classmethod
    def generate(cls) -> "WotsKey":
        seed = os.urandom(N)
        sk = [os.urandom(N) for _ in range(CHAINS)]
        pk = [_chain(sk[i], 0, W - 1, seed, i) for i in range(CHAINS)]
        return cls(seed=seed, sk=sk, pk=pk)

    def public_root(self) -> bytes:
        return _h(b"wots-pk", self.seed, *self.pk)

    def sign(self, message: bytes) -> list[bytes]:
        vals = _digest_to_chainvals(_h(message))
        return [_chain(self.sk[i], 0, vals[i], self.seed, i) for i in range(CHAINS)]


def wots_verify(root: bytes, seed: bytes, message: bytes, sig: list[bytes]) -> bool:
    vals = _digest_to_chainvals(_h(message))
    pk = [_chain(sig[i], vals[i], W - 1 - vals[i], seed, i) for i in range(CHAINS)]
    return _h(b"wots-pk", seed, *pk) == root


@dataclass
class XmssKey:
    """A small XMSS tree: 2^height one-time keys under one Merkle root.

    The Merkle root is the long-lived public key. Each signature spends one
    leaf and is bound to its leaf index, so the state counter must advance.
    """
    height: int
    leaves: list[WotsKey]
    tree: list[list[bytes]]
    next_index: int = 0

    @classmethod
    def generate(cls, height: int = 4) -> "XmssKey":
        count = 1 << height
        leaves = [WotsKey.generate() for _ in range(count)]
        level = [lf.public_root() for lf in leaves]
        tree = [level]
        while len(level) > 1:
            level = [_h(b"node", level[i], level[i + 1]) for i in range(0, len(level), 2)]
            tree.append(level)
        return cls(height=height, leaves=leaves, tree=tree)

    @property
    def root(self) -> bytes:
        return self.tree[-1][0]

    def remaining(self) -> int:
        return len(self.leaves) - self.next_index

    def sign(self, message: bytes) -> dict:
        if self.remaining() <= 0:
            raise RuntimeError("XMSS key exhausted: every one-time leaf is used")
        idx = self.next_index
        self.next_index += 1
        leaf = self.leaves[idx]
        wsig = leaf.sign(message)
        auth = []
        node = idx
        for level in range(self.height):
            sibling = node ^ 1
            auth.append(self.tree[level][sibling])
            node >>= 1
        return {
            "index": idx,
            "wots_sig": wsig,
            "wots_seed": leaf.seed,
            "auth_path": auth,
        }


def xmss_verify(root: bytes, message: bytes, sig: dict) -> bool:
    idx = sig["index"]
    wsig = sig["wots_sig"]
    seed = sig["wots_seed"]
    vals = _digest_to_chainvals(_h(message))
    pk = [_chain(wsig[i], vals[i], W - 1 - vals[i], seed, i) for i in range(CHAINS)]
    node = _h(b"wots-pk", seed, *pk)
    pos = idx
    for sibling in sig["auth_path"]:
        if pos & 1:
            node = _h(b"node", sibling, node)
        else:
            node = _h(b"node", node, sibling)
        pos >>= 1
    return node == root

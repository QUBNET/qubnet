"""SIMD-0759 v2 typed-signer transaction adapter (ML-DSA-44 and ML-DSA-65).

Implements the draft SIMD-0759 Typed Transaction Signers proposal extending
SIMD-0385 Transaction v1:
  - Version byte: ``130`` (``0x82``)
  - Max wire size: ``8,192`` bytes
  - Max signers enforced by this SDK: ``2``
  - Off-curve ``typed-signer`` System Program PDA derivation:
      ``sha256(b"typed-signer" || scheme_u8 || sha256(public_key) || bump_u8 || SYSTEM_PROGRAM_ID || b"ProgramDerivedAddress")``
  - Deterministic 64-byte transaction ID: ``SHA-512(message_bytes)``

Scheme identifiers:
  - ``0x00``: Ed25519 (0 B bump, 0 B pk, 64 B sig) — SIMD-0759 draft
  - ``0x01``: ML-DSA-44 (1 B bump, 1,312 B pk, 2,420 B sig) — SIMD-0759 draft
  - ``0x02``: ML-DSA-65 (1 B bump, 1,952 B pk, 3,309 B sig) — forward-compatible SDK extension

Draft status notice:
    SIMD-0759 is an unmerged Solana Improvement Document in Idea/draft status.
    Wire layout, scheme IDs beyond ``0x01``, and transaction ID rules may change
    before any validator activation.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from .ed25519 import is_on_curve
from .signer import MlDsaKeypair, PqcError, PqcScheme, verify_signature

V2_VERSION_BYTE = 130  # 0x82
V2_MAX_TX_BYTES = 8192
V2_MAX_SIGNERS = 2
V2_MAX_ADDRESSES = 64
V2_MAX_INSTRUCTIONS = 64

SYSTEM_PROGRAM_ID = bytes(32)  # 11111111111111111111111111111111
PDA_MARKER = b"ProgramDerivedAddress"
TYPED_SIGNER_SEED = b"typed-signer"

SCHEME_ED25519 = 0x00
SCHEME_ML_DSA_44 = 0x01
SCHEME_ML_DSA_65 = 0x02

ED25519_SIG_LEN = 64


def create_typed_signer_address(scheme: int, public_key: bytes, bump: int) -> bytes:
    """Compute a SIMD-0759 typed-signer System Program PDA and assert it is off-curve."""
    pqc_scheme = PqcScheme.from_simd0759_scheme_id(scheme)
    if len(public_key) != pqc_scheme.public_key_len:
        raise PqcError(
            f"Public key length {len(public_key)} does not match scheme 0x{scheme:02x} "
            f"(expected {pqc_scheme.public_key_len})"
        )
    if not (0 <= bump <= 255):
        raise PqcError("bump must be in [0, 255]")
    pk_hash = hashlib.sha256(public_key).digest()
    candidate = hashlib.sha256(
        TYPED_SIGNER_SEED
        + bytes([scheme])
        + pk_hash
        + bytes([bump])
        + SYSTEM_PROGRAM_ID
        + PDA_MARKER
    ).digest()
    if is_on_curve(candidate):
        raise PqcError("Derived typed-signer address lies on the Ed25519 curve")
    return candidate


def derive_typed_signer_pda(scheme: PqcScheme | int, public_key: bytes) -> tuple[bytes, int]:
    """Derive the canonical off-curve SIMD-0759 ``typed-signer`` PDA and bump.

    Searches bumps from 255 down to 0 (matching Solana's ``find_program_address``)
    and returns ``(address_32_bytes, canonical_bump)``.
    """
    scheme_id = scheme.simd0759_scheme_id if isinstance(scheme, PqcScheme) else scheme
    pqc_scheme = PqcScheme.from_simd0759_scheme_id(scheme_id)
    if len(public_key) != pqc_scheme.public_key_len:
        raise PqcError(
            f"Public key length {len(public_key)} does not match {pqc_scheme.value} "
            f"(expected {pqc_scheme.public_key_len})"
        )
    pk_hash = hashlib.sha256(public_key).digest()
    for bump in range(255, -1, -1):
        candidate = hashlib.sha256(
            TYPED_SIGNER_SEED
            + bytes([scheme_id])
            + pk_hash
            + bytes([bump])
            + SYSTEM_PROGRAM_ID
            + PDA_MARKER
        ).digest()
        if not is_on_curve(candidate):
            return candidate, bump
    raise PqcError("Failed to find an off-curve typed-signer PDA in bumps [0..255]")


@dataclass(frozen=True)
class V2Instruction:
    """Single compiled instruction in a SIMD-0385 / SIMD-0759 v2 message."""

    program_id_index: int
    account_indices: tuple[int, ...]
    data: bytes

    def __post_init__(self) -> None:
        if not (0 <= self.program_id_index <= 255):
            raise PqcError("program_id_index must fit in u8")
        if len(self.account_indices) > 255:
            raise PqcError("instruction cannot reference more than 255 accounts")
        for idx in self.account_indices:
            if not (0 <= idx <= 255):
                raise PqcError("account index must fit in u8")
        if len(self.data) > 0xFFFF:
            raise PqcError("instruction data exceeds u16 maximum")


@dataclass(frozen=True)
class V2Message:
    """SIMD-0759 v2 transaction message (SIMD-0385 layout with version byte 130)."""

    num_required_signatures: int
    num_readonly_signed_accounts: int
    num_readonly_unsigned_accounts: int
    recent_blockhash: bytes
    addresses: tuple[bytes, ...]
    instructions: tuple[V2Instruction, ...]
    config_mask: int = 0
    config_values: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if not (1 <= self.num_required_signatures <= V2_MAX_SIGNERS):
            raise PqcError(
                f"num_required_signatures must be in [1, {V2_MAX_SIGNERS}], "
                f"got {self.num_required_signatures}"
            )
        if not (0 <= self.num_readonly_signed_accounts <= self.num_required_signatures):
            raise PqcError("num_readonly_signed_accounts exceeds num_required_signatures")
        if len(self.addresses) > V2_MAX_ADDRESSES:
            raise PqcError(f"Too many addresses: {len(self.addresses)} > {V2_MAX_ADDRESSES}")
        if len(self.addresses) < self.num_required_signatures:
            raise PqcError("addresses length cannot be smaller than num_required_signatures")
        unsigned_count = len(self.addresses) - self.num_required_signatures
        if not (0 <= self.num_readonly_unsigned_accounts <= unsigned_count):
            raise PqcError("num_readonly_unsigned_accounts exceeds unsigned account count")
        if len(self.recent_blockhash) != 32:
            raise PqcError("recent_blockhash must be 32 bytes")
        if not (0 <= self.config_mask <= 0xFFFFFFFF):
            raise PqcError("config_mask must fit in u32")
        expected_cfg = bin(self.config_mask).count("1")
        if len(self.config_values) != expected_cfg:
            raise PqcError(
                f"config_values count ({len(self.config_values)}) must match "
                f"popcount(config_mask) ({expected_cfg})"
            )
        for v in self.config_values:
            if not (0 <= v <= 0xFFFFFFFF):
                raise PqcError("each config_value must fit in u32")
        for addr in self.addresses:
            if len(addr) != 32:
                raise PqcError("every account address must be 32 bytes")
        if len(self.instructions) > V2_MAX_INSTRUCTIONS:
            raise PqcError(
                f"Too many instructions: {len(self.instructions)} > {V2_MAX_INSTRUCTIONS}"
            )
        n_addrs = len(self.addresses)
        for ix in self.instructions:
            if ix.program_id_index >= n_addrs:
                raise PqcError("instruction program_id_index out of range")
            for acc in ix.account_indices:
                if acc >= n_addrs:
                    raise PqcError("instruction account index out of range")


@dataclass(frozen=True)
class TypedSignature:
    """One typed signature row in a SIMD-0759 v2 transaction."""

    scheme: int
    signature: bytes
    bump: int | None = None
    public_key: bytes = b""

    def __post_init__(self) -> None:
        if self.scheme == SCHEME_ED25519:
            if self.bump is not None or len(self.public_key) != 0:
                raise PqcError("Ed25519 typed signature must not carry bump or public_key")
            if len(self.signature) != ED25519_SIG_LEN:
                raise PqcError(f"Ed25519 signature must be {ED25519_SIG_LEN} bytes")
        else:
            pqc_scheme = PqcScheme.from_simd0759_scheme_id(self.scheme)
            if self.bump is None or not (0 <= self.bump <= 255):
                raise PqcError("Post-quantum typed signature requires a u8 bump")
            if len(self.public_key) != pqc_scheme.public_key_len:
                raise PqcError(
                    f"{pqc_scheme.value} public_key must be {pqc_scheme.public_key_len} bytes"
                )
            if len(self.signature) != pqc_scheme.signature_len:
                raise PqcError(
                    f"{pqc_scheme.value} signature must be {pqc_scheme.signature_len} bytes"
                )

    def encode(self) -> bytes:
        if self.scheme == SCHEME_ED25519:
            return bytes([SCHEME_ED25519]) + self.signature
        assert self.bump is not None
        return bytes([self.scheme, self.bump]) + self.public_key + self.signature


@dataclass(frozen=True)
class V2Transaction:
    """Complete SIMD-0759 v2 transaction."""

    message: V2Message
    signatures: tuple[TypedSignature, ...]

    def __post_init__(self) -> None:
        if len(self.signatures) != self.message.num_required_signatures:
            raise PqcError(
                f"Expected {self.message.num_required_signatures} signatures, "
                f"got {len(self.signatures)}"
            )


def encode_v2_message(message: V2Message) -> bytes:
    """Serialize a SIMD-0759 v2 message (bytes signed by every signer)."""
    out = bytearray()
    out.append(V2_VERSION_BYTE)
    out.append(message.num_required_signatures)
    out.append(message.num_readonly_signed_accounts)
    out.append(message.num_readonly_unsigned_accounts)
    out.extend(struct.pack("<I", message.config_mask))
    out.extend(message.recent_blockhash)
    out.append(len(message.instructions))
    out.append(len(message.addresses))
    for addr in message.addresses:
        out.extend(addr)
    for val in message.config_values:
        out.extend(struct.pack("<I", val))
    for ix in message.instructions:
        out.extend(
            struct.pack(
                "<BBH",
                ix.program_id_index,
                len(ix.account_indices),
                len(ix.data),
            )
        )
    for ix in message.instructions:
        out.extend(bytes(ix.account_indices))
        out.extend(ix.data)
    return bytes(out)


def decode_v2_message(raw: bytes) -> tuple[V2Message, int]:
    """Decode a SIMD-0759 v2 message prefix from ``raw``, returning ``(message, offset)``."""
    if len(raw) < 42:
        raise PqcError(f"v2 message too short: {len(raw)} bytes")
    if len(raw) > V2_MAX_TX_BYTES:
        raise PqcError(
            f"v2 transaction exceeds maximum size ({len(raw)} > {V2_MAX_TX_BYTES} bytes)"
        )
    if raw[0] != V2_VERSION_BYTE:
        raise PqcError(
            f"Expected SIMD-0759 v2 version byte {V2_VERSION_BYTE}, got {raw[0]}"
        )
    num_req = raw[1]
    num_ro_signed = raw[2]
    num_ro_unsigned = raw[3]
    config_mask = struct.unpack_from("<I", raw, 4)[0]
    recent_blockhash = bytes(raw[8:40])
    num_ix = raw[40]
    num_addrs = raw[41]
    off = 42

    if num_addrs > V2_MAX_ADDRESSES:
        raise PqcError(f"Too many addresses: {num_addrs}")
    if num_ix > V2_MAX_INSTRUCTIONS:
        raise PqcError(f"Too many instructions: {num_ix}")

    addrs_bytes = 32 * num_addrs
    if off + addrs_bytes > len(raw):
        raise PqcError("Truncated addresses array in v2 message")
    addresses = tuple(
        bytes(raw[off + i * 32 : off + (i + 1) * 32]) for i in range(num_addrs)
    )
    off += addrs_bytes

    cfg_count = bin(config_mask).count("1")
    cfg_bytes = 4 * cfg_count
    if off + cfg_bytes > len(raw):
        raise PqcError("Truncated config_values array in v2 message")
    config_values = tuple(
        struct.unpack_from("<I", raw, off + i * 4)[0] for i in range(cfg_count)
    )
    off += cfg_bytes

    ix_hdr_bytes = 4 * num_ix
    if off + ix_hdr_bytes > len(raw):
        raise PqcError("Truncated instruction headers in v2 message")
    ix_headers = [
        struct.unpack_from("<BBH", raw, off + i * 4) for i in range(num_ix)
    ]
    off += ix_hdr_bytes

    instructions: list[V2Instruction] = []
    for prog_idx, acc_len, data_len in ix_headers:
        if off + acc_len + data_len > len(raw):
            raise PqcError("Truncated instruction payload in v2 message")
        acc_indices = tuple(raw[off : off + acc_len])
        off += acc_len
        ix_data = bytes(raw[off : off + data_len])
        off += data_len
        instructions.append(
            V2Instruction(
                program_id_index=prog_idx,
                account_indices=acc_indices,
                data=ix_data,
            )
        )

    msg = V2Message(
        num_required_signatures=num_req,
        num_readonly_signed_accounts=num_ro_signed,
        num_readonly_unsigned_accounts=num_ro_unsigned,
        recent_blockhash=recent_blockhash,
        addresses=addresses,
        instructions=tuple(instructions),
        config_mask=config_mask,
        config_values=config_values,
    )
    return msg, off


def encode_v2_transaction(tx: V2Transaction) -> bytes:
    """Serialize a SIMD-0759 v2 transaction and enforce the 8,192-byte cap."""
    out = bytearray(encode_v2_message(tx.message))
    for sig in tx.signatures:
        out.extend(sig.encode())
    if len(out) > V2_MAX_TX_BYTES:
        raise PqcError(
            f"v2 transaction exceeds {V2_MAX_TX_BYTES}-byte limit: {len(out)} bytes"
        )
    return bytes(out)


def decode_v2_transaction(raw: bytes) -> V2Transaction:
    """Decode and sanitize a SIMD-0759 v2 transaction from raw wire bytes."""
    if len(raw) > V2_MAX_TX_BYTES:
        raise PqcError(
            f"v2 transaction exceeds {V2_MAX_TX_BYTES}-byte limit: {len(raw)} bytes"
        )
    message, off = decode_v2_message(raw)
    signatures: list[TypedSignature] = []
    for _ in range(message.num_required_signatures):
        if off >= len(raw):
            raise PqcError("Truncated signatures array in v2 transaction")
        scheme = raw[off]
        off += 1
        if scheme == SCHEME_ED25519:
            if off + ED25519_SIG_LEN > len(raw):
                raise PqcError("Truncated Ed25519 signature in v2 transaction")
            sig_bytes = bytes(raw[off : off + ED25519_SIG_LEN])
            off += ED25519_SIG_LEN
            signatures.append(TypedSignature(scheme=SCHEME_ED25519, signature=sig_bytes))
        else:
            pqc_scheme = PqcScheme.from_simd0759_scheme_id(scheme)
            needed = 1 + pqc_scheme.public_key_len + pqc_scheme.signature_len
            if off + needed > len(raw):
                raise PqcError(
                    f"Truncated {pqc_scheme.value} typed signature in v2 transaction"
                )
            bump = raw[off]
            off += 1
            pk = bytes(raw[off : off + pqc_scheme.public_key_len])
            off += pqc_scheme.public_key_len
            sig_bytes = bytes(raw[off : off + pqc_scheme.signature_len])
            off += pqc_scheme.signature_len
            signatures.append(
                TypedSignature(
                    scheme=scheme,
                    bump=bump,
                    public_key=pk,
                    signature=sig_bytes,
                )
            )
    if off != len(raw):
        raise PqcError(
            f"Trailing bytes after v2 signatures: consumed {off}, total {len(raw)}"
        )
    return V2Transaction(message=message, signatures=tuple(signatures))


def build_and_sign_v2_transaction(
    message: V2Message,
    signers: list[MlDsaKeypair] | tuple[MlDsaKeypair, ...],
    *,
    deterministic: bool = True,
) -> tuple[V2Transaction, bytes]:
    """Sign a SIMD-0759 v2 message with 1 or 2 ML-DSA keypairs and return ``(tx, wire_bytes)``.

    Verifies that each signer's canonical ``typed-signer`` PDA matches
    ``message.addresses[i]`` and that the encoded transaction does not exceed
    8,192 bytes.
    """
    if len(signers) != message.num_required_signatures:
        raise PqcError(
            f"Expected {message.num_required_signatures} signers, got {len(signers)}"
        )
    if len(signers) > V2_MAX_SIGNERS:
        raise PqcError(f"SIMD-0759 v2 supports at most {V2_MAX_SIGNERS} signers")

    msg_bytes = encode_v2_message(message)
    typed_sigs: list[TypedSignature] = []
    for idx, signer in enumerate(signers):
        pda, bump = derive_typed_signer_pda(signer.scheme, signer.public_key)
        if message.addresses[idx] != pda:
            raise PqcError(
                f"Signer {idx} typed-signer PDA does not match message.addresses[{idx}]"
            )
        sig_bytes = signer.sign(msg_bytes, deterministic=deterministic)
        typed_sigs.append(
            TypedSignature(
                scheme=signer.scheme.simd0759_scheme_id,
                bump=bump,
                public_key=signer.public_key,
                signature=sig_bytes,
            )
        )

    tx = V2Transaction(message=message, signatures=tuple(typed_sigs))
    wire = encode_v2_transaction(tx)
    return tx, wire


def verify_v2_transaction(tx_or_raw: V2Transaction | bytes) -> bool:
    """Verify all post-quantum typed signatures and PDA bindings in a v2 transaction.

    Note: Ed25519 (scheme ``0x00``) verification is rejected here because this SDK
    only verifies post-quantum FIPS 204 schemes (``0x01`` and ``0x02``).
    """
    try:
        tx = decode_v2_transaction(tx_or_raw) if isinstance(tx_or_raw, (bytes, bytearray)) else tx_or_raw
        wire = encode_v2_transaction(tx)
        if len(wire) > V2_MAX_TX_BYTES:
            return False
        msg_bytes = encode_v2_message(tx.message)
    except PqcError:
        return False

    for idx, tsig in enumerate(tx.signatures):
        if tsig.scheme == SCHEME_ED25519:
            return False
        try:
            pqc_scheme = PqcScheme.from_simd0759_scheme_id(tsig.scheme)
            assert tsig.bump is not None
            derived = create_typed_signer_address(tsig.scheme, tsig.public_key, tsig.bump)
        except PqcError:
            return False
        if derived != tx.message.addresses[idx]:
            return False
        if not verify_signature(pqc_scheme, tsig.public_key, msg_bytes, tsig.signature):
            return False
    return True


def v2_transaction_id(tx_or_raw: V2Transaction | bytes) -> bytes:
    """Compute the 64-byte SHA-512 transaction ID over the v2 message bytes.

    Hashing the message (rather than the first signature) keeps the transaction
    identifier deterministic even when randomized FIPS 204 signing is used.
    """
    if isinstance(tx_or_raw, (bytes, bytearray)):
        tx = decode_v2_transaction(tx_or_raw)
        msg_bytes = encode_v2_message(tx.message)
    else:
        msg_bytes = encode_v2_message(tx_or_raw.message)
    return hashlib.sha512(msg_bytes).digest()

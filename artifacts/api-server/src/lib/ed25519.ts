/**
 * Pure TypeScript RFC 8032 Ed25519 curve membership check and Base58 codec.
 * Mirrors qubnet/curve.py exactly:
 *   P = 2^255 - 19
 *   D = (-121665 * 121666^-1) mod P
 *   I = 2^((P - 1) / 4) mod P
 */

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i], i);
}

export function decodeBase58(input: string): Uint8Array {
  if (!input || typeof input !== "string") {
    throw new Error("Address must be a non-empty string");
  }
  let leadingZeros = 0;
  while (leadingZeros < input.length && input[leadingZeros] === "1") {
    leadingZeros++;
  }

  let value = 0n;
  for (let i = 0; i < input.length; i++) {
    const digit = BASE58_MAP.get(input[i]);
    if (digit === undefined) {
      throw new Error(`Invalid Base58 character '${input[i]}'`);
    }
    value = value * 58n + BigInt(digit);
  }

  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  bytes.reverse();

  const result = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    result[leadingZeros + i] = bytes[i];
  }
  return result;
}

export function encodeBase58(bytes: Uint8Array): string {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros++;
  }

  let value = 0n;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8n) + BigInt(bytes[i]);
  }

  const chars: string[] = [];
  while (value > 0n) {
    const rem = Number(value % 58n);
    chars.push(BASE58_ALPHABET[rem]);
    value /= 58n;
  }

  return "1".repeat(leadingZeros) + chars.reverse().join("");
}

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % m;
    }
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

const P = (1n << 255n) - 19n;
const D = mod(-121665n * modPow(121666n, P - 2n, P), P);
const I_CONST = modPow(2n, (P - 1n) / 4n, P);

function recoverX(y: bigint, sign: bigint): bigint | null {
  if (y >= P) return null;
  const yy = (y * y) % P;
  const u = mod(yy - 1n, P);
  const v = mod(D * yy + 1n, P);
  const xx = (u * modPow(v, P - 2n, P)) % P;
  let x = modPow(xx, (P + 3n) / 8n, P);
  if (mod(x * x - xx, P) !== 0n) {
    x = (x * I_CONST) % P;
  }
  if (mod(x * x - xx, P) !== 0n) {
    return null;
  }
  if ((x & 1n) !== sign) {
    x = P - x;
  }
  return x;
}

/**
 * Returns true if the 32-byte Solana public key decodes to a valid
 * RFC 8032 Ed25519 curve point (keypair can exist).
 * Returns false if off-curve (Program Derived Address, no private key).
 */
export function isOnEd25519Curve(pubkeyBytes: Uint8Array): boolean {
  if (pubkeyBytes.length !== 32) {
    throw new Error("Ed25519 public keys must be exactly 32 bytes");
  }
  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    y = (y << 8n) | BigInt(pubkeyBytes[i]);
  }
  const sign = (y >> 255n) & 1n;
  y &= (1n << 255n) - 1n;
  return recoverX(y, sign) !== null;
}

export function isValidSolanaAddress(address: string): boolean {
  try {
    const raw = decodeBase58(address);
    return raw.length === 32;
  } catch {
    return false;
  }
}

export const SENTINEL_ADDRESSES: Record<string, string> = {
  "11111111111111111111111111111111": "System Program",
  So11111111111111111111111111111111111111112: "Wrapped SOL Mint",
  "1nc1nerator11111111111111111111111111111111": "Incinerator (Burn)",
  SysvarC1ock11111111111111111111111111111111: "Clock Sysvar",
  SysvarRent111111111111111111111111111111111: "Rent Sysvar",
  Sysvar1nstructions1111111111111111111111111: "Instructions Sysvar",
};

export interface KnownProgramInfo {
  label: string;
  category:
    | "system"
    | "token"
    | "defi"
    | "governance"
    | "compute"
    | "custom"
    | "unknown";
  nativeImmutable?: boolean;
}

export const KNOWN_PROGRAMS: Record<string, KnownProgramInfo> = {
  "11111111111111111111111111111111": {
    label: "System Program",
    category: "system",
    nativeImmutable: true,
  },
  ComputeBudget111111111111111111111111111111: {
    label: "Compute Budget Program",
    category: "compute",
    nativeImmutable: true,
  },
  TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA: {
    label: "SPL Token Program",
    category: "token",
    nativeImmutable: true,
  },
  TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb: {
    label: "SPL Token-2022 Program",
    category: "token",
    nativeImmutable: true,
  },
  ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL: {
    label: "Associated Token Account Program",
    category: "token",
    nativeImmutable: true,
  },
  Vote111111111111111111111111111111111111111: {
    label: "Vote Program",
    category: "system",
    nativeImmutable: true,
  },
  Stake11111111111111111111111111111111111111: {
    label: "Stake Program",
    category: "system",
    nativeImmutable: true,
  },
  BPFLoaderUpgradeab1e11111111111111111111111: {
    label: "BPF Upgradeable Loader",
    category: "system",
    nativeImmutable: true,
  },
  Ed25519SigVerify111111111111111111111111111: {
    label: "Ed25519 Signature Verify Precompile",
    category: "system",
    nativeImmutable: true,
  },
  KeccakSecp256k11111111111111111111111111111: {
    label: "Secp256k1 Precompile",
    category: "system",
    nativeImmutable: true,
  },
  MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr: {
    label: "SPL Memo v2",
    category: "system",
    nativeImmutable: true,
  },
  Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo: {
    label: "SPL Memo v1",
    category: "system",
    nativeImmutable: true,
  },
  JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4: {
    label: "Jupiter Aggregator v6",
    category: "defi",
  },
  whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc: {
    label: "Orca Whirlpools",
    category: "defi",
  },
  "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": {
    label: "Raydium AMM v4",
    category: "defi",
  },
  CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK: {
    label: "Raydium CLMM",
    category: "defi",
  },
  "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P": {
    label: "Pump.fun",
    category: "defi",
  },
  SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf: {
    label: "Squads v4 Multisig",
    category: "governance",
  },
  GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw: {
    label: "SPL Governance",
    category: "governance",
  },
  metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s: {
    label: "Metaplex Token Metadata",
    category: "token",
  },
  MarBmsSgKXdrN1egZf5sqe1TMai9K1rChYNDJgjq7aD: {
    label: "Marinade Finance",
    category: "defi",
  },
};

export const SPL_TOKEN_PROGRAM_ID =
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID =
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const BPF_UPGRADEABLE_LOADER_ID =
  "BPFLoaderUpgradeab1e11111111111111111111111";
export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";

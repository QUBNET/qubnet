import { createHash } from "node:crypto";
import type { SquadsPolicy, SquadsMember } from "@workspace/api-zod";
import {
  decodeBase58,
  encodeBase58,
  inspectEd25519Point,
  isOnEd25519Curve,
  isValidSolanaAddress,
  VECTOR_PROGRAM_ID,
} from "./ed25519";

export const SQUADS = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf";
const discriminator = createHash("sha256")
  .update("account:Multisig")
  .digest()
  .subarray(0, 8);
const program = decodeBase58(SQUADS);
// Squads v4 SDK getVaultPda: index is a single unsigned byte.
export function vaultAddress(address: string, index: number) {
  if (
    !isValidSolanaAddress(address) ||
    !Number.isInteger(index) ||
    index < 0 ||
    index > 255
  )
    throw Error("Invalid multisig address or index");
  const key = decodeBase58(address);
  for (let bump = 255; bump >= 0; bump--) {
    const digest = createHash("sha256")
      .update("multisig")
      .update(key)
      .update("vault")
      .update(Buffer.from([index, bump]))
      .update(program)
      .update("ProgramDerivedAddress")
      .digest();
    if (!isOnEd25519Curve(digest)) return encodeBase58(digest);
  }
  throw Error("Invalid vault derivation");
}

type Account = {
  owner: string;
  data?: [string, string];
  executable?: boolean;
} | null;
export function decodePolicy(
  address: string,
  account: Account,
): SquadsPolicy | null {
  if (
    account?.owner !== SQUADS ||
    account.executable ||
    account.data?.[1] !== "base64"
  )
    return null;
  const b = Buffer.from(account.data[0], "base64");
  if (b.length < 100 || !b.subarray(0, 8).equals(discriminator) || b[94] > 1)
    return null;
  // Borsh Option<Pubkey> takes 1 or 33 bytes, followed by bump and Vec length.
  const start = 100 + 32 * b[94];
  if (b.length < start) return null;
  const count = b.readUInt32LE(start - 4),
    threshold = b.readUInt16LE(72);
  if (!threshold || count > 65535 || start + 33 * count > b.length) return null;
  const members: SquadsMember[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < count; i++) {
    const offset = start + 33 * i,
      bytes = b.subarray(offset, offset + 32),
      permissions = b[offset + 32];
    const key = encodeBase58(bytes);
    if (seen.has(key) || permissions > 7) return null;
    seen.add(key);
    const status = inspectEd25519Point(bytes).status;
    const classical = status === "canonical_on_curve";
    members.push({
      address: key,
      permissions,
      scheme: classical
        ? "Ed25519 candidate"
        : status === "off_curve_pda"
          ? "Off-curve · unknown"
          : "Unknown encoding",
      family: classical ? "classical" : "unknown",
    });
  }
  if (members.filter((m) => m.permissions & 2).length < threshold) return null;
  return {
    address,
    threshold,
    timeLock: b.readUInt32LE(74),
    controlled: b.subarray(40, 72).some((x) => x !== 0),
    members,
    partial: false,
  };
}

export async function readPolicy(
  address: string,
  account: Account,
  lookup: (keys: string[]) => Promise<Account[]>,
  decode: (
    data: string,
  ) => {
    schemeByte: number;
    schemeName: string;
    isPostQuantum: boolean;
    isStateful: boolean;
  } | null,
) {
  const policy = decodePolicy(address, account);
  if (!policy) return null;
  const unknown = policy.members.filter(
    (m) => m.scheme === "Off-curve · unknown",
  );
  // Bound RPC work; never infer a scheme from PDA status or a display name.
  policy.partial = unknown.length > 500;
  for (let i = 0; i < Math.min(500, unknown.length); i += 100) {
    const batch = unknown.slice(i, i + 100);
    try {
      const accounts = await lookup(batch.map((m) => m.address));
      if (accounts.length !== batch.length)
        throw Error("Incomplete account response");
      batch.forEach((m, j) => {
        const a = accounts[j];
        if (
          a?.owner !== VECTOR_PROGRAM_ID ||
          a.executable ||
          a.data?.[1] !== "base64"
        )
          return;
        const header = decode(a.data[0]);
        if (!header) return;
        m.scheme = "Vector header · " + header.schemeName;
        m.family = !header.isPostQuantum
          ? "classical"
          : header.isStateful
            ? "hash"
            : "lattice";
      });
    } catch {
      policy.partial = true;
      break;
    }
  }
  return policy;
}

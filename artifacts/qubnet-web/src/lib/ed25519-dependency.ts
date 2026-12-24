import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";

/** true: a key pair controls it. false: off-curve, so a program does. null: not an address. */
export function isKeyAddress(value: string): boolean | null {
  let bytes: Uint8Array;
  try {
    bytes = base58.decode(value);
  } catch {
    return null;
  }
  if (bytes.length !== 32) return null;
  try {
    ed25519.Point.fromBytes(bytes);
    return true;
  } catch {
    return false;
  }
}

export type Item = { group: "Keys" | "Authorities" | "Multisigs"; label: string; address: string; ed25519: boolean };

/** Turns the roles of one program, mint or multisig into checklist items. */
export function roleItems(entry: { kind: string; roles: Record<string, string> }): Item[] {
  const group = entry.kind === "squads" || entry.kind === "token-multisig" ? "Multisigs" : "Authorities";
  return Object.entries(entry.roles).flatMap(([role, value]) => {
    // Multisig members are named in the role; program IDs and encryption keys are not signers.
    const member = role.match(/^(?:member|signer) (\S+)$/)?.[1];
    if (!member && /programId|Elgamal/i.test(role)) return [];
    const address = member ?? value;
    const key = isKeyAddress(address);
    if (key === null || address === "11111111111111111111111111111111") return [];
    return [{ group, label: member ? "Multisig member" : role, address, ed25519: key }];
  });
}

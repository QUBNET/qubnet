import { z } from "zod";
import type { AuthoritySnapshot } from "@workspace/api-client-react";

export const WATCH_KEY = "qubnet.authority-baseline.v1";

const entry = z.object({
  address: z.string().min(32).max(44),
  kind: z.enum(["program", "mint", "token-multisig", "squads", "missing", "unsupported"]),
  roles: z.record(z.string(), z.string()),
});
// The RPC URL is deliberately not part of a baseline: it can contain an API key.
const baselineSchema = z.object({
  version: z.literal(1),
  network: z.enum(["mainnet-beta", "devnet", "testnet", "custom"]),
  genesisHash: z.string(),
  approvedAt: z.string(),
  slot: z.number(),
  entries: z.array(entry).min(1).max(20),
});
export type Baseline = z.infer<typeof baselineSchema>;
export type Change = { address: string; role: string; before: string; after: string };

export function parseBaseline(text: string): Baseline {
  const result = baselineSchema.safeParse(JSON.parse(text));
  if (!result.success) throw new Error("Not a Qubnet authority baseline.");
  return result.data;
}

/** Only complete, recognised accounts can be approved. */
export const canApprove = (s: AuthoritySnapshot) =>
  s.entries.every((e) => e.kind !== "missing" && e.kind !== "unsupported");

export function toBaseline(s: AuthoritySnapshot): Baseline {
  if (!canApprove(s)) throw new Error("Remove missing or unsupported addresses first.");
  return parseBaseline(JSON.stringify({ ...s, version: 1, approvedAt: s.observedAt }));
}

export function compare(base: Baseline, now: AuthoritySnapshot): Change[] {
  if (base.genesisHash !== now.genesisHash)
    throw new Error("This RPC serves a different Solana network from the baseline.");
  const changes: Change[] = [];
  for (const was of base.entries) {
    const is = now.entries.find((e) => e.address === was.address);
    if (!is) throw new Error("The check did not cover every baseline address.");
    if (is.kind !== was.kind) {
      changes.push({ address: was.address, role: "account type", before: was.kind, after: is.kind });
      continue;
    }
    for (const role of new Set([...Object.keys(was.roles), ...Object.keys(is.roles)])) {
      const before = was.roles[role] ?? "not present";
      const after = is.roles[role] ?? "not present";
      if (before !== after) changes.push({ address: was.address, role, before, after });
    }
  }
  return changes;
}

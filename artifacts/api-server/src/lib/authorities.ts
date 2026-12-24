// Who controls a program, token mint or multisig right now. Read-only.
import {
  BPF_UPGRADEABLE_LOADER_ID,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  encodeBase58,
  isValidSolanaAddress,
} from "./ed25519";
import { rpcCall } from "./rpc";
import { resolveRpcUrl } from "./solana-scanner";
import { SQUADS, decodePolicy } from "./squads";

type Roles = Record<string, string>;
type Kind = "program" | "mint" | "token-multisig" | "squads" | "missing" | "unsupported";
type Parsed = { type?: string; info?: Record<string, any> };
type Account = {
  owner: string;
  executable: boolean;
  data: [string, string] | { parsed?: Parsed };
} | null;
type Response = { context: { slot: number }; value: Account[] };

const LOADERS = [
  "BPFLoader1111111111111111111111111111111111",
  "BPFLoader2111111111111111111111111111111111",
];
const NONE = "none";
const show = (v: unknown) => (v === null || v === undefined || v === "" ? NONE : String(v));
const unsupported = { kind: "unsupported" as Kind, roles: {} as Roles };

function mintRoles(info: Record<string, any>): Roles {
  const roles: Roles = {
    "mint authority": show(info.mintAuthority),
    "freeze authority": show(info.freezeAuthority),
  };
  // Token-2022 extensions can grant control over transfers, fees and balances.
  for (const { extension, state } of info.extensions ?? []) {
    for (const [key, value] of Object.entries(state ?? {})) {
      if (/authority|delegate|^programId$|^paused$|^accountState$/i.test(key))
        roles[`${extension}: ${key}`] = show(value);
    }
  }
  return roles;
}

function squadsRoles(address: string, account: NonNullable<Account>) {
  const policy = decodePolicy(address, account as { owner: string; data: [string, string] });
  if (!policy) return unsupported;
  const raw = Buffer.from((account.data as [string, string])[0], "base64").subarray(40, 72);
  const roles: Roles = {
    "approval threshold": String(policy.threshold),
    "time lock (seconds)": String(policy.timeLock),
    "config authority": policy.controlled ? encodeBase58(raw) : NONE,
  };
  for (const m of policy.members) {
    const rights = ["propose", "vote", "execute"].filter((_, i) => m.permissions & (1 << i));
    roles[`member ${m.address}`] = rights.join(", ") || "no permissions";
  }
  return { kind: "squads" as Kind, roles };
}

export async function readAuthorities(input: {
  network: string;
  rpcUrl?: string;
  addresses: string[];
}) {
  const addresses = [...new Set(input.addresses.map((a) => a.trim()))];
  if (!addresses.every(isValidSolanaAddress)) throw new Error("Invalid Solana address in the list.");
  const url = resolveRpcUrl(input.network, input.rpcUrl);
  const read = async (keys: string[], options: object) => {
    const res = await rpcCall<Response>(url, "getMultipleAccounts", [
      keys,
      { commitment: "finalized", ...options },
    ]);
    // A short reply must fail the whole check, never look like "nothing changed".
    if (res?.value?.length !== keys.length) throw new Error("Incomplete RPC response");
    return res;
  };

  const [genesisHash, first] = await Promise.all([
    rpcCall<string>(url, "getGenesisHash", []),
    read(addresses, { encoding: "jsonParsed" }),
  ]);
  const programData = new Map<string, string>();

  const entries = addresses.map((address, i) => {
    const account = first.value[i];
    const entry = (kind: Kind, roles: Roles) => ({ address, kind, roles });
    if (!account) return entry("missing", {});
    const parsed = Array.isArray(account.data) ? undefined : account.data.parsed;
    if (account.owner === BPF_UPGRADEABLE_LOADER_ID) {
      if (parsed?.type !== "program" || !parsed.info?.programData) return entry("unsupported", {});
      programData.set(address, parsed.info.programData);
      return entry("program", {});
    }
    if (LOADERS.includes(account.owner) && account.executable)
      return entry("program", { "upgrade authority": NONE });
    if (account.owner === SPL_TOKEN_PROGRAM_ID || account.owner === TOKEN_2022_PROGRAM_ID) {
      // An extension the RPC cannot decode might hide an authority.
      const unreadable = parsed?.info?.extensions?.some(
        (x: { extension: string }) => x.extension === "unparseableExtension",
      );
      if (parsed?.type === "mint" && parsed.info && !unreadable)
        return entry("mint", mintRoles(parsed.info));
      if (parsed?.type === "multisig" && parsed.info)
        return entry("token-multisig", {
          "signatures required": String(parsed.info.numRequiredSigners),
          ...Object.fromEntries(
            (parsed.info.signers as string[]).map((s) => [`signer ${s}`, "member"]),
          ),
        });
      return entry("unsupported", {});
    }
    if (account.owner === SQUADS && Array.isArray(account.data)) {
      const { kind, roles } = squadsRoles(address, account);
      return entry(kind, roles);
    }
    return entry("unsupported", {});
  });

  if (programData.size) {
    // Only the 45-byte header is needed, not the program code.
    const res = await read([...programData.values()], {
      encoding: "base64",
      dataSlice: { offset: 0, length: 45 },
    });
    [...programData.keys()].forEach((address, i) => {
      const account = res.value[i];
      const b = Buffer.from((account?.data as [string, string] | undefined)?.[0] ?? "", "base64");
      if (account?.owner !== BPF_UPGRADEABLE_LOADER_ID || b.length < 13 || b.readUInt32LE(0) !== 3 || (b[12] === 1 && b.length < 45))
        throw new Error("Incomplete program data");
      entries.find((e) => e.address === address)!.roles = {
        "upgrade authority": b[12] === 1 ? encodeBase58(b.subarray(13, 45)) : NONE,
        "code last deployed at slot": b.readBigUInt64LE(4).toString(),
      };
    });
  }

  return {
    network: input.network,
    genesisHash,
    slot: first.context.slot,
    observedAt: new Date().toISOString(),
    entries,
  };
}

// Which keys control a program? Read-only. The IDL comes from the chain and is untrusted input.
import { createHash } from "node:crypto";
import { gunzipSync, inflateSync } from "node:zlib";
import { decodeBase58, encodeBase58, isOnEd25519Curve, isValidSolanaAddress } from "./ed25519";
import { readAuthorities } from "./authorities";
import { rpcCall } from "./rpc";
import { resolveRpcUrl } from "./solana-scanner";
import { SQUADS, vaultAddress } from "./squads";

const METADATA_PROGRAM = "ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S";
const NOBODY = "11111111111111111111111111111111";
const ADMIN = /admin|authority|owner|governance|multisig|operator|manager|guardian|pauser|keeper|signer|delegate/i;
const MINT = /mint/i;
const MAX_ACCOUNTS_PER_TYPE = 20;
const MAX_TYPES = 25;
const MAX_IDL_BYTES = 5_000_000;

const sha = (...parts: (string | Uint8Array)[]) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

export function findPda(seeds: (string | Uint8Array)[], programId: string) {
  for (let bump = 255; bump >= 0; bump--) {
    const digest = sha(...seeds, Uint8Array.of(bump), decodeBase58(programId), "ProgramDerivedAddress");
    if (!isOnEd25519Curve(digest)) return encodeBase58(digest);
  }
  throw new Error("Invalid program address derivation");
}

type Raw = { owner: string; data: [string, string]; executable: boolean } | null;
type Idl = { name?: string; metadata?: { name?: string }; accounts?: any[]; types?: any[]; instructions?: any[] };

// ---- Borsh walk over IDL types --------------------------------------------

type Hit = { path: string; address: string };
const SIZES: Record<string, number> = {
  bool: 1, u8: 1, i8: 1, u16: 2, i16: 2, u32: 4, i32: 4, f32: 4,
  u64: 8, i64: 8, f64: 8, u128: 16, i128: 16, u256: 32, i256: 32,
};

export function decodeFields(idl: Idl, fields: any[], data: Buffer, start: number) {
  const hits: Hit[] = [];
  const types = new Map((idl.types ?? []).map((t: any) => [t.name, t.type]));
  let at = start;
  let steps = 0;
  const take = (n: number) => {
    if (at + n > data.length) throw new Error("short");
    at += n;
    return at - n;
  };
  const walkFields = (list: any[], path: string, depth: number) =>
    list.forEach((f, i) => {
      const named = typeof f === "object" && f !== null && "name" in f && "type" in f;
      walk(named ? f.type : f, named ? (path ? `${path}.${f.name}` : f.name) : `${path}.${i}`, depth + 1);
    });
  const walk = (type: any, path: string, depth: number): void => {
    if (++steps > 20000 || depth > 12) throw new Error("too complex");
    if (typeof type === "string") {
      if (type === "pubkey" || type === "publicKey") {
        const o = take(32);
        hits.push({ path, address: encodeBase58(data.subarray(o, o + 32)) });
      } else if (type === "string" || type === "bytes") {
        take(data.readUInt32LE(take(4)));
      } else if (type in SIZES) take(SIZES[type]!);
      else throw new Error("unknown type");
      return;
    }
    if (type.option !== undefined) {
      if (data[take(1)]) walk(type.option, path, depth + 1);
    } else if (type.coption !== undefined) {
      if (data.readUInt32LE(take(4))) walk(type.coption, path, depth + 1);
      else throw new Error("unsupported empty coption");
    } else if (type.vec !== undefined) {
      const n = data.readUInt32LE(take(4));
      for (let i = 0; i < n; i++) walk(type.vec, path, depth + 1);
    } else if (type.array !== undefined) {
      const [item, n] = type.array;
      if (typeof n !== "number") throw new Error("generic array");
      for (let i = 0; i < n; i++) walk(item, path, depth + 1);
    } else if (type.defined !== undefined) {
      const def = types.get(typeof type.defined === "string" ? type.defined : type.defined.name);
      if (!def) throw new Error("missing type");
      if (def.kind === "struct") walkFields(def.fields ?? [], path, depth);
      else if (def.kind === "enum") {
        const variant = def.variants?.[data[take(1)]!];
        if (!variant) throw new Error("bad enum");
        walkFields(variant.fields ?? [], path, depth);
      } else if (def.kind === "type") walk(def.alias, path, depth + 1);
      else throw new Error("unknown kind");
    } else throw new Error("unknown type");
  };
  let complete = true;
  try {
    walkFields(fields, "", 0);
  } catch {
    complete = false; // keep what was read before the unreadable field
  }
  return { hits, complete };
}

const roleOf = (path: string): "admin" | "mint" | null => {
  const name = path.split(".").filter((p) => !/^\d+$/.test(p)).pop() ?? "";
  return ADMIN.test(name) ? "admin" : MINT.test(name) ? "mint" : null;
};

function hasCandidate(idl: Idl, node: any, seen = new Set<string>()): boolean {
  if (!node || typeof node !== "object") return false;
  if (typeof node.name === "string" && node.type !== undefined && (ADMIN.test(node.name) || MINT.test(node.name))) return true;
  const ref = node.defined ? (typeof node.defined === "string" ? node.defined : node.defined.name) : null;
  if (ref && !seen.has(ref)) {
    seen.add(ref);
    if (hasCandidate(idl, idl.types?.find((t: any) => t.name === ref)?.type, seen)) return true;
  }
  return Object.values(node).some((v) => hasCandidate(idl, v, seen));
}

// Signers whose address the IDL fixes, such as a hardcoded admin.
export function fixedSigners(idl: Idl) {
  const found = new Map<string, string[]>();
  const walk = (accounts: any[], instruction: string) => {
    for (const account of accounts ?? []) {
      if (account?.accounts) walk(account.accounts, instruction);
      else if (typeof account?.address === "string" && (account.signer || account.isSigner))
        found.set(account.address, [...new Set([...(found.get(account.address) ?? []), instruction])]);
    }
  };
  for (const ix of idl.instructions ?? []) walk(ix.accounts, String(ix.name));
  return found;
}

// ---- Published IDL ----------------------------------------------------------

async function readIdl(url: string, programId: string, notChecked: string[]) {
  const key = decodeBase58(programId);
  const seed = new Uint8Array(16);
  seed.set(Buffer.from("idl"));
  const metadata = findPda([key, seed], METADATA_PROGRAM);
  const anchor = encodeBase58(sha(decodeBase58(findPda([], programId)), "anchor:idl", key));
  const res = await rpcCall<{ value: Raw[] }>(url, "getMultipleAccounts", [[metadata, anchor], { encoding: "base64" }], 20000);
  if (res?.value?.length !== 2) throw new Error("Incomplete RPC response");
  const [m, a] = res.value;
  const parse = (bytes: Buffer) => JSON.parse(bytes.toString("utf8")) as Idl;
  const limit = { maxOutputLength: MAX_IDL_BYTES };

  if (m?.owner === METADATA_PROGRAM) {
    const b = Buffer.from(m.data[0], "base64");
    if (b.length >= 96 && b[0] === 2) {
      const [encoding, compression, source] = [b[83], b[84], b[86]];
      if (source !== 0) notChecked.push("The published IDL points to data elsewhere, which Qubnet does not follow.");
      else {
        try {
          let data: Buffer = b.subarray(96, 96 + b.readUInt32LE(87));
          // Encoding describes the stored bytes: 1 = raw UTF-8, 3 = base64 text.
          if (encoding === 2) data = Buffer.from(decodeBase58(data.toString()));
          if (encoding === 3) data = Buffer.from(data.toString(), "base64");
          if (compression === 1) data = gunzipSync(data, limit);
          if (compression === 2) data = inflateSync(data, limit);
          const authority = b.subarray(33, 65);
          return {
            source: "program-metadata" as const,
            idl: parse(data),
            authority: authority.some(Boolean) ? encodeBase58(authority) : null,
          };
        } catch {
          notChecked.push("The program-metadata IDL could not be decoded.");
        }
      }
    }
  }
  if (a?.owner === programId) {
    try {
      const b = Buffer.from(a.data[0], "base64");
      const idl = parse(inflateSync(b.subarray(44, 44 + b.readUInt32LE(40)), limit));
      const authority = b.subarray(8, 40);
      return { source: "anchor" as const, idl, authority: authority.some(Boolean) ? encodeBase58(authority) : null };
    } catch {
      notChecked.push("The Anchor IDL could not be decoded.");
    }
  }
  return null;
}

// ---- Map --------------------------------------------------------------------

type Role = { role: string; source: string | null; match: "on_chain" | "name_match" | "idl_declared" };
type Multisig = { address: string; threshold: number; members: { address: string; onCurve: boolean }[] };

export async function mapProgram(input: { network: string; rpcUrl?: string; programId: string }) {
  const programId = input.programId.trim();
  if (!isValidSolanaAddress(programId)) throw new Error("Invalid program ID.");
  const url = resolveRpcUrl(input.network, input.rpcUrl);
  const authorities = (addresses: string[]) =>
    readAuthorities({ network: input.network, rpcUrl: input.rpcUrl, addresses });

  const program = (await authorities([programId])).entries[0]!;
  if (program.kind !== "program") throw new Error("Invalid program ID: no program at this address on this network.");

  const notChecked: string[] = [];
  const keys = new Map<string, Role[]>();
  const add = (address: string, role: Role) => {
    if (!isValidSolanaAddress(address) || address === NOBODY) return;
    const roles = keys.get(address) ?? [];
    if (!roles.some((r) => r.role === role.role && r.source === role.source)) roles.push(role);
    keys.set(address, roles);
  };

  const upgrade = program.roles["upgrade authority"];
  if (upgrade && upgrade !== "none") add(upgrade, { role: "Upgrade authority", source: null, match: "on_chain" });

  let published: Awaited<ReturnType<typeof readIdl>> = null;
  try {
    published = await readIdl(url, programId, notChecked);
  } catch {
    notChecked.push("The published IDL could not be read from the RPC.");
  }
  const mints = new Map<string, string>(); // mint -> where the program refers to it

  if (!published) notChecked.push("No readable published IDL, so keys stored in the program's own accounts were not read.");
  else {
    const { idl, authority } = published;
    if (authority) add(authority, { role: "Can change the published IDL", source: null, match: "on_chain" });
    for (const [address, instructions] of fixedSigners(idl))
      add(address, {
        role: "Fixed signer in the IDL",
        source: `${instructions.slice(0, 3).join(", ")}${instructions.length > 3 ? ` and ${instructions.length - 3} more` : ""}`,
        match: "idl_declared",
      });
    if (!idl.accounts?.length)
      notChecked.push("The published IDL describes no account layouts, so keys stored in the program's accounts were not read.");
    const types = (idl.accounts ?? []).flatMap((account: any) => {
      const def = idl.types?.find((t: any) => t.name === account.name);
      const type = account.type ?? def?.type;
      if (type?.kind !== "struct" || !hasCandidate(idl, type)) return [];
      if (def?.serialization && def.serialization !== "borsh") {
        notChecked.push(`${account.name}: zero-copy layout, not decoded.`);
        return [];
      }
      const discriminator = Array.isArray(account.discriminator)
        ? Buffer.from(account.discriminator)
        : sha(`account:${String(account.name).charAt(0).toUpperCase()}${String(account.name).slice(1)}`).subarray(0, 8);
      return discriminator.length ? [{ name: String(account.name), fields: type.fields ?? [], discriminator }] : [];
    });
    if (types.length > MAX_TYPES) notChecked.push(`${types.length - MAX_TYPES} more account types were not searched.`);

    for (const type of types.slice(0, MAX_TYPES)) {
      try {
        const found = await rpcCall<{ pubkey: string }[]>(url, "getProgramAccounts", [
          programId,
          {
            encoding: "base64",
            dataSlice: { offset: 0, length: 0 },
            filters: [{ memcmp: { offset: 0, bytes: encodeBase58(type.discriminator) } }],
          },
        ], 20000);
        if (!Array.isArray(found)) throw new Error("Invalid RPC reply");
        if (found.length > MAX_ACCOUNTS_PER_TYPE) {
          notChecked.push(`${type.name}: ${found.length.toLocaleString("en-US")} accounts, more than the ${MAX_ACCOUNTS_PER_TYPE} Qubnet lists per type.`);
          continue;
        }
        if (!found.length) continue;
        const res = await rpcCall<{ value: Raw[] }>(url, "getMultipleAccounts", [found.map((f) => f.pubkey), { encoding: "base64" }], 20000);
        if (res?.value?.length !== found.length) throw new Error("Incomplete RPC response");
        res.value.forEach((account, i) => {
          if (!account) return;
          const data = Buffer.from(account.data[0], "base64");
          const { hits, complete } = decodeFields(idl, type.fields, data, type.discriminator.length);
          if (!complete) notChecked.push(`${type.name} ${found[i]!.pubkey.slice(0, 6)}…: only partly decoded.`);
          for (const hit of hits) {
            const source = `${type.name}.${hit.path} in ${found[i]!.pubkey}`;
            const kind = roleOf(hit.path);
            if (kind === "admin") add(hit.address, { role: `Field "${hit.path}"`, source, match: "name_match" });
            if (kind === "mint" && hit.address !== NOBODY) mints.set(hit.address, source);
          }
        });
      } catch {
        notChecked.push(`${type.name}: the RPC would not list or return these accounts.`);
      }
    }
  }

  const mintList = [...mints.keys()].slice(0, 20);
  if (mints.size > mintList.length) notChecked.push(`${mints.size - mintList.length} more referenced mints were not read.`);
  if (mintList.length) {
    try {
      for (const entry of (await authorities(mintList)).entries) {
        if (entry.kind !== "mint") continue;
        for (const [role, holder] of Object.entries(entry.roles))
          if (/authority|delegate/i.test(role))
            add(holder, { role: `Token ${role}`, source: `mint ${entry.address}, referenced by ${mints.get(entry.address)}`, match: "on_chain" });
      }
    } catch {
      notChecked.push("Referenced token mints could not be read.");
    }
  }

  const all = [...keys.keys()];
  if (all.length > 40) notChecked.push(`${all.length - 40} more keys are not shown.`);
  const listed = all.slice(0, 40);
  const multisigs = new Map<string, Multisig>();
  const toMultisig = (address: string, roles: Record<string, string>): Multisig => ({
    address,
    threshold: Number(roles["approval threshold"] ?? roles["signatures required"]),
    members: Object.keys(roles).flatMap((k) => {
      const member = /^(?:member|signer) (.+)$/.exec(k)?.[1];
      return member ? [{ address: member, onCurve: isOnEd25519Curve(decodeBase58(member)) }] : [];
    }),
  });
  try {
    for (let i = 0; i < listed.length; i += 20)
      for (const e of (await authorities(listed.slice(i, i + 20))).entries)
        if (e.kind === "squads" || e.kind === "token-multisig") multisigs.set(e.address, toMultisig(e.address, e.roles));
  } catch {
    notChecked.push("Multisig accounts could not be checked.");
  }

  // A Squads vault does not name its multisig. Recent transactions usually do.
  const vaults = listed.filter((a) => !multisigs.has(a) && !isOnEd25519Curve(decodeBase58(a))).slice(0, 5);
  for (const vault of vaults) {
    try {
      const sigs = await rpcCall<{ signature: string }[]>(url, "getSignaturesForAddress", [vault, { limit: 3 }]);
      for (const { signature } of sigs ?? []) {
        const tx = await rpcCall<any>(url, "getTransaction", [signature, { encoding: "json", maxSupportedTransactionVersion: 2 }]);
        const loaded = tx?.meta?.loadedAddresses;
        const accounts: string[] = [...(tx?.transaction?.message?.accountKeys ?? []), ...(loaded?.writable ?? []), ...(loaded?.readonly ?? [])];
        if (!accounts.includes(SQUADS)) continue;
        const multisig = accounts.find((key) => [0, 1, 2, 3].some((i) => vaultAddress(key, i) === vault));
        if (!multisig) continue;
        const entry = (await authorities([multisig])).entries[0]!;
        if (entry.kind === "squads") {
          multisigs.set(vault, toMultisig(multisig, entry.roles));
          break;
        }
      }
    } catch {
      notChecked.push(`Could not trace ${vault.slice(0, 6)}… to a multisig.`);
    }
  }

  notChecked.push(
    "Keys held in fields without admin-like names.",
    "Off-chain signers, such as backend or deploy keys, that do not appear in these accounts.",
  );
  return {
    programId,
    network: input.network,
    observedAt: new Date().toISOString(),
    upgradeable: upgrade !== "none" && upgrade !== undefined,
    idlSource: published?.source ?? ("none" as const),
    idlName: String(published?.idl.metadata?.name ?? published?.idl.name ?? "") || null,
    keys: listed.map((address) => ({
      address,
      onCurve: isOnEd25519Curve(decodeBase58(address)),
      roles: keys.get(address)!,
      multisig: multisigs.get(address) ?? null,
    })),
    notChecked,
  };
}

// Looks for BN254 (alt_bn128) syscalls in deployed program bytecode. Read-only.
import { BPF_UPGRADEABLE_LOADER_ID, encodeBase58, isValidSolanaAddress } from "./ed25519";
import { rpcCall } from "./rpc";
import { resolveRpcUrl } from "./solana-scanner";

const SYSCALLS = ["sol_alt_bn128_group_op", "sol_alt_bn128_compression"];
const LOADER_2 = "BPFLoader2111111111111111111111111111111111";

// SBPF v3 calls syscalls by the Murmur3 hash of the name instead of by symbol.
function murmur3(name: string) {
  const data = Buffer.from(name);
  const mix = (k: number) => Math.imul((Math.imul(k, 0xcc9e2d51) << 15) | (Math.imul(k, 0xcc9e2d51) >>> 17), 0x1b873593);
  let h = 0;
  const whole = data.length & ~3;
  for (let i = 0; i < whole; i += 4) {
    h ^= mix(data.readUInt32LE(i));
    h = (Math.imul((h << 13) | (h >>> 19), 5) + 0xe6546b64) | 0;
  }
  let tail = 0;
  for (let i = data.length - 1; i >= whole; i--) tail = (tail << 8) | data[i];
  if (data.length > whole) h ^= mix(tail);
  h ^= data.length;
  h = Math.imul(h ^ (h >>> 16), 0x85ebca6b);
  h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35);
  return (h ^ (h >>> 16)) >>> 0;
}

export function findBn254Syscalls(elf: Buffer): string[] {
  const hashed = elf.length >= 52 && elf.readUInt32LE(48) >= 3;
  return SYSCALLS.filter((name) => {
    if (elf.includes(name)) return true;
    if (!hashed) return false;
    const hash = murmur3(name);
    // call imm: opcode 0x85, source register 0, 8-byte aligned
    for (let i = 0; i + 8 <= elf.length; i += 8)
      if (elf[i] === 0x85 && elf[i + 1] === 0 && elf.readUInt32LE(i + 4) === hash) return true;
    return false;
  });
}

type Account = { owner: string; executable: boolean; data: [string, string] } | null;

export async function checkBn254(input: { network: string; rpcUrl?: string; programIds: string[] }) {
  const ids = [...new Set(input.programIds.map((id) => id.trim()))];
  if (!ids.every(isValidSolanaAddress)) throw new Error("Invalid program ID in the list.");
  const url = resolveRpcUrl(input.network, input.rpcUrl);
  const read = async (address: string, dataSlice?: { offset: number; length: number }) => {
    const res = await rpcCall<{ value: Account }>(
      url,
      "getAccountInfo",
      [address, { encoding: "base64", ...(dataSlice ? { dataSlice } : {}) }],
      30000,
    );
    return res?.value ?? null;
  };

  const check = async (programId: string) => {
    const unreadable = { programId, status: "unreadable" as const, syscalls: [] as string[] };
    try {
      const program = await read(programId, { offset: 0, length: 36 });
      if (!program?.executable) return unreadable;
      let elf: Buffer;
      if (program.owner === BPF_UPGRADEABLE_LOADER_ID) {
        const head = Buffer.from(program.data[0], "base64");
        const data = await read(encodeBase58(head.subarray(4, 36)));
        if (!data) return unreadable;
        elf = Buffer.from(data.data[0], "base64").subarray(45);
      } else if (program.owner === LOADER_2) {
        const full = await read(programId);
        if (!full) return unreadable;
        elf = Buffer.from(full.data[0], "base64");
      } else return unreadable; // native programs have no on-chain bytecode
      if (elf.length < 4 || elf.readUInt32BE(0) !== 0x7f454c46) return unreadable;
      const syscalls = findBn254Syscalls(elf);
      return { programId, status: syscalls.length ? ("uses_bn254" as const) : ("not_found" as const), syscalls };
    } catch {
      return unreadable;
    }
  };

  const results: Awaited<ReturnType<typeof check>>[] = [];
  // Program data can be several megabytes, so read a few at a time.
  for (let i = 0; i < ids.length; i += 3) results.push(...(await Promise.all(ids.slice(i, i + 3).map(check))));
  return { results };
}

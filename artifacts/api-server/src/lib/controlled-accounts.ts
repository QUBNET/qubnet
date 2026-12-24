// Stake and durable-nonce accounts that name the scanned address as an authority. Read-only.
import { encodeBase58, STAKE_PROGRAM_ID, SYSTEM_PROGRAM_ID } from "./ed25519";
import { mainnetRpcUrl, rpcCall } from "./rpc";

const PUBLIC_MAINNET = "https://api.mainnet-beta.solana.com";
const LIMIT = 100;
type Found = { pubkey: string; account: { lamports: number; data: [string, string] } };

export async function readControlledAccounts(
  rpcUrl: string,
  network: string,
  address: string,
  warnings: string[],
) {
  const query = (url: string, program: string, dataSize: number, offset: number, length: number) =>
    rpcCall<Found[]>(url, "getProgramAccounts", [
      program,
      {
        encoding: "base64",
        dataSlice: { offset: 0, length },
        filters: [{ dataSize }, { memcmp: { offset, bytes: address } }],
      },
    ]).then((found) => {
      if (!Array.isArray(found)) throw new Error("Invalid RPC reply");
      return found;
    });
  // Some providers refuse to search the System Program. The public endpoint answers it.
  const search = async (...args: [string, number, number, number]) => {
    try {
      return await query(rpcUrl, ...args);
    } catch (err) {
      const refused = err instanceof Error && err.message === "RPC error -32600";
      if (!refused || network !== "mainnet-beta" || rpcUrl !== mainnetRpcUrl() || rpcUrl === PUBLIC_MAINNET) throw err;
      return query(PUBLIC_MAINNET, ...args);
    }
  };
  const key = (data: Buffer, at: number) => encodeBase58(data.subarray(at, at + 32));

  const stake = new Map<string, { address: string; lamports: number; isStaker: boolean; isWithdrawer: boolean }>();
  let stakeChecked = true;
  try {
    // Stake layout: staker at byte 12, withdrawer at byte 44.
    const found = await Promise.all([12, 44].map((offset) => search(STAKE_PROGRAM_ID, 200, offset, 76)));
    for (const { pubkey, account } of found.flat()) {
      const data = Buffer.from(account.data[0], "base64");
      stake.set(pubkey, {
        address: pubkey,
        lamports: account.lamports,
        isStaker: key(data, 12) === address,
        isWithdrawer: key(data, 44) === address,
      });
    }
  } catch {
    stakeChecked = false;
    warnings.push("Stake authorities not checked: the RPC endpoint would not search stake accounts.");
  }

  let nonce: { address: string; lamports: number }[] = [];
  let nonceChecked = true;
  try {
    // Nonce layout: authority at byte 8 of an 80-byte account.
    nonce = (await search(SYSTEM_PROGRAM_ID, 80, 8, 0)).map((f) => ({ address: f.pubkey, lamports: f.account.lamports }));
  } catch {
    nonceChecked = false;
    warnings.push("Durable-nonce authorities not checked: the RPC endpoint would not search nonce accounts.");
  }

  const stakeList = [...stake.values()].sort((a, b) => b.lamports - a.lamports);
  if (stakeList.length > LIMIT || nonce.length > LIMIT)
    warnings.push(`Only the first ${LIMIT} stake and nonce accounts are listed.`);
  return {
    stakeChecked,
    nonceChecked,
    stakeTotal: stakeList.length,
    nonceTotal: nonce.length,
    stake: stakeList.slice(0, LIMIT),
    nonce: nonce.slice(0, LIMIT),
  };
}

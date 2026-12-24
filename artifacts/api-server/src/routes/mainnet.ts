import { Router, type IRouter } from "express";
import {
  MainnetBlockhashResponse,
  GetMainnetObservatoryResponse,
  MainnetReceiptBody,
  MainnetReceiptResponse,
} from "@workspace/api-zod";
import { resolveRpcUrl, rpcCall } from "../lib/solana-scanner";
import { readMainnetObservatory } from "../lib/mainnet-observatory";
import { decodeBase58, isValidSolanaAddress } from "../lib/ed25519";
const router: IRouter = Router();
const url = resolveRpcUrl("mainnet-beta");
router.get("/mainnet/observatory", async (_req, res): Promise<void> => {
  res.set("Cache-Control", "no-store");
  try {
    res.json(
      GetMainnetObservatoryResponse.parse(await readMainnetObservatory()),
    );
  } catch {
    res.status(502).json({ error: "Could not read Mainnet telemetry." });
  }
});

router.get("/mainnet/blockhash", async (_req, res) => {
  res.set("Cache-Control", "no-store");
  try {
    const { value } = await rpcCall<{ value: { blockhash: string } }>(
      url,
      "getLatestBlockhash",
      [{ commitment: "confirmed" }],
    );
    res.json(MainnetBlockhashResponse.parse(value));
  } catch {
    res.status(502).json({ error: "Could not fetch a Mainnet blockhash." });
  }
});
type Tx = {
  slot: number;
  meta: {
    err: unknown;
    loadedAddresses?: { writable: string[]; readonly: string[] };
  } | null;
  transaction: {
    signatures: string[];
    message: {
      accountKeys: string[];
      instructions: {
        programIdIndex: number;
        accounts: number[];
        data: string;
      }[];
    };
  };
};
router.post("/mainnet/receipt", async (req, res) => {
  const input = MainnetReceiptBody.safeParse(req.body);
  if (
    !input.success ||
    !/^[1-9A-HJ-NP-Za-km-z]+$/.test(input.data.signature) ||
    decodeBase58(input.data.signature).length !== 64 ||
    (input.data.authority && !isValidSolanaAddress(input.data.authority))
  ) {
    res.status(400).json({ error: "Invalid Mainnet receipt parameters." });
    return;
  }
  const { signature, authority } = input.data;
  try {
    const tx = await rpcCall<Tx | null>(url, "getTransaction", [
      signature,
      {
        encoding: "json",
        commitment: "finalized",
        maxSupportedTransactionVersion: 2,
      },
    ]);
    if (
      !tx ||
      tx.meta?.err !== null ||
      tx.transaction.signatures[0] !== signature
    ) {
      res.status(404).json({
        error:
          "No successful finalized transaction found. Wait for finality and retry.",
      });
      return;
    }
    const { accountKeys, instructions } = tx.transaction.message,
      loaded = tx.meta.loadedAddresses;
    const keys = [
      ...accountKeys,
      ...(loaded?.writable ?? []),
      ...(loaded?.readonly ?? []),
    ];
    const state = authority
      ? (
          await rpcCall<{
            value: null | { owner: string; data: [string, string] };
          }>(url, "getAccountInfo", [
            authority,
            {
              encoding: "base64",
              commitment: "finalized",
              minContextSlot: tx.slot,
              dataSlice: { offset: 0, length: 1324 },
            },
          ])
        ).value
      : null;
    res.json(
      MainnetReceiptResponse.parse({
        slot: tx.slot,
        payer: keys[0],
        owner: state?.owner,
        state: state?.data[0],
        instructions: instructions.map((i) => ({
          program: keys[i.programIdIndex],
          accounts: i.accounts.map((j) => keys[j]),
          data: i.data
            ? Buffer.from(decodeBase58(i.data)).toString("base64")
            : "",
        })),
      }),
    );
  } catch {
    res.status(502).json({ error: "Mainnet RPC unavailable. Retry later." });
  }
});
export default router;

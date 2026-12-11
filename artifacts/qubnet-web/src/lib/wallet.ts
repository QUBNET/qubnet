// Strictly read-only wallet detection. Only reads a public key.
// This module NEVER calls signTransaction, signMessage, or sendTransaction.

type PkLike = { toString(): string; toBase58?: () => string };
type Injected = {
  isPhantom?: boolean;
  publicKey?: PkLike | null;
  connect?: (opts?: { onlyIfTrusted?: boolean }) => Promise<{ publicKey?: PkLike } | void>;
};

export type DetectedWallet = { id: string; name: string; provider: Injected };

export function detectWallets(): DetectedWallet[] {
  const w = window as unknown as Record<string, unknown>;
  const out: DetectedWallet[] = [];
  const phantom = (w.phantom as { solana?: Injected } | undefined)?.solana;
  const sol = w.solana as Injected | undefined;
  if (phantom?.connect) out.push({ id: "phantom", name: "Phantom", provider: phantom });
  else if (sol?.connect) out.push({ id: "solana", name: sol.isPhantom ? "Phantom" : "Injected Solana", provider: sol });
  const solflare = w.solflare as Injected | undefined;
  if (solflare?.connect) out.push({ id: "solflare", name: "Solflare", provider: solflare });
  const bp = (w.backpack as { solana?: Injected } | Injected | undefined);
  const bpp = (bp as { solana?: Injected })?.solana ?? (bp as Injected);
  if (bpp?.connect) out.push({ id: "backpack", name: "Backpack", provider: bpp });
  return out;
}

export async function readPublicKey(p: Injected): Promise<string> {
  const res = await p.connect?.();
  const pk = (res && (res as { publicKey?: PkLike }).publicKey) || p.publicKey;
  if (!pk) throw new Error("Wallet did not expose a public key");
  return pk.toBase58 ? pk.toBase58() : pk.toString();
}

// Wallet Standard: discover registered wallets and read accounts via standard:connect only.
type StdWallet = {
  name: string;
  chains?: readonly string[];
  accounts: readonly { address: string }[];
  features: Record<string, unknown>;
};

export function detectStandardWallets(): Promise<StdWallet[]> {
  return new Promise((resolve) => {
    const found: StdWallet[] = [];
    const register = (...ws: StdWallet[]) => {
      ws.forEach((x) => {
        if (x.chains?.some((c) => c.startsWith("solana:")) && !found.find((f) => f.name === x.name)) found.push(x);
      });
      return () => {};
    };
    const api = { register };
    try {
      window.dispatchEvent(new CustomEvent("wallet-standard:app-ready", { detail: api }));
    } catch {
      /* ignore */
    }
    setTimeout(() => resolve(found), 120);
  });
}

export async function readStandardKey(w: StdWallet): Promise<string> {
  const c = w.features["standard:connect"] as { connect: () => Promise<{ accounts: { address: string }[] }> } | undefined;
  const r = c ? await c.connect() : { accounts: w.accounts };
  const a = r.accounts[0]?.address ?? w.accounts[0]?.address;
  if (!a) throw new Error("No account exposed");
  return a;
}
export type { StdWallet };

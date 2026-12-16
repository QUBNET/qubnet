import { useState, useEffect, useRef } from "react";
import { getWallets } from "@wallet-standard/app";
import { base58 } from "@scure/base";
import { mainnetBlockhash, mainnetReceipt } from "@workspace/api-client-react";
import { Panel, Addr, Tag } from "@/components/bits";
import {
  newKey,
  digest,
  draft,
  challenge,
  signProof,
  verifyProof,
  memo,
  memoTx,
  matchReceipt,
  bundle,
  type Proof,
} from "@/lib/identity";
import {
  KeyRound,
  Download,
  ShieldCheck,
  Wallet,
  FileCheck2,
} from "lucide-react";

type WalletApp = ReturnType<ReturnType<typeof getWallets>["get"]>[number];
type Account = WalletApp["accounts"][number];
type Features = {
  "standard:connect": {
    connect: () => Promise<{ accounts: readonly Account[] }>;
  };
  "solana:signMessage": {
    signMessage: (input: {
      account: Account;
      message: Uint8Array;
    }) => Promise<{ signature: Uint8Array }[]>;
  };
  "solana:signAndSendTransaction"?: {
    signAndSendTransaction: (input: {
      account: Account;
      chain: string;
      transaction: Uint8Array;
    }) => Promise<{ signature: Uint8Array }[]>;
  };
};
const features = (w: WalletApp) => w.features as unknown as Features;
const wallets = () =>
  getWallets()
    .get()
    .filter(
      (w) =>
        w.chains.includes("solana:mainnet") &&
        w.features["solana:signMessage"] &&
        w.features["standard:connect"],
    );
const field =
  "block w-full bg-background border border-input rounded-sm p-2 font-mono text-xs focus:border-primary";
const button =
  "inline-flex items-center justify-center gap-2 rounded-sm border border-border bg-background px-3 py-2 font-mono text-xs hover:border-primary disabled:opacity-45 disabled:cursor-not-allowed";
const primary =
  button + " !bg-primary !text-primary-foreground !border-primary";
const caption =
  "font-mono text-[10px] uppercase tracking-wider text-muted-foreground";
function download(obj: unknown, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" }),
  );
  a.download = `qubnet-${name}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
export default function Signing() {
  const [apps, setApps] = useState(wallets),
    [connected, setConnected] = useState<{
      app: WalletApp;
      account: Account;
    }>(),
    [fingerprint, setFingerprint] = useState("");
  const keys = useRef<ReturnType<typeof newKey> | null>(null);
  const [note, setNote] = useState(""),
    [program, setProgram] = useState(""),
    [authority, setAuthority] = useState("");
  const [proof, setProof] = useState<Proof>(),
    [tx, setTx] = useState(""),
    [receipt, setReceipt] = useState(""),
    [consent, setConsent] = useState(false),
    [error, setError] = useState(""),
    [busy, setBusy] = useState("");
  useEffect(() => {
    const registry = getWallets(),
      refresh = () => setApps(wallets());
    const off = registry.on("register", refresh),
      gone = registry.on("unregister", refresh);
    refresh();
    return () => {
      off();
      gone();
      keys.current?.secretKey.fill(0);
    };
  }, []);
  function resetReceipt() {
    setTx("");
    setReceipt("");
    setConsent(false);
  }
  function clear() {
    setProof(undefined);
    resetReceipt();
    setError("");
  }
  async function run(label: string, fn: () => Promise<void>) {
    setBusy(label);
    setError("");
    try {
      await fn();
    } catch (e) {
      const err = e as {
        data?: { error?: string };
        message?: string;
        name?: string;
      };
      setError(
        err.name === "ZodError"
          ? "Invalid public record or address. Check the format."
          : err.data?.error || err.message || "Operation failed.",
      );
    } finally {
      setBusy("");
    }
  }
  function connect(app: WalletApp) {
    void run("Connecting wallet", async () => {
      const { accounts } = await features(app)["standard:connect"].connect();
      const account = accounts.find(
        (a) =>
          a.chains.includes("solana:mainnet") &&
          a.features.includes("solana:signMessage"),
      );
      if (!account)
        throw Error("No Mainnet account with message signing found.");
      setConnected({ app, account });
      setConsent(false);
    });
  }
  function generate() {
    void run("Creating key", async () => {
      const pair = newKey();
      keys.current?.secretKey.fill(0);
      keys.current = pair;
      setFingerprint(digest(pair.publicKey));
      clear();
    });
  }
  function sign() {
    void run("Signing identity", async () => {
      clear();
      const key = keys.current;
      if (!key) throw Error("Generate a session key first.");
      const p = draft(
        key.publicKey,
        connected?.account.address ?? null,
        note,
        program.trim(),
        authority.trim(),
      );
      if (connected) {
        const [out] = await features(connected.app)[
          "solana:signMessage"
        ].signMessage({ account: connected.account, message: challenge(p) });
        p.walletSignature = base58.encode(out.signature);
      }
      setProof(signProof(p, key.secretKey));
    });
  }
  function publish() {
    if (
      !connected ||
      !proof ||
      proof.wallet !== connected.account.address ||
      !consent
    )
      return;
    void run("Awaiting wallet approval", async () => {
      setConsent(false);
      setReceipt("");
      const sender = features(connected.app)["solana:signAndSendTransaction"];
      if (!sender) throw Error("Wallet does not support Mainnet submission.");
      const { blockhash } = await mainnetBlockhash();
      const [out] = await sender.signAndSendTransaction({
        account: connected.account,
        chain: "solana:mainnet",
        transaction: memoTx(proof, blockhash),
      });
      setTx(base58.encode(out.signature));
      setReceipt("Submitted, not yet confirmed. Check finality below.");
    });
  }
  function check() {
    if (!proof) return;
    void run("Reading finalized Mainnet transaction", async () => {
      setReceipt("");
      const evidence = await mainnetReceipt({
        signature: tx.trim(),
        authority: proof.authority ?? undefined,
      });
      setReceipt(
        `${matchReceipt(proof, evidence)} Slot ${evidence.slot.toLocaleString()}.`,
      );
    });
  }
  return (
    <div className="space-y-3 text-xs leading-relaxed">
      <header>
        <h1 className="font-display text-2xl font-bold tracking-wide uppercase">
          PQC Signing Studio
        </h1>
        <p className="text-sm text-muted-foreground">
          Create a public identity proof and check its Solana Mainnet receipt.
          This does not protect funds or change wallet permissions.
        </p>
      </header>
      <div className="flex gap-2 items-center flex-wrap">
        <Tag tone="primary">Experimental</Tag>
        <Tag>Solana Mainnet</Tag>
        <Tag>ML-DSA-44 · FIPS 204</Tag>
        <Tag>Session key only</Tag>
      </div>
      <div aria-live="polite" className="sticky top-12 z-10">
        {(busy || error) && (
          <p className="p-3 bg-card border border-primary text-primary break-words">
            {busy || error}
          </p>
        )}
      </div>
      <fieldset
        disabled={!!busy}
        className="min-w-0 grid lg:grid-cols-2 gap-3 items-start"
      >
        <div className="min-w-0 space-y-3">
          <Panel
            kicker="01"
            title="Wallet association"
            right={<Wallet size={15} />}
          >
            <p className="text-muted-foreground mb-3">
              Connect to prove wallet ownership with a message signature. Skip
              for a local PQC proof only.
            </p>
            {connected ? (
              <div className="space-y-2">
                <Addr value={connected.account.address} full />
                <button
                  className={button}
                  onClick={() => {
                    setConnected(undefined);
                    setConsent(false);
                  }}
                >
                  Unlink from Studio
                </button>
              </div>
            ) : (
              <div className="flex flex-wrap gap-2">
                {apps.map((a, i) => (
                  <button className={button} key={i} onClick={() => connect(a)}>
                    Connect {a.name}
                  </button>
                ))}
                {!apps.length && (
                  <p className="border-l-2 border-primary pl-3">
                    No compatible wallet detected. Open in a separate tab with a
                    Solana Wallet Standard extension enabled.
                  </p>
                )}
              </div>
            )}
          </Panel>
          <Panel
            kicker="02"
            title="Sign a message"
            right={<KeyRound size={15} />}
          >
            <div className="space-y-3">
              <p className="text-muted-foreground">
                The private key stays in this tab. Leaving this page or
                replacing the key discards it. Save your public record before
                leaving.
              </p>
              {fingerprint && (
                <div>
                  <span className={caption}>Session key · SHA-256</span>
                  <div className="break-all font-mono">{fingerprint}</div>
                </div>
              )}
              <button className={button} onClick={generate}>
                {fingerprint ? "Replace session key" : "Generate ML-DSA-44 key"}
              </button>
              <label className="block">
                <span className={caption}>Public note · optional</span>
                <textarea
                  className={field}
                  rows={3}
                  maxLength={500}
                  placeholder="Describe what this proof is for. Never include secrets."
                  value={note}
                  onChange={(e) => {
                    setNote(e.target.value);
                    clear();
                  }}
                />
              </label>
              <details>
                <summary className="cursor-pointer font-mono">
                  Advanced · Qubnet verifier binding
                </summary>
                <div className="space-y-2 mt-2">
                  <p>
                    No deployment configured. Only use a trusted, independently
                    verified program and a fresh authority account (counter 0).
                    This creates public registration and authorization
                    instructions for an external submitter, not a transaction.
                  </p>
                  <input
                    aria-label="Verifier program ID"
                    className={field}
                    placeholder="Mainnet verifier program ID"
                    value={program}
                    onChange={(e) => {
                      setProgram(e.target.value);
                      clear();
                    }}
                  />
                  <input
                    aria-label="Authority account"
                    className={field}
                    placeholder="New authority account address"
                    value={authority}
                    onChange={(e) => {
                      setAuthority(e.target.value);
                      clear();
                    }}
                  />
                </div>
              </details>
              <button
                className={primary}
                disabled={!fingerprint}
                onClick={sign}
              >
                <KeyRound size={14} />
                {connected
                  ? "Sign with wallet + ML-DSA-44"
                  : "Sign locally with ML-DSA-44"}
              </button>
            </div>
          </Panel>
        </div>
        <div className="min-w-0 space-y-3">
          <Panel
            kicker="03"
            title="Public identity record"
            right={<FileCheck2 size={15} />}
          >
            <div className="space-y-3">
              {proof ? (
                <>
                  <div className="text-accent font-mono">
                    ML-DSA-44 verified locally · 2,420 bytes
                  </div>
                  {proof.wallet ? (
                    <>
                      <p>Ed25519 wallet signature verified</p>
                      <Addr value={proof.wallet} full />
                    </>
                  ) : (
                    <p>No wallet association.</p>
                  )}
                  <p className="whitespace-pre-wrap break-all">
                    {proof.message}
                  </p>
                  <div className="break-all font-mono text-[11px] bg-muted p-2">
                    {memo(proof)}
                  </div>
                  <details>
                    <summary className="cursor-pointer">
                      Review signed statement
                    </summary>
                    <pre className="whitespace-pre-wrap break-all">
                      {new TextDecoder().decode(challenge(proof))}
                    </pre>
                  </details>
                  <button
                    className={button}
                    onClick={() => download(proof, "identity")}
                  >
                    <Download size={14} />
                    Download public JSON
                  </button>
                  {proof.program && (
                    <button
                      className={button}
                      onClick={() => download(bundle(proof), "instructions")}
                    >
                      Export verifier instructions
                    </button>
                  )}
                </>
              ) : (
                <p className="text-muted-foreground">
                  Sign a new record or load an existing JSON file. Verification
                  runs locally and does not require a wallet.
                </p>
              )}
              <label className="block">
                <span className={caption}>Import and verify public JSON</span>
                <input
                  type="file"
                  accept=".json,application/json"
                  className="block w-full file:mr-2 file:border file:border-border file:p-2 file:bg-background"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    e.target.value = "";
                    if (f)
                      void run("Verifying record", async () => {
                        clear();
                        if (f.size > 20000) throw Error("File exceeds 20 KB.");
                        setProof(verifyProof(JSON.parse(await f.text())));
                      });
                  }}
                />
              </label>
            </div>
          </Panel>
          <Panel
            kicker="04"
            title="Mainnet receipt"
            right={<ShieldCheck size={15} />}
          >
            <div className="space-y-3">
              <p>
                Publish the record hash as a public memo, or check an existing
                transaction. A memo proves publication, not on-chain ML-DSA
                verification.
              </p>
              {proof?.wallet && connected?.account.address === proof.wallet ? (
                <>
                  <label className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      className="mt-1"
                      checked={consent}
                      onChange={(e) => setConsent(e.target.checked)}
                    />
                    I understand the wallet address and record hash become
                    permanent public data and my wallet pays a Mainnet fee.
                    Review the memo in your wallet.
                  </label>
                  <button
                    className={primary}
                    disabled={!consent}
                    onClick={publish}
                  >
                    Review Mainnet memo in wallet
                  </button>
                </>
              ) : (
                <p className="text-muted-foreground">
                  Publishing requires a wallet-signed proof and its connected
                  wallet.
                </p>
              )}
              <label className="block">
                <span className={caption}>Mainnet transaction signature</span>
                <input
                  className={field}
                  placeholder="Paste a memo or verifier transaction signature"
                  value={tx}
                  onChange={(e) => {
                    setTx(e.target.value);
                    setReceipt("");
                  }}
                />
              </label>
              <button
                className={button}
                disabled={!proof || !tx.trim()}
                onClick={check}
              >
                Check finalized receipt
              </button>
              <div
                role="status"
                className="border-t pt-3 font-mono text-[11px]"
              >
                {receipt || "No finalized receipt checked."}
                {receipt && (
                  <a
                    href={`https://explorer.solana.com/tx/${encodeURIComponent(tx.trim())}`}
                    target="_blank"
                    rel="noreferrer"
                    className="block underline"
                  >
                    View on Solana Explorer ↗
                  </a>
                )}
              </div>
            </div>
          </Panel>
        </div>
      </fieldset>
    </div>
  );
}

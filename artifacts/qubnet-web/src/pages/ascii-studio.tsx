import { useEffect, useMemo, useState } from "react";
import { Link } from "wouter";
import { Search, Copy, Check, Download, Image as ImageIcon, Terminal, Sparkles } from "lucide-react";
import {
  useAnalyzeTransaction,
  type SolanaNetwork,
  type TransactionAnalyzeResponse,
} from "@workspace/api-client-react";
import { useScan } from "@/context/scan-context";
import { Panel, ErrorBox, Empty, Tag, Skel } from "@/components/bits";
import {
  downloadAsciiPng,
  renderTxAscii,
  type AsciiCharset,
  type AsciiMode,
} from "@/lib/tx-ascii";
import { short } from "@/lib/format";
import { cn } from "@/lib/utils";

const NETS: SolanaNetwork[] = ["mainnet-beta", "devnet", "testnet", "custom"];
const SIG_B58 = /^[1-9A-HJ-NP-Za-km-z]{64,128}$/;

const MODES: Array<{ id: AsciiMode; label: string; desc: string }> = [
  {
    id: "fingerprint",
    label: "Cryptographic Fingerprint",
    desc: "Deterministic Drunken Bishop art seeded from the 64-byte signature + slot.",
  },
  {
    id: "packet",
    label: "Wire-Packet PQC Map",
    desc: "Exact byte-level packet heatmap + 4,096 B v1 PQC signature budget bars.",
  },
  {
    id: "flow",
    label: "CPI & Balance Flow Tree",
    desc: "Box-drawing diagram of SOL/token diffs and nested program CPI calls.",
  },
  {
    id: "memo",
    label: "On-Chain Memo / ASCII",
    desc: "Decodes embedded SPL Memo v1/v2 UTF-8 text or multi-line ASCII art verbatim.",
  },
];

const CHARSETS: Array<{ id: AsciiCharset; label: string }> = [
  { id: "blueprint", label: "Blueprint" },
  { id: "blocks", label: "Block Shade" },
  { id: "minimal", label: "Minimal ASCII" },
];

export default function AsciiStudio() {
  const { report } = useScan();
  const analyze = useAnalyzeTransaction();

  const [signature, setSignature] = useState("");
  const [network, setNetwork] = useState<SolanaNetwork>("mainnet-beta");
  const [rpcUrl, setRpcUrl] = useState("");
  const [result, setResult] = useState<TransactionAnalyzeResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [mode, setMode] = useState<AsciiMode>("fingerprint");
  const [charset, setCharset] = useState<AsciiCharset>("blueprint");
  const [copied, setCopied] = useState(false);

  const runFetch = (sig: string, net: SolanaNetwork, customRpc?: string) => {
    const trimmed = sig.trim();
    if (!SIG_B58.test(trimmed)) return;
    setError(null);
    analyze.mutate(
      {
        data: {
          signature: trimmed,
          network: net,
          ...(net === "custom" && customRpc ? { rpcUrl: customRpc } : {}),
        },
      },
      {
        onSuccess: (res) => setResult(res),
        onError: (e) => {
          const d = (e as { data?: { error?: string; details?: string } })?.data;
          setError(
            d?.error
              ? `${d.error}${d.details ? ` — ${d.details}` : ""}`
              : (e as Error)?.message ?? "Failed to fetch transaction from RPC",
          );
        },
      },
    );
  };

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const sigParam = params.get("sig");
    const netParam = params.get("network") as SolanaNetwork | null;
    if (sigParam && SIG_B58.test(sigParam.trim())) {
      const targetNet =
        netParam && NETS.includes(netParam) && netParam !== "custom"
          ? netParam
          : "mainnet-beta";
      setSignature(sigParam.trim());
      setNetwork(targetNet);
      runFetch(sigParam.trim(), targetNet);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const validSig = SIG_B58.test(signature.trim());
  const rpcOk = network !== "custom" || /^https?:\/\//.test(rpcUrl);

  const submit = () => {
    if (!validSig || !rpcOk) return;
    runFetch(signature, network, rpcUrl);
  };

  const ascii = useMemo(
    () => (result ? renderTxAscii(result, mode, charset) : ""),
    [result, mode, charset],
  );

  const copyAscii = () => {
    if (!ascii) return;
    navigator.clipboard?.writeText(ascii);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const downloadTxt = () => {
    if (!ascii || !result) return;
    const blob = new Blob([ascii], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `qubnet-${mode}-${result.signature.slice(0, 10)}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const downloadPng = () => {
    if (!ascii || !result) return;
    downloadAsciiPng(ascii, `qubnet-${mode}-${result.signature.slice(0, 10)}.png`);
  };

  const recentScannedTxs = report?.transactions.slice(0, 5) ?? [];

  return (
    <div className="space-y-4">
      <div className="rise">
        <h1 className="font-display text-2xl font-bold uppercase tracking-wide">
          Transaction ASCII Studio
        </h1>
        <p className="text-sm text-muted-foreground">
          Client-side, strictly read-only ASCII visualizer for any real Solana transaction (legacy, v0, or v1). No on-chain writes, no signing, and no synthetic data.
        </p>
      </div>

      {/* Signature lookup */}
      <Panel
        kicker="01"
        title="Select live Solana transaction"
        testId="panel-ascii-form"
        right={
          <span className="font-mono text-[10px] uppercase tracking-wider text-accent">
            100% client-side · read-only
          </span>
        }
      >
        <div className="grid gap-2.5 lg:grid-cols-[1fr_auto]">
          <div className="relative">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
            <input
              data-testid="input-ascii-signature"
              value={signature}
              onChange={(e) => setSignature(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && submit()}
              placeholder="Paste any Solana transaction signature (base58, 64 bytes)"
              spellCheck={false}
              className={cn(
                "w-full rounded-sm border bg-background pl-8 pr-3 py-2 font-mono text-[13px] outline-none transition-colors focus:border-primary",
                signature && !validSig ? "border-destructive" : "border-input",
              )}
            />
          </div>
          <div className="flex gap-2">
            <select
              data-testid="select-ascii-network"
              value={network}
              onChange={(e) => setNetwork(e.target.value as SolanaNetwork)}
              className="rounded-sm border border-input bg-background px-2 py-2 font-mono text-xs outline-none focus:border-primary"
            >
              {NETS.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
            <button
              data-testid="button-generate-ascii"
              onClick={submit}
              disabled={!validSig || !rpcOk || analyze.isPending}
              className="relative overflow-hidden inline-flex items-center gap-1.5 rounded-sm bg-primary px-4 py-2 text-xs font-semibold uppercase tracking-wider text-primary-foreground hover:brightness-110 disabled:opacity-45 transition"
            >
              {analyze.isPending && (
                <span className="scanline absolute inset-y-0 left-0 w-1/3 bg-white/25" />
              )}
              {analyze.isPending ? "Rendering…" : "Render ASCII"}
            </button>
          </div>
        </div>

        {network === "custom" && (
          <input
            data-testid="input-ascii-rpc-url"
            value={rpcUrl}
            onChange={(e) => setRpcUrl(e.target.value)}
            placeholder="https://mainnet.helius-rpc.com/?api-key=…"
            className="mt-2 w-full rounded-sm border border-input bg-background px-3 py-2 font-mono text-xs outline-none focus:border-primary"
          />
        )}

        {recentScannedTxs.length > 0 && (
          <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="font-mono text-[10px] uppercase text-muted-foreground">
              From active wallet scan:
            </span>
            {recentScannedTxs.map((t) => (
              <button
                key={t.signature}
                onClick={() => {
                  const net = (report?.network as SolanaNetwork) || "mainnet-beta";
                  setSignature(t.signature);
                  setNetwork(net);
                  runFetch(t.signature, net);
                }}
                className="font-mono text-[11px] rounded-sm border border-border px-2 py-0.5 hover:border-primary hover:text-primary transition-colors"
              >
                {short(t.signature, 6)} (v{t.version})
              </button>
            ))}
          </div>
        )}
      </Panel>

      {error && <ErrorBox message={error} onRetry={submit} />}
      {analyze.isPending && !result && <Skel className="h-72" />}

      {!result && !analyze.isPending && !error && (
        <Empty
          icon={<Sparkles className="h-4 w-4" />}
          title="Paste a Solana transaction signature to render ASCII art"
          body="Qubnet fetches the real on-chain transaction bytes and generates deterministic fingerprint art, a wire-packet PQC byte map, and a box-drawing CPI/balance flow tree."
        />
      )}

      {result && (
        <div
          className={cn(
            "space-y-4 transition-opacity",
            analyze.isPending && "opacity-50 pointer-events-none",
          )}
        >
          {/* Mode & Charset Controls */}
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {MODES.map((m) => (
              <button
                key={m.id}
                data-testid={`button-mode-${m.id}`}
                onClick={() => setMode(m.id)}
                className={cn(
                  "text-left border rounded-sm p-3 transition-colors",
                  mode === m.id
                    ? "border-primary bg-primary/10"
                    : "border-card-border bg-card hover:border-foreground/30",
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-display font-semibold uppercase tracking-wide text-[13px]">
                    {m.label}
                  </span>
                  <div className="flex items-center gap-1">
                    {m.id === "memo" && result.memos.length > 0 && (
                      <Tag tone="accent">{result.memos.length} memo{result.memos.length === 1 ? "" : "s"}</Tag>
                    )}
                    {mode === m.id && <Tag tone="primary">active</Tag>}
                  </div>
                </div>
                <p className="text-[11.5px] text-muted-foreground mt-1 leading-snug">
                  {m.desc}
                </p>
              </button>
            ))}
          </div>

          {/* ASCII Canvas Panel */}
          <Panel
            kicker="02"
            title={`Rendered output · ${MODES.find((m) => m.id === mode)?.label}`}
            testId="panel-ascii-output"
            right={
              <div className="flex flex-wrap items-center gap-1.5">
                {mode !== "flow" && mode !== "memo" && (
                  <div className="inline-flex rounded-sm border border-border overflow-hidden mr-1">
                    {CHARSETS.map((c) => (
                      <button
                        key={c.id}
                        data-testid={`button-charset-${c.id}`}
                        onClick={() => setCharset(c.id)}
                        className={cn(
                          "px-2 py-1 font-mono text-[10px] uppercase transition-colors",
                          charset === c.id
                            ? "bg-primary text-primary-foreground"
                            : "bg-card hover:bg-muted",
                        )}
                      >
                        {c.label}
                      </button>
                    ))}
                  </div>
                )}
                <button
                  data-testid="button-copy-ascii"
                  onClick={copyAscii}
                  className="inline-flex items-center gap-1 rounded-sm border border-border bg-card px-2.5 py-1 font-mono text-[10px] uppercase hover:border-primary hover:text-primary transition-colors"
                >
                  {copied ? <Check className="h-3 w-3 text-accent" /> : <Copy className="h-3 w-3" />}
                  {copied ? "Copied" : "Copy"}
                </button>
                <button
                  data-testid="button-download-txt"
                  onClick={downloadTxt}
                  className="inline-flex items-center gap-1 rounded-sm border border-border bg-card px-2.5 py-1 font-mono text-[10px] uppercase hover:border-primary hover:text-primary transition-colors"
                >
                  <Download className="h-3 w-3" /> .TXT
                </button>
                <button
                  data-testid="button-download-png"
                  onClick={downloadPng}
                  className="inline-flex items-center gap-1 rounded-sm border border-border bg-card px-2.5 py-1 font-mono text-[10px] uppercase hover:border-primary hover:text-primary transition-colors"
                >
                  <ImageIcon className="h-3 w-3" /> .PNG
                </button>
              </div>
            }
          >
            <div className="rounded-sm border border-border bg-[#0e1116] text-[#e6edf3] p-4 overflow-x-auto">
              <pre
                data-testid="pre-ascii-art"
                className="font-mono text-[12px] leading-[1.35] whitespace-pre select-all"
              >
                {ascii}
              </pre>
            </div>
            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5 font-mono">
                <Terminal className="h-3.5 w-3.5" />
                Deterministic client-side output from slot {result.slot.toLocaleString()} · v{result.version} · {result.pqcFit.wireBytes} B wire size
              </span>
              <Link
                href={`/transactions?sig=${encodeURIComponent(result.signature)}&network=${encodeURIComponent(result.network)}`}
                className="font-mono text-[11px] text-primary hover:underline"
              >
                Open full security audit in Tx Inspector →
              </Link>
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}

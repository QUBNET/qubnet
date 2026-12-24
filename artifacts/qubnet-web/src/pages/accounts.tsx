import { useMemo, useState } from "react";
import { Coins, Crosshair, Users } from "lucide-react";
import { useClassifyAddress, type ExposureClass, type SolanaNetwork, type WalletProfile } from "@workspace/api-client-react";
import { useScan } from "@/context/scan-context";
import { Panel, Sev, Addr, Tag, PageSkeleton, ErrorBox, Empty, Th, Skel } from "@/components/bits";
import { EXPOSURE_LABEL, exposureTone, fmtNum, sevVar, holdingNoise } from "@/lib/format";
import { cn } from "@/lib/utils";

function Classifier() {
  const cls = useClassifyAddress();
  const [address, setAddress] = useState("");
  const [fetchLive, setFetchLive] = useState(false);
  const [network, setNetwork] = useState<SolanaNetwork>("mainnet-beta");
  const [res, setRes] = useState<WalletProfile | null>(null);
  const err = cls.error as { data?: { error?: string } } | null;
  const go = () => {
    if (!address.trim()) return;
    cls.mutate({ data: { address: address.trim(), fetchLive, network } }, { onSuccess: setRes });
  };
  return (
    <Panel kicker="C" title="RFC 8032 curve classifier" testId="panel-classifier">
      <p className="text-[12px] text-muted-foreground mb-2.5">Decompresses the 32-byte address as an Ed25519 point. On-curve means a private key can exist; off-curve PDAs have no private key to break.</p>
      <div className="flex flex-wrap gap-2">
        <input data-testid="input-classify-address" value={address} onChange={(e) => setAddress(e.target.value)} onKeyDown={(e) => e.key === "Enter" && go()} placeholder="Any Solana address"
          className="flex-1 min-w-[220px] rounded-sm border border-input bg-background px-3 py-2 font-mono text-[12px] outline-none focus:border-primary" />
        <label className="inline-flex items-center gap-1.5 font-mono text-[11px] cursor-pointer select-none">
          <input data-testid="checkbox-fetch-live" type="checkbox" checked={fetchLive} onChange={(e) => setFetchLive(e.target.checked)} className="accent-[hsl(var(--primary))]" /> live RPC metadata
        </label>
        {fetchLive && (
          <select data-testid="select-classify-network" value={network} onChange={(e) => setNetwork(e.target.value as SolanaNetwork)} className="rounded-sm border border-input bg-background px-2 font-mono text-[11px]">
            {["mainnet-beta", "devnet", "testnet"].map((n) => <option key={n}>{n}</option>)}
          </select>
        )}
        <button data-testid="button-classify" onClick={go} disabled={cls.isPending || !address.trim()} className="rounded-sm bg-foreground text-background px-4 py-2 text-xs font-semibold uppercase tracking-wider disabled:opacity-40">
          {cls.isPending ? "Classifying" : "Classify"}
        </button>
      </div>
      {cls.isPending && <Skel className="h-20 mt-3" />}
      {cls.isError && !cls.isPending && <div className="mt-3"><ErrorBox message={err?.data?.error ?? "Classification failed"} onRetry={go} /></div>}
      {res && !cls.isPending && !cls.isError && (
        <div data-testid="result-classify" className="rise mt-3 grid sm:grid-cols-[auto_1fr] gap-4 border border-border rounded-sm p-3 bg-background/60">
          <div className="grid place-items-center h-20 w-20 rounded-full border-2" style={{ borderColor: sevVar(exposureTone(res.exposure) as "high") }}>
            <div className="text-center"><div className="font-display text-lg font-bold leading-none">{res.onCurve ? "ON" : "OFF"}</div><div className="font-mono text-[9px] uppercase">curve</div></div>
          </div>
          <div className="space-y-1.5 text-[12.5px] min-w-0">
            <Addr value={res.address} full />
            <div className="flex flex-wrap gap-1.5"><Tag tone={res.onCurve ? "primary" : "accent"}>{EXPOSURE_LABEL[res.exposure]}</Tag>{res.executable && <Tag>executable</Tag>}</div>
            <div className="font-mono text-[11px] text-muted-foreground">owner {res.owner ?? "—"} · {fmtNum(res.solBalance)} SOL</div>
            <p>{res.note}</p>
          </div>
        </div>
      )}
    </Panel>
  );
}

export default function Accounts() {
  const { report: r, isLoading, error, retry } = useScan();
  const [exp, setExp] = useState<ExposureClass | "all">("all");
  const [showHidden, setShowHidden] = useState(false);
  const tokens = useMemo(() => (r?.holdings ?? []).map((h) => ({ h, noise: holdingNoise(h, r!.wallet.address) })), [r]);
  const hidden = tokens.filter((t) => t.noise.hidden);
  const shown = showHidden ? tokens : tokens.filter((t) => !t.noise.hidden);
  const accts = useMemo(() => (r?.accounts ?? []).filter((a) => exp === "all" || a.exposure === exp).sort((a, b) => b.touchCount - a.touchCount), [r, exp]);

  if (isLoading) return <PageSkeleton />;
  if (error && !r) return <div className="space-y-3"><ErrorBox message={error} onRetry={retry} /><Classifier /></div>;

  return (
    <div className="space-y-3">
      <div className="rise">
        <h1 className="font-display text-2xl font-bold uppercase tracking-wide">Holdings, accounts & curve classifier</h1>
        <p className="text-sm text-muted-foreground">Balances shown in SOL and token UI amounts only. Qubnet never assigns fiat prices.</p>
      </div>
      {!r ? (
        <div className="space-y-3">
          <Empty icon={<Coins className="h-4 w-4" />} title="No live scan yet" body="Run a live on-chain scan from Overview to inspect wallet holdings, delegates, Token-2022 extensions, and touched accounts." />
          <Classifier />
        </div>
      ) : (
        <>
          {r.coverage.warnings.filter(w=>/token/i.test(w)).map(w=><p key={w} className="text-xs text-primary" role="status">{w}</p>)}
          <Panel kicker="H" title={`Holdings · ${shown.length + 1} of ${r.holdings.length + 1}`} testId="panel-holdings">
            {hidden.length > 0 && (
              <div className="mb-3 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
                <button data-testid="button-toggle-hidden-tokens" aria-pressed={showHidden} onClick={() => setShowHidden(!showHidden)} className="rounded-sm border border-input px-2 py-1 font-mono uppercase hover:border-primary">
                  {showHidden ? "Hide" : "Show"} {hidden.length} filtered tokens
                </button>
                <span data-testid="text-hidden-tokens">{hidden.filter((t) => t.h.amountRaw === "0").length} zero balance · {hidden.filter((t) => t.h.mint.endsWith("pump")).length} Pump.fun mints (some may be both). Pump.fun tokens are often spam, not always.</span>
              </div>
            )}
            <div className="-m-3.5 overflow-x-auto">
              <table className="w-full text-[12px]">
                <thead className="border-b border-border"><tr><Th>Asset / mint</Th><Th>Program</Th><Th className="text-right">UI amount</Th><Th>Delegate</Th><Th>Close auth</Th><Th>Extensions</Th><Th>Flags</Th></tr></thead>
                <tbody className="divide-y divide-border">
                  <tr className="bg-muted/30" data-testid="row-holding-sol">
                    <td className="px-3 py-2 font-semibold">Native SOL</td><td className="px-3"><Tag>system</Tag></td>
                    <td className="px-3 text-right font-mono font-semibold">{fmtNum(r.wallet.solBalance, 9)}</td><td className="px-3 text-muted-foreground">—</td><td className="px-3 text-muted-foreground">—</td><td /><td />
                  </tr>
                  {shown.map(({ h, noise }) => (
                    <tr key={h.tokenAccount} data-testid={`row-holding-${h.tokenAccount.slice(0, 8)}`} className="hover:bg-muted/40 align-top">
                      <td className="px-3 py-2"><Addr value={h.mint} n={6} /><div className="font-mono text-[10px] text-muted-foreground">acct {h.tokenAccount.slice(0, 8)}… · {h.state}</div></td>
                      <td className="px-3 py-2"><Tag tone={h.tokenProgram === "token-2022" ? "primary" : "muted"}>{h.tokenProgram}</Tag></td>
                      <td className="px-3 py-2 text-right font-mono">{fmtNum(h.uiAmount, Math.min(20,h.decimals))}<div className="text-[10px] text-muted-foreground">{h.amountRaw} raw · {h.decimals} dp</div></td>
                      <td className="px-3 py-2">{h.delegate ? <div><Addr value={h.delegate} /><div className="font-mono text-[10px]" style={{ color: sevVar("high") }}>raw {h.delegatedAmountRaw}</div></div> : <span className="text-muted-foreground">—</span>}</td>
                      <td className="px-3 py-2"><Addr value={h.closeAuthority} /></td>
                      <td className="px-3 py-2"><div className="flex flex-wrap gap-1">{h.extensions.length ? h.extensions.map((x) => <Tag key={x}>{x}</Tag>) : <span className="text-muted-foreground">—</span>}</div></td>
                      <td className="px-3 py-2"><div className="flex flex-col gap-0.5">{noise.tags.map((t) => <Tag key={t}>{t}</Tag>)}{h.riskFlags.map((f) => <span key={f} className="font-mono text-[10px]" style={{ color: sevVar("high") }}>{f}</span>)}</div></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <div className="grid gap-3 xl:grid-cols-[1fr_420px]">
            <Panel kicker="A" title={`Touched accounts · ${accts.length}`}
              right={<select data-testid="select-exposure" value={exp} onChange={(e) => setExp(e.target.value as ExposureClass | "all")} className="rounded-sm border border-input bg-background px-1.5 py-0.5 font-mono text-[11px]">
                <option value="all">all exposures</option>{Object.entries(EXPOSURE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>}>
              <div className="flex h-2 mb-3 rounded-sm overflow-hidden gap-px">
                <div style={{ flex: r.summary.onCurveAccountsTouched || 0.001, background: sevVar("high") }} title="on-curve" />
                <div style={{ flex: r.summary.offCurvePdasTouched || 0.001, background: sevVar("low") }} title="off-curve PDA" />
              </div>
              <div className="flex gap-4 font-mono text-[10px] text-muted-foreground mb-2">
                <span><b style={{ color: sevVar("high") }}>{r.summary.onCurveAccountsTouched}</b> on-curve</span>
                <span><b style={{ color: sevVar("low") }}>{r.summary.offCurvePdasTouched}</b> off-curve</span>
              </div>
              {accts.length === 0 ? <Empty icon={<Users className="h-4 w-4" />} title="No accounts" body="No accounts match this exposure class." /> : (
                <div className="-mx-3.5 -mb-3.5 overflow-x-auto max-h-[440px]">
                  <table className="w-full text-[12px]">
                    <thead className="sticky top-0 bg-card border-b border-border"><tr><Th>Address</Th><Th>Exposure</Th><Th>Owner</Th><Th className="text-right">Touch</Th><Th className="text-right">Signer</Th><Th className="text-right">Write</Th><Th className="text-right">Lamports</Th></tr></thead>
                    <tbody className="divide-y divide-border">
                      {accts.map((a) => (
                        <tr key={a.address} data-testid={`row-account-${a.address.slice(0, 8)}`} className="hover:bg-muted/40" title={a.note}>
                          <td className="px-3 py-1.5"><Addr value={a.address} n={6} /></td>
                          <td className="px-3"><span className={cn("inline-flex items-center gap-1.5 font-mono text-[11px]")}><span className="h-1.5 w-1.5 rounded-full" style={{ background: sevVar(exposureTone(a.exposure) as "high") }} />{a.lamports==null&&a.onCurve?"On-curve · balance unknown":EXPOSURE_LABEL[a.exposure]}</span></td><td className="px-3"><Addr value={a.owner}/></td>
                          <td className="px-3 text-right font-mono">{a.touchCount}</td>
                          <td className="px-3 text-right font-mono">{a.signerCount}</td>
                          <td className="px-3 text-right font-mono">{a.writableCount}</td>
                          <td className="px-3 text-right font-mono text-[11px]">{a.lamports == null ? "—" : a.lamports.toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
            <div className="space-y-3">
              <Classifier />
              <Panel kicker="W" title="Scanned wallet">
                <div className="space-y-1.5 text-[12.5px]">
                  <Addr value={r.wallet.address} full />
                  <div className="flex gap-1.5"><Sev level={exposureTone(r.wallet.exposure) as "high"} /><Tag>{EXPOSURE_LABEL[r.wallet.exposure]}</Tag></div>
                  <p className="text-muted-foreground">{r.wallet.note}</p>
                </div>
              </Panel>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

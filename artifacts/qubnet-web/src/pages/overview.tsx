import { MigrationChecklist } from "@/components/migration-checklist";
import { ReportComparison } from "@/components/report-comparison";
import { Policy } from "@/components/squads";
import { RiskExplainer } from "@/components/risk-explainer";
import { useMemo, useState } from "react";
import { Link } from "wouter";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Plug, Search, ChevronsDown, ShieldAlert, Inbox, Info } from "lucide-react";
import type { SecurityFindingScope, SeverityLevel, SolanaNetwork } from "@workspace/api-client-react";
import { useScan } from "@/context/scan-context";
import { useToast } from "@/hooks/use-toast";
import { detectWallets, detectStandardWallets, readPublicKey, readStandardKey } from "@/lib/wallet";
import { Panel, Sev, Stat, Addr, Tag, PageSkeleton, ErrorBox, Empty, Th, Skel } from "@/components/bits";
import { SEV_ORDER, sevVar, fmtNum, fmtTime, short, coverageLabel } from "@/lib/format";
import { cn } from "@/lib/utils";

const NETS: SolanaNetwork[] = ["mainnet-beta", "devnet", "testnet", "custom"];
const B58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const tip = { contentStyle: { background: "hsl(var(--card))", border: "1px solid hsl(var(--border))", borderRadius: 2, fontFamily: "JetBrains Mono", fontSize: 11 } };

function Scanner() {
  const { runScan, isScanning, lastRequest } = useScan();
  const { toast } = useToast();
  const [address, setAddress] = useState(lastRequest?.address??"");
  const [network, setNetwork] = useState<SolanaNetwork>(lastRequest?.network??"mainnet-beta");
  const [rpcUrl, setRpcUrl] = useState(lastRequest?.rpcUrl??"");
  const [max, setMax] = useState(lastRequest?.maxTransactions??50);
  const [connecting, setConnecting] = useState(false);
  const valid = B58.test(address.trim());
  const rpcOk = network !== "custom" || /^https?:\/\//.test(rpcUrl);

  const connect = async () => {
    setConnecting(true);
    try {
      const inj = detectWallets();
      let pk: string | null = null;
      let name = "";
      if (inj.length) { pk = await readPublicKey(inj[0].provider); name = inj[0].name; }
      else {
        const std = await detectStandardWallets();
        if (std.length) { pk = await readStandardKey(std[0]); name = std[0].name; }
      }
      if (!pk) throw new Error("No Solana wallet detected. Install Phantom, Solflare, or Backpack, or paste an address.");
      setAddress(pk);
      toast({ title: `${name}: public key read`, description: "Read-only. No signature was requested." });
    } catch (e) {
      toast({ title: "Wallet not connected", description: (e as Error).message, variant: "destructive" });
    } finally { setConnecting(false); }
  };

  const submit = () => {
    if (!valid || !rpcOk || isScanning || connecting) return;
    runScan({ address: address.trim(), network, maxTransactions: max, ...(network === "custom" ? { rpcUrl } : {}) });
  };

  return (
    <section data-testid="panel-scanner" className="border border-card-border bg-card rounded-xl p-3.5">
      <div className="flex flex-col sm:flex-row gap-2">
        <div className="relative flex-1 min-w-0">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
          <input aria-label="Solana public address" data-testid="input-address" value={address} onChange={(e) => setAddress(e.target.value)} onKeyDown={(e) => e.key === "Enter" && submit()}
            placeholder="Wallet, program, mint or multisig address" spellCheck={false}
            className={cn("w-full h-11 rounded-md border bg-background pl-9 pr-3 font-mono text-[13px] outline-none focus:border-primary",
              address && !valid ? "border-destructive" : "border-input")} />
        </div>
        <button data-testid="button-run-scan" onClick={submit} disabled={!valid || !rpcOk || isScanning || connecting}
          className="relative h-11 overflow-hidden whitespace-nowrap rounded-md bg-primary px-6 text-sm font-semibold text-primary-foreground hover:brightness-110 disabled:opacity-45 transition">
          {isScanning && <span className="scanline absolute inset-y-0 left-0 w-1/3 bg-white/25" />}
          {isScanning ? "Scanning" : "Scan"}
        </button>
      </div>
      {address && !valid && <p className="mt-2 text-destructive font-mono text-[11px]">Not a valid base58 address (32–44 chars)</p>}
      <details className="mt-2 text-xs text-muted-foreground" open={network !== "mainnet-beta" || undefined}>
        <summary className="cursor-pointer">Options · {network}</summary>
        <div className="mt-2 flex flex-wrap gap-2">
          <select aria-label="Solana network" data-testid="select-network" value={network} onChange={(e) => setNetwork(e.target.value as SolanaNetwork)}
            className="rounded-md border border-input bg-background px-2 py-2 font-mono text-xs">
            {NETS.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
          <select aria-label="Signatures per page" data-testid="select-max" value={max} onChange={(e) => setMax(Number(e.target.value))}
            className="rounded-md border border-input bg-background px-2 py-2 font-mono text-xs">
            {[25, 50, 100, 200].map((n) => <option key={n} value={n}>{n} tx</option>)}
          </select>
          <button data-testid="button-connect-wallet" onClick={connect} disabled={connecting||isScanning}
            className="inline-flex items-center gap-1.5 rounded-md border border-input bg-card px-3 py-2 hover:border-foreground/40 disabled:opacity-50">
            <Plug className="h-3.5 w-3.5" /> {connecting ? "Reading…" : "Connect wallet"}
          </button>
        </div>
      </details>
      {network === "custom" && (
        <input type="password" autoComplete="off" aria-label="Custom RPC URL" data-testid="input-rpc-url" value={rpcUrl} onChange={(e) => setRpcUrl(e.target.value)} placeholder="https://your-rpc.example/…"
          className="mt-2 w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-xs outline-none focus:border-primary" />
      )}
      <p className="mt-2 text-[11px] text-muted-foreground">Read-only. Public addresses only; no signature is requested.</p>
    </section>
  );
}

export default function Overview() {
  const { report: r, isLoading, isScanning, error, retry, runScan, lastRequest } = useScan();
  const [sevFilter, setSevFilter] = useState<SeverityLevel | "all">("all");
  const [scopeFilter, setScopeFilter] = useState<SecurityFindingScope | "all">("all");
  const [open, setOpen] = useState<string | null>(null);

  const findings = useMemo(() => (r?.findings ?? [])
    .filter((f) => (sevFilter === "all" || f.severity === sevFilter) && (scopeFilter === "all" || f.scope === scopeFilter))
    .sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)), [r, sevFilter, scopeFilter]);

  const holdingsChart = useMemo(() => {
    if (!r) return [];
    const spl = r.holdings.filter((h) => h.tokenProgram === "spl-token").length;
    const t22 = r.holdings.filter((h) => h.tokenProgram === "token-2022").length;
    return [{ name: "SPL Token", value: spl, c: "hsl(var(--chart-3))" }, { name: "Token-2022", value: t22, c: "hsl(var(--chart-1))" }].filter((x) => x.value > 0);
  }, [r]);
  const topPrograms = useMemo(() => [...(r?.programs ?? [])].sort((a, b) => b.invocationCount - a.invocationCount).slice(0, 8)
    .map((p) => ({ name: p.label.length > 16 ? p.label.slice(0, 15) + "…" : p.label, direct: p.directCount, cpi: p.cpiCount })), [r]);

  const scopes = useMemo(() => Array.from(new Set((r?.findings ?? []).map((f) => f.scope))), [r]);

  return (
    <div className={cn("space-y-4", !r && !isScanning && "max-w-2xl mx-auto pt-[8vh]")}>
      {!r && !isScanning && (
        <header className="space-y-3 text-center">
          <p className="text-sm font-semibold text-primary">The migration checklist for Solana teams</p>
          <h1 className="text-4xl sm:text-5xl font-bold tracking-tight">What still depends on Ed25519?</h1>
          <p className="text-muted-foreground">See which keys, authorities and multisigs still depend on Ed25519, before post-quantum registration opens.</p>
        </header>
      )}
      <Scanner />
      {r && <ReportComparison />}
      {error && <ErrorBox message={error} onRetry={retry} />}
      {isLoading ? <PageSkeleton /> : !r ? (
        !isScanning && (
          <details className="text-xs text-muted-foreground">
            <summary className="cursor-pointer text-center">Compare two saved reports</summary>
            <div className="mt-2"><ReportComparison /></div>
          </details>
        )
      ) : (
        <div className={cn("space-y-3 transition-opacity", isScanning && "opacity-50 pointer-events-none")}>
          <MigrationChecklist report={r} rpcUrl={lastRequest?.rpcUrl} />

          {/* Executive summary */}
          <section className="rise border border-card-border bg-card rounded-sm grid lg:grid-cols-[300px_1fr]">
            <div className="p-4 border-b lg:border-b-0 lg:border-r border-card-border relative overflow-hidden">
              <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">Overall risk</div>
              <div data-testid="text-risk-level" className="font-display text-5xl font-bold uppercase leading-none mt-1.5" style={{ color: sevVar(r.summary.overallRiskLevel) }}>{r.summary.overallRiskLevel}</div>
              <div className="mt-4 flex items-end justify-between">
                <div>
                  <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">PQC readiness · heuristic</div>
                  <div data-testid="text-pqc-score" className="font-display text-3xl font-semibold tabular-nums">{r.summary.pqcReadinessScore}<span className="text-base text-muted-foreground">/100</span></div>
                  <div data-testid="text-score-coverage" className="font-mono text-[10px] text-muted-foreground max-w-[180px]">{coverageLabel(r.coverage)}</div>
                </div>
                <Addr value={r.wallet.address} n={5} />
              </div>
              <div className="mt-2 h-1.5 bg-muted rounded-full overflow-hidden">
                <div className="h-full bg-primary origin-left transition-transform duration-700" style={{ transform: `scaleX(${r.summary.pqcReadinessScore / 100})` }} />
              </div>
              <div className="mt-3 flex h-2 rounded-sm overflow-hidden gap-px">
                {SEV_ORDER.map((s) => r.summary.findingsBySeverity[s] > 0 && (
                  <div key={s} title={`${s}: ${r.summary.findingsBySeverity[s]}`} style={{ flex: r.summary.findingsBySeverity[s], background: sevVar(s) }} />
                ))}
              </div>
              <div className="mt-1.5 flex flex-wrap gap-x-3 font-mono text-[10px] text-muted-foreground">
                {SEV_ORDER.map((s) => <span key={s}><span style={{ color: sevVar(s) }}>{r.summary.findingsBySeverity[s]}</span> {s}</span>)}
              </div>
              <RiskExplainer report={r} />
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-4">
              <Stat label="SOL balance" value={fmtNum(r.wallet.solBalance,9)} sub={`${r.wallet.lamports.toLocaleString()} lamports · no fiat`} testId="text-sol-balance" />
              <Stat label="Key exposure" value={r.wallet.exposure==="SYSTEM"?"System":r.wallet.onCurve ? "On-curve" : "Off-curve"} sub={r.wallet.exposure.replace(/_/g, " ").toLowerCase()} tone={r.wallet.onCurve ? sevVar("high") : sevVar("low")} />
              <Stat label="Programs" value={r.summary.uniqueProgramsInteracted} sub={`${r.summary.cpiProgramsCount} via CPI`} />
              <Stat label="Upgradeable" value={r.summary.upgradeableProgramsCount} sub="mutable program surface" tone={r.summary.upgradeableProgramsCount ? sevVar("medium") : undefined} />
              <Stat label="Accounts touched" value={r.summary.uniqueAccountsTouched} sub={`${r.summary.onCurveAccountsTouched} on-curve · ${r.summary.offCurvePdasTouched} PDA`} />
              <Stat label="Token accounts" value={r.summary.tokenAccountsCount} sub={`${r.summary.delegatedTokenAccountsCount} delegated`} tone={r.summary.delegatedTokenAccountsCount ? sevVar("high") : undefined} />
              <Stat label="Failed tx" value={r.summary.failedTransactionsCount} sub={`of ${r.coverage.transactionsFetched} fetched`} />
              <Stat label="Findings" value={r.summary.totalFindings} sub={`${r.summary.findingsBySeverity.critical + r.summary.findingsBySeverity.high} critical/high`} />
            </div>
          </section>

          {/* Coverage */}
          <Panel kicker="02" title="Scan coverage" testId="panel-coverage"
            right={<span className="font-mono text-[10px] text-muted-foreground">{r.rpcEndpoint} · {new Date(r.scannedAt).toLocaleString()}</span>}>
            <div className="grid sm:grid-cols-[1fr_auto] gap-3 items-start">
              <div className="grid grid-cols-2 md:grid-cols-5 gap-3 font-mono text-xs">
                <div><div className="text-muted-foreground text-[10px] uppercase">Signatures</div>{r.coverage.signaturesScanned}</div>
                <div><div className="text-muted-foreground text-[10px] uppercase">Fetched</div>{r.coverage.transactionsFetched}</div>
                <div><div className="text-muted-foreground text-[10px] uppercase">Fetch failures</div>{r.coverage.transactionsFailedToFetch}</div>
                <div><div className="text-muted-foreground text-[10px] uppercase">Oldest</div>{fmtTime(r.coverage.oldestBlockTime)}</div>
                <div><div className="text-muted-foreground text-[10px] uppercase">Newest</div>{fmtTime(r.coverage.newestBlockTime)}</div>
              </div>
              {r.mode === "live" && r.coverage.hasMoreHistory && r.coverage.nextBeforeSignature && lastRequest && (
                <button data-testid="button-load-older" disabled={isScanning}
                  onClick={() => runScan({ ...lastRequest, beforeSignature: r.coverage.nextBeforeSignature! }, true)}
                  className="inline-flex items-center gap-1.5 rounded-sm border border-input px-3 py-1.5 font-mono text-[11px] uppercase hover:border-primary hover:text-primary">
                  <ChevronsDown className="h-3.5 w-3.5" /> Load older history
                </button>
              )}
            </div>
            <p className="mt-2.5 flex gap-1.5 text-[11px] text-muted-foreground"><Info className="h-3.5 w-3.5 shrink-0" />
              This score is guidance, not certification. Coverage reflects RPC history available from this endpoint, not guaranteed full genesis history.{r.coverage.hasMoreHistory ? " Older history exists beyond this window." : ""}
            </p>
            {r.coverage.warnings.length > 0 && (
              <ul className="mt-2 space-y-1">{r.coverage.warnings.map((w, i) => (
                <li key={i} data-testid={`text-warning-${i}`} className="font-mono text-[11px] border-l-2 pl-2 py-0.5" style={{ borderColor: sevVar("medium") }}>{w}</li>
              ))}</ul>
            )}
          </Panel>

          {/* PQ Migration Readiness Checklist */}
          <Panel
            kicker="02B"
            title="Solana post-quantum migration readiness (target: February 2027)"
            testId="panel-pq-readiness"
            right={<span className="font-mono text-[10px] uppercase text-muted-foreground">PQ Key Registry · Ed25519-PoKoS · Quantumglow</span>}
          >
            <div className="grid gap-3 md:grid-cols-3 text-[12px]">
              <div className="border border-border rounded-sm p-3 bg-background/60 space-y-1">
                <div className="font-mono text-[10px] uppercase text-muted-foreground">1 · Seed vs. raw key (Ed25519-PoKoS)</div>
                <div className="font-semibold">
                  {r.wallet.onCurve ? "On-curve address" : r.wallet.exposure==="OFF_CURVE_PDA" ? "Off-curve address" : "System or special address"}
                </div>
                <p className="text-muted-foreground leading-snug">
                  {r.wallet.onCurve
                    ? "Check key provenance privately. Proposed seed-based recovery may not cover raw imported keys. Never enter a seed phrase here."
                    : "For a PDA, review the controlling program and its upgrade authority. Curve position alone does not establish governance."}
                </p>
              </div>
              <div className="border border-border rounded-sm p-3 bg-background/60 space-y-1">
                <div className="font-mono text-[10px] uppercase text-muted-foreground">2 · PQ Key Registry (planned)</div>
                <div className="font-semibold">Multi-scheme backup commitment</div>
                <p className="text-muted-foreground leading-snug">
                  Plan to register a 32-byte Merkle root (~0.0014 SOL refundable deposit) combining a compact lattice key (Falcon-512 / ML-DSA-44) and a hash-based backup (SLH-DSA-128s) for cryptographic agility.
                </p>
              </div>
              <div className="border border-border rounded-sm p-3 bg-background/60 space-y-1">
                <div className="font-mono text-[10px] uppercase text-muted-foreground">3 · Connected surface & consensus</div>
                <div className="font-semibold">
                  {r.summary.upgradeableProgramsCount} upgradeable · {r.findings.filter((f) => f.id.includes("ecc-precompile")).length} ECC precompile · {r.findings.filter((f) => f.id.includes("consensus")).length} Stake/Vote
                </div>
                <p className="text-muted-foreground leading-snug">
                  {r.findings.some((f) => f.id.startsWith("wallet-vector-scheme"))
                    ? "Blueshift Vector account detected on this address. Keep Ed25519 fee-payer balances minimal until base-layer PQ ships."
                    : "Most programs inherit Solana's base PQ switch automatically, except custom ECC precompile verifiers (bridges) and Stake/Vote accounts (Phase 2 Quantumglow, end of 2027)."}
                </p>
              </div>
            </div>
            <div className="mt-3 text-xs leading-relaxed">
              <p className="mb-2">{r.pqcAssessment.curveAnalysis.arxiv261213694Summary} {r.pqcAssessment.curveAnalysis.ed25519EstimateStatus} <Link className="text-primary underline" href="/standards">PQC standards and implementation guidance</Link></p>
              <span className="font-mono uppercase text-primary">4 · Squads v4 governance</span>
              <p className="text-muted-foreground">Scan the multisig account to check voting permissions and PQC requirements. For a vault upgrade authority, verify its multisig link under Programs &amp; CPI. The December 2026 Squads test demonstrated mixed approvals, not a network-wide change.</p>
              {r.squads && <Policy policy={r.squads}/>}
            </div>
          </Panel>

          {/* Charts */}
          <div className="grid gap-3 xl:grid-cols-[1.4fr_1fr_1fr]">
            <Panel kicker="03" title="Transaction activity">
              {r.activitySeries.length === 0 ? <Empty icon={<Inbox className="h-4 w-4" />} title="No activity" body="No transactions in the scanned window." /> : (
                <div className="h-48"><ResponsiveContainer>
                  <AreaChart data={r.activitySeries} margin={{ left: -24, right: 4, top: 4 }}>
                    <CartesianGrid stroke="hsl(var(--border))" strokeDasharray="2 3" vertical={false} />
                    <XAxis dataKey="date" tick={{ fontSize: 10, fontFamily: "JetBrains Mono" }} stroke="hsl(var(--muted-foreground))" />
                    <YAxis tick={{ fontSize: 10, fontFamily: "JetBrains Mono" }} stroke="hsl(var(--muted-foreground))" allowDecimals={false} />
                    <Tooltip {...tip} />
                    <Area type="stepAfter" dataKey="success" stackId="1" stroke="hsl(var(--chart-2))" fill="hsl(var(--chart-2) / 0.2)" />
                    <Area type="stepAfter" dataKey="failed" stackId="1" stroke="hsl(var(--chart-5))" fill="hsl(var(--chart-5) / 0.25)" />
                    <Area type="stepAfter" dataKey="cpiInvocations" stroke="hsl(var(--chart-1))" fill="none" strokeDasharray="3 2" />
                  </AreaChart>
                </ResponsiveContainer></div>
              )}
            </Panel>
            <Panel kicker="04" title="Token programs">
              {holdingsChart.length === 0 ? <Empty icon={<Inbox className="h-4 w-4" />} title="No token accounts" body="No token balances returned. Check scan coverage for RPC limitations." /> : (
                <div className="flex items-center gap-3 h-48">
                  <div className="h-full flex-1"><ResponsiveContainer>
                    <PieChart><Pie data={holdingsChart} dataKey="value" innerRadius="58%" outerRadius="88%" paddingAngle={2} stroke="none">
                      {holdingsChart.map((h) => <Cell key={h.name} fill={h.c} />)}
                    </Pie><Tooltip {...tip} /></PieChart>
                  </ResponsiveContainer></div>
                  <div className="space-y-2 font-mono text-[11px]">
                    {holdingsChart.map((h) => <div key={h.name} className="flex items-center gap-2"><span className="h-2 w-2" style={{ background: h.c }} />{h.name}<b className="ml-1">{h.value}</b></div>)}
                    <div className="text-muted-foreground pt-1 border-t border-border">+ native SOL</div>
                  </div>
                </div>
              )}
            </Panel>
            <Panel kicker="05" title="Top invoked programs">
              {topPrograms.length === 0 ? <Empty icon={<Inbox className="h-4 w-4" />} title="No programs" body="No invocations captured." /> : (
                <div className="h-48"><ResponsiveContainer>
                  <BarChart data={topPrograms} layout="vertical" margin={{ left: 0, right: 4 }}>
                    <XAxis type="number" hide allowDecimals={false} />
                    <YAxis type="category" dataKey="name" width={96} tick={{ fontSize: 10, fontFamily: "JetBrains Mono" }} stroke="hsl(var(--muted-foreground))" />
                    <Tooltip {...tip} cursor={{ fill: "hsl(var(--muted))" }} />
                    <Bar dataKey="direct" stackId="a" fill="hsl(var(--chart-3))" />
                    <Bar dataKey="cpi" stackId="a" fill="hsl(var(--chart-1))" />
                  </BarChart>
                </ResponsiveContainer></div>
              )}
            </Panel>
          </div>

          {/* Findings */}
          <Panel kicker="06" title={`Security findings · ${findings.length}`} testId="panel-findings"
            right={
              <div className="flex gap-1.5">
                <select data-testid="select-severity" value={sevFilter} onChange={(e) => setSevFilter(e.target.value as SeverityLevel | "all")} className="rounded-sm border border-input bg-background px-1.5 py-0.5 font-mono text-[11px]">
                  <option value="all">all severities</option>{SEV_ORDER.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
                <select data-testid="select-scope" value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value as SecurityFindingScope | "all")} className="rounded-sm border border-input bg-background px-1.5 py-0.5 font-mono text-[11px]">
                  <option value="all">all scopes</option>{scopes.map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
                </select>
              </div>
            }>
            {findings.length === 0 ? <Empty icon={<ShieldAlert className="h-4 w-4" />} title="Nothing matches" body="No findings match these filters." /> : (
              <ul className="-m-3.5 divide-y divide-border">
                {findings.map((f) => (
                  <li key={f.id} data-testid={`row-finding-${f.id}`} className="relative">
                    <span className="absolute left-0 inset-y-0 w-[3px]" style={{ background: sevVar(f.severity) }} />
                    <button onClick={() => setOpen(open === f.id ? null : f.id)} className="w-full text-left px-4 py-2.5 grid grid-cols-[84px_1fr_auto] gap-3 items-center hover:bg-muted/50 transition-colors">
                      <Sev level={f.severity} />
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium truncate">{f.title}</div>
                        <div className="font-mono text-[10px] text-muted-foreground truncate">{f.affectedLabel ?? short(f.affectedAddress, 6)}{f.standardRef ? ` · ${f.standardRef}` : ""}</div>
                      </div>
                      <Tag>{f.scope.replace("_", " ")}</Tag>
                    </button>
                    {open === f.id && (
                      <div className="rise px-4 pb-3.5 pl-[108px] grid md:grid-cols-2 gap-3 text-[12.5px]">
                        <p className="md:col-span-2 text-foreground/85">{f.description}</p>
                        <div><div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Evidence</div><pre className="font-mono text-[11px] whitespace-pre-wrap break-all bg-muted/60 p-2 rounded-sm max-h-56 overflow-auto">{f.evidence}</pre></div>
                        <div><div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Recommendation</div><p>{f.recommendation}</p>
                          {f.affectedAddress && <div className="mt-2"><Addr value={f.affectedAddress} full /></div>}
                            {f.affectedAddresses && <div className="mt-2 max-h-56 overflow-auto space-y-1">{f.affectedAddresses.map((a) => <div key={a}><Addr value={a} full /></div>)}</div>}</div>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {/* Transactions */}
          <Panel kicker="07" title={`Recent transactions · ${r.transactions.length}`}>
            {r.transactions.length === 0 ? <Empty icon={<Inbox className="h-4 w-4" />} title="No transactions" body="No transaction details available. Check scan coverage." /> : (
              <div className="-m-3.5 overflow-x-auto max-h-[420px]">
                <table className="w-full text-[12px]">
                  <thead className="sticky top-0 bg-card border-b border-border"><tr><Th>Signature</Th><Th>Time</Th><Th>Slot</Th><Th>Status</Th><Th>Ver</Th><Th>Keys / loaded</Th><Th className="text-right">Fee (lamports)</Th><Th className="text-right">Direct / CPI</Th></tr></thead>
                  <tbody className="divide-y divide-border">
                    {r.transactions.map((t) => (
                      <tr key={t.signature} data-testid={`row-tx-${t.signature.slice(0, 8)}`} className="hover:bg-muted/40">
                        <td className="px-3 py-1.5">
                          <Link
                            href={`/transactions?sig=${encodeURIComponent(t.signature)}&network=${encodeURIComponent(r.network)}`}
                            className="font-mono text-[11px] text-primary hover:underline"
                            title="Inspect this transaction in Tx Inspector"
                          >
                            {short(t.signature, 8)}
                          </Link>
                        </td>
                        <td className="px-3 font-mono text-[11px] whitespace-nowrap">{fmtTime(t.blockTime)}</td>
                        <td className="px-3 font-mono text-[11px]">{t.slot.toLocaleString()}</td>
                        <td className="px-3">{t.status === "success" ? <Tag tone="accent">ok</Tag> : <span title={t.errorMessage ?? ""}><Tag tone="primary">failed</Tag></span>}</td>
                        <td className="px-3 font-mono text-[11px]">{t.version}</td><td className="px-3 font-mono text-xs">{t.accountKeysCount} / {t.loadedAddressesCount}</td>
                        <td className="px-3 font-mono text-[11px] text-right">{t.feeLamports.toLocaleString()}</td>
                        <td className="px-3 font-mono text-[11px] text-right">{t.directProgramIds.length} / {t.cpiProgramIds.length}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}
      {isScanning && !r && <Skel className="h-64" />}
    </div>
  );
}

import { mixedFit } from "@/lib/mixed-fit";
import { useEffect, useState } from "react";
import { Link } from "wouter";
import { Search, ShieldAlert, Terminal, Lock, Unlock, HelpCircle, CheckCircle2, XCircle, Layers } from "lucide-react";
import {
  useAnalyzeTransaction,
  type SolanaNetwork,
  type TransactionAnalyzeResponse,
} from "@workspace/api-client-react";
import { Panel, Sev, Addr, Tag, Stat, ErrorBox, Empty, Th, Skel } from "@/components/bits";
import { EXPOSURE_LABEL, exposureTone, fmtNum, fmtTime, sevVar, short } from "@/lib/format";
import { cn } from "@/lib/utils";

const NETS: SolanaNetwork[] = ["mainnet-beta", "devnet", "testnet", "custom"];
const SIG_B58 = /^[1-9A-HJ-NP-Za-km-z]{64,128}$/;

function MixedBudget({tx}:{tx:TransactionAnalyzeResponse}) {
  const m=mixedFit(tx.pqcFit.wireBytes);
  return <div className="border-y border-border py-3 my-3 space-y-1 text-xs">
    <div className="font-mono uppercase text-primary">Mixed approval estimate · Falcon-512 + ML-DSA-44</div>
    <div className="font-semibold">{m.total.toLocaleString()} B / 4,096 B · {Math.abs(m.remaining).toLocaleString()} B {m.fits?'remaining':'over'}</div>
    <p className="text-muted-foreground">{tx.pqcFit.wireEstimated?'Estimated':'Measured'} packet + 3,086 B (666 + 2,420). Retains native signatures. Assumes both public keys are already on-chain; carrying them makes it {m.totalWithKeys.toLocaleString()} B ({m.fitsWithKeys?'fits':'over'}). Excludes new accounts, verifier instructions and version conversion. Only 1,010 B remains for all other data, so separate approvals may be needed. Not a reconstruction of the Squads test.</p>
  </div>;
}

function Mutability({ isImmutable, isUpgradeable }: { isImmutable: boolean | null; isUpgradeable: boolean | null }) {
  if (isImmutable) return <span className="inline-flex items-center gap-1 text-accent font-mono text-[11px]"><Lock className="h-3 w-3" />immutable</span>;
  if (isUpgradeable) return <span className="inline-flex items-center gap-1 font-mono text-[11px]" style={{ color: sevVar("medium") }}><Unlock className="h-3 w-3" />upgradeable</span>;
  return <span className="inline-flex items-center gap-1 text-muted-foreground font-mono text-[11px]"><HelpCircle className="h-3 w-3" />unknown</span>;
}

export default function Transactions() {
  const analyze = useAnalyzeTransaction();
  const [signature, setSignature] = useState("");
  const [network, setNetwork] = useState<SolanaNetwork>("mainnet-beta");
  const [rpcUrl, setRpcUrl] = useState("");
  const [result, setResult] = useState<TransactionAnalyzeResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [openFinding, setOpenFinding] = useState<string | null>(null);
  const [showLogs, setShowLogs] = useState(false);

  const runAnalysis = (sig: string, net: SolanaNetwork, customRpc?: string) => {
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
        onSuccess: (res) => {
          setResult(res);
          setOpenFinding(null);
        },
        onError: (e) => {
          const d = (e as { data?: { error?: string; details?: string } })?.data;
          setError(
            d?.error
              ? `${d.error}${d.details ? ` — ${d.details}` : ""}`
              : (e as Error)?.message ?? "Transaction analysis failed",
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
      const targetNet = netParam && NETS.includes(netParam) && netParam !== "custom" ? netParam : "mainnet-beta";
      setSignature(sigParam.trim());
      setNetwork(targetNet);
      runAnalysis(sigParam.trim(), targetNet);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const validSig = SIG_B58.test(signature.trim());
  const rpcOk = network !== "custom" || /^https?:\/\//.test(rpcUrl);

  const submit = () => {
    if (!validSig || !rpcOk) return;
    runAnalysis(signature, network, rpcUrl);
  };

  const onCurveCount = result ? result.accounts.filter((a) => a.onCurve).length : 0;
  const pdaCount = result ? result.accounts.filter((a) => a.exposure === "OFF_CURVE_PDA").length : 0;
  const cpiCount = result ? result.instructions.filter((i) => i.isCpi).length : 0;

  return (
    <div className="space-y-4">
      <div className="rise">
        <h1 className="font-display text-2xl font-bold uppercase tracking-wide">Transaction signature analyzer</h1>
        <p className="text-sm text-muted-foreground">
          Inspect any Solana transaction signature (legacy, v0, or v1) live on-chain for PQC packet-size fit, Ed25519 signer exposure, CPI call tree, program upgradeability, and SOL/token balance diffs.
        </p>
      </div>

      {/* Input form */}
      <Panel
        kicker="01"
        title="Inspect transaction signature"
        testId="panel-tx-inspector-form"
        right={<span className="font-mono text-[10px] uppercase tracking-wider text-accent">live rpc · legacy / v0 / v1</span>}
      >
        <div className="grid gap-2.5 lg:grid-cols-[1fr_auto]">
          <div className="relative">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
            <input
              data-testid="input-tx-signature"
              value={signature}
              onChange={(e) => setSignature(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && submit()}
              placeholder="Paste Solana transaction signature hash (base58, 64 bytes)"
              spellCheck={false}
              className={cn(
                "w-full rounded-sm border bg-background pl-8 pr-3 py-2 font-mono text-[13px] outline-none transition-colors focus:border-primary",
                signature && !validSig ? "border-destructive" : "border-input",
              )}
            />
          </div>
          <div className="flex gap-2">
            <select
              data-testid="select-tx-network"
              value={network}
              onChange={(e) => setNetwork(e.target.value as SolanaNetwork)}
              className="rounded-sm border border-input bg-background px-2 py-2 font-mono text-xs outline-none focus:border-primary"
            >
              {NETS.map((n) => (
                <option key={n} value={n}>{n}</option>
              ))}
            </select>
            <button
              data-testid="button-analyze-tx"
              onClick={submit}
              disabled={!validSig || !rpcOk || analyze.isPending}
              className="relative overflow-hidden inline-flex items-center gap-1.5 rounded-sm bg-primary px-4 py-2 text-xs font-semibold uppercase tracking-wider text-primary-foreground hover:brightness-110 disabled:opacity-45 transition"
            >
              {analyze.isPending && <span className="scanline absolute inset-y-0 left-0 w-1/3 bg-white/25" />}
              {analyze.isPending ? "Analyzing…" : "Analyze tx"}
            </button>
          </div>
        </div>
        {network === "custom" && (
          <input
            data-testid="input-tx-rpc-url"
            value={rpcUrl}
            onChange={(e) => setRpcUrl(e.target.value)}
            placeholder="https://mainnet.helius-rpc.com/?api-key=…"
            className="mt-2 w-full rounded-sm border border-input bg-background px-3 py-2 font-mono text-xs outline-none focus:border-primary"
          />
        )}
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
          {signature && !validSig && (
            <span className="text-destructive font-mono">Not a valid base58 Solana transaction signature (64–128 chars)</span>
          )}
          <span>Fetches live transaction bytes, evaluates exact wire size against Solana's 1,232 B legacy and 4,096 B v1 limits, and audits all touched programs and signers.</span>
        </div>
      </Panel>

      {error && <ErrorBox message={error} onRetry={submit} />}
      {analyze.isPending && !result && <Skel className="h-64" />}

      {!result && !analyze.isPending && !error && (
        <Empty
          icon={<Layers className="h-4 w-4" />}
          title="Ready to analyze a Solana transaction"
          body="Paste any Solana transaction signature above (legacy, v0, or v1) and click Analyze tx, or click any signature from a wallet scan on Overview."
        />
      )}

      {result && (
        <div className={cn("space-y-4 transition-opacity", analyze.isPending && "opacity-50 pointer-events-none")}>
          {/* Executive Summary */}
          <section className="rise border border-card-border bg-card rounded-sm grid lg:grid-cols-[290px_1fr]">
            <div className="p-4 border-b lg:border-b-0 lg:border-r border-card-border">
              <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">Transaction status</div>
              <div
                data-testid="text-tx-status"
                className="font-display text-4xl font-bold uppercase leading-none mt-1.5"
                style={{ color: result.status === "success" ? sevVar("low") : sevVar("critical") }}
              >
                {result.status}
              </div>
              <div className="mt-3 space-y-1 font-mono text-[11px]">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Version</span>
                  <span data-testid="text-tx-version" className="font-semibold">
                    {result.version === "legacy" ? "legacy (1,232 B)" : `v${result.version} (${result.pqcFit.txLimitBytes.toLocaleString()} B)`}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Slot</span>
                  <span>{result.slot.toLocaleString()}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Block time</span>
                  <span>{fmtTime(result.blockTime)}</span>
                </div>
              </div>
              <div className="mt-3 pt-2 border-t border-border">
                <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Signature</div>
                <Addr value={result.signature} n={10} />
                <div className="mt-2">
                  <Link
                    href={`/ascii?sig=${encodeURIComponent(result.signature)}&network=${encodeURIComponent(result.network)}`}
                    data-testid="link-open-ascii-studio"
                    className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase text-primary hover:underline"
                  >
                    <Terminal className="h-3 w-3" /> Open in ASCII Studio →
                  </Link>
                </div>
              </div>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-4">
              <Stat label="Wire size" value={`${result.pqcFit.wireBytes.toLocaleString()} B`} sub={`limit ${result.pqcFit.txLimitBytes.toLocaleString()} B`} testId="text-tx-wire-bytes" />
              <Stat label="Fee" value={result.feeLamports.toLocaleString()} sub="lamports" />
              <Stat label="Compute units" value={result.computeUnitsConsumed != null ? result.computeUnitsConsumed.toLocaleString() : "—"} sub="CU consumed" />
              <Stat label="Signatures" value={result.signaturesCount} sub={`${result.signers.length} signer account(s)`} />
              <Stat label="Accounts" value={result.accounts.length} sub={`${onCurveCount} on-curve · ${pdaCount} PDA`} />
              <Stat label="Programs" value={result.programs.length} sub={`${cpiCount} CPI call(s)`} />
              <Stat label="Token deltas" value={result.tokenDeltas.length} sub="mint balance entries" />
              <Stat label="Findings" value={result.findings.length} sub={`${result.findings.filter((f) => f.severity === "critical" || f.severity === "high").length} critical/high`} />
            </div>
          </section>

          {/* PQC Packet-Size Fit */}
          <Panel
            kicker="02"
            title="Post-quantum signature fit (Solana v1 4,096 B budget)"
            testId="panel-tx-pqc-fit"
            right={
              <span className="font-mono text-[10px] text-muted-foreground">
                {result.pqcFit.supportsAlt ? "ALTs supported (v0)" : "No ALTs (v1 / legacy)"} · {result.rpcEndpoint}
              </span>
            }
          >
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3 mb-3">
              {[
                { std: "NIST FIPS 206 (Draft)", name: "Falcon-512 (666 B/sig)", fits: result.pqcFit.falcon512Fits, withKey: result.pqcFit.falcon512FitsWithKey },
                { std: "Vector · DKKW25 (stateful)", name: "Winternitz (849 B/sig)", fits: result.pqcFit.vectorWinternitzFits },
                { std: "Vector · DKKW25 (stateful)", name: "XMSS h=8 (1,037 B/sig)", fits: result.pqcFit.vectorXmssFits },
                { std: "NIST FIPS 204", name: "ML-DSA-44 (2,420 B/sig)", fits: result.pqcFit.mlDsa44Fits, withKey: result.pqcFit.mlDsa44FitsWithKey },
                { std: "NIST SP 800-208 (stateful)", name: "RFC 8391 XMSS (~2,500 B)", fits: result.pqcFit.xmssFits, withKey: result.pqcFit.xmssFitsWithKey },
                { std: "NIST FIPS 205", name: "SLH-DSA-128s (7,856 B/sig)", fits: result.pqcFit.slhDsaFits, withKey: result.pqcFit.slhDsaFitsWithKey },
              ].map((item) => (
                <div key={item.name} className="border border-border rounded-sm p-2.5 bg-background/60 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-mono text-[10px] uppercase text-muted-foreground truncate">{item.std}</div>
                    <div className="font-semibold text-[12.5px] truncate">{item.name}</div>
                  </div>
                  {item.fits && item.withKey === false ? (
                    <span className="font-mono text-[11px] text-primary text-right shrink-0">fits only if key<br />is on-chain</span>
                  ) : item.fits ? (
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-accent shrink-0"><CheckCircle2 className="h-3.5 w-3.5" /> fits v1</span>
                  ) : (
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] shrink-0" style={{ color: sevVar("critical") }}><XCircle className="h-3.5 w-3.5" /> exceeds v1</span>
                  )}
                </div>
              ))}
            </div>
            <p className="text-[11.5px] text-muted-foreground mb-1">Sizes assume each public key is already stored on-chain, unless a result says otherwise.</p>
            <MixedBudget tx={result}/>
            <p className="text-[12.5px] text-foreground/85">{result.pqcFit.note}</p>
            <p className="text-[11.5px] text-muted-foreground mt-1.5 font-mono">{result.pqcFit.v1HeaderLimitsNote}</p>
          </Panel>

          {/* Security & PQC Findings */}
          <Panel kicker="03" title={`Security & PQC findings · ${result.findings.length}`} testId="panel-tx-findings">
            {result.findings.length === 0 ? (
              <Empty icon={<ShieldAlert className="h-4 w-4" />} title="No findings" body="No security findings were flagged for this transaction." />
            ) : (
              <ul className="-m-3.5 divide-y divide-border">
                {result.findings.map((f) => (
                  <li key={f.id} data-testid={`row-tx-finding-${f.id}`} className="relative">
                    <span className="absolute left-0 inset-y-0 w-[3px]" style={{ background: sevVar(f.severity) }} />
                    <button
                      onClick={() => setOpenFinding(openFinding === f.id ? null : f.id)}
                      className="w-full text-left px-4 py-2.5 grid grid-cols-[84px_1fr_auto] gap-3 items-center hover:bg-muted/50 transition-colors"
                    >
                      <Sev level={f.severity} />
                      <div className="min-w-0">
                        <div className="text-[13px] font-medium truncate">{f.title}</div>
                        <div className="font-mono text-[10px] text-muted-foreground truncate">
                          {f.affectedLabel ?? short(f.affectedAddress, 6)}{f.standardRef ? ` · ${f.standardRef}` : ""}
                        </div>
                      </div>
                      <Tag>{f.scope.replace("_", " ")}</Tag>
                    </button>
                    {openFinding === f.id && (
                      <div className="rise px-4 pb-3.5 pl-[108px] grid md:grid-cols-2 gap-3 text-[12.5px]">
                        <p className="md:col-span-2 text-foreground/85">{f.description}</p>
                        <div>
                          <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Evidence</div>
                          <pre className="font-mono text-[11px] whitespace-pre-wrap bg-muted/60 p-2 rounded-sm">{f.evidence}</pre>
                        </div>
                        <div>
                          <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Recommendation</div>
                          <p>{f.recommendation}</p>
                          {f.affectedAddress && <div className="mt-2"><Addr value={f.affectedAddress} full /></div>}
                        </div>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          {/* Programs Touched & Instruction / CPI Call Trace */}
          <div className="grid gap-3 xl:grid-cols-2">
            <Panel kicker="04" title={`Programs audited · ${result.programs.length}`} testId="panel-tx-programs">
              {result.programs.length === 0 ? (
                <p className="text-xs text-muted-foreground">No executable programs resolved.</p>
              ) : (
                <div className="-m-3.5 overflow-x-auto">
                  <table className="w-full text-[12px]">
                    <thead className="border-b border-border">
                      <tr>
                        <Th>Risk</Th>
                        <Th>Program</Th>
                        <Th>Mutability</Th>
                        <Th>Authority</Th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {result.programs.map((p) => (
                        <tr key={p.programId} className="hover:bg-muted/40">
                          <td className="px-3 py-2"><Sev level={p.riskLevel} /></td>
                          <td className="px-3">
                            <div className="font-medium">{p.label}</div>
                            <Addr value={p.programId} n={6} />
                          </td>
                          <td className="px-3"><Mutability isImmutable={p.isImmutable} isUpgradeable={p.isUpgradeable} /></td>
                          <td className="px-3">
                            {p.upgradeAuthorityOnCurve === true ? (
                              <Tag tone="primary">on-curve Ed25519</Tag>
                            ) : p.upgradeAuthorityOnCurve === false ? (
                              <Tag tone="accent">off-curve PDA</Tag>
                            ) : p.isImmutable ? (
                              <span className="font-mono text-[11px] text-muted-foreground">revoked</span>
                            ) : (
                              <span className="font-mono text-[11px] text-muted-foreground">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            <Panel kicker="05" title={`Instruction & CPI call trace · ${result.instructions.length}`} testId="panel-tx-instructions">
              <div className="-m-3.5 overflow-x-auto max-h-[360px]">
                <table className="w-full text-[12px]">
                  <thead className="sticky top-0 bg-card border-b border-border">
                    <tr>
                      <Th>#</Th>
                      <Th>Program</Th>
                      <Th>Instruction</Th>
                      <Th>Flag</Th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {result.instructions.map((ix, i) => (
                      <tr key={`${ix.index}-${i}`} className="hover:bg-muted/40">
                        <td className="px-3 py-1.5 font-mono text-[11px] text-muted-foreground">
                          {ix.isCpi ? `↳ ${ix.index}.${ix.depth}` : ix.index}
                        </td>
                        <td className="px-3">
                          <div style={{ paddingLeft: ix.depth * 12 }} className="font-medium">
                            {ix.programLabel}
                          </div>
                        </td>
                        <td className="px-3 font-mono text-[11px]">{ix.instructionType}</td>
                        <td className="px-3">
                          {ix.isHighRisk ? (
                            <Tag tone="primary">sensitive</Tag>
                          ) : ix.isCpi ? (
                            <Tag>CPI</Tag>
                          ) : (
                            <Tag>top-level</Tag>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          </div>

          {/* Token Balance Deltas */}
          {result.tokenDeltas.length > 0 && (
            <Panel kicker="06" title={`Token balance diffs · ${result.tokenDeltas.length}`} testId="panel-tx-token-deltas">
              <div className="-m-3.5 overflow-x-auto">
                <table className="w-full text-[12px]">
                  <thead className="border-b border-border">
                    <tr>
                      <Th>Mint</Th>
                      <Th>Owner</Th>
                      <Th className="text-right">Pre</Th>
                      <Th className="text-right">Post</Th>
                      <Th className="text-right">Delta</Th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {result.tokenDeltas.map((td, idx) => (
                      <tr key={`${td.accountIndex}-${td.mint}-${idx}`} className="hover:bg-muted/40">
                        <td className="px-3 py-1.5"><Addr value={td.mint} n={6} /></td>
                        <td className="px-3"><Addr value={td.owner} n={6} /></td>
                        <td className="px-3 text-right font-mono text-[11px]">{fmtNum(td.preUiAmount, td.decimals)}</td>
                        <td className="px-3 text-right font-mono text-[11px]">{fmtNum(td.postUiAmount, td.decimals)}</td>
                        <td className="px-3 text-right font-mono text-[11px] font-semibold" style={{ color: td.deltaUiAmount < 0 ? sevVar("critical") : td.deltaUiAmount > 0 ? sevVar("low") : undefined }}>
                          {td.deltaUiAmount > 0 ? `+${fmtNum(td.deltaUiAmount, td.decimals)}` : fmtNum(td.deltaUiAmount, td.decimals)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}

          {/* Accounts & SOL Balance Diffs */}
          <Panel kicker="07" title={`Accounts & SOL balance diffs · ${result.accounts.length}`} testId="panel-tx-accounts">
            <div className="-m-3.5 overflow-x-auto max-h-[420px]">
              <table className="w-full text-[12px]">
                <thead className="sticky top-0 bg-card border-b border-border">
                  <tr>
                    <Th>Address</Th>
                    <Th>Roles</Th>
                    <Th>Curve exposure</Th>
                    <Th className="text-right">SOL delta (lamports)</Th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {result.accounts.map((a, i) => (
                    <tr key={`${a.address}-${i}`} className="hover:bg-muted/40" title={a.note}>
                      <td className="px-3 py-1.5"><Addr value={a.address} n={6} /></td>
                      <td className="px-3">
                        <div className="flex flex-wrap gap-1">
                          {a.isFeePayer && <Tag tone="primary">fee payer</Tag>}
                          {a.signer && <Tag tone="primary">signer</Tag>}
                          {a.writable && <Tag>writable</Tag>}
                          {a.source !== "static" && <Tag tone="accent">ALT</Tag>}
                          {(a.curveStatus === "small_order_torsion" || a.curveStatus === "non_canonical_encoding") && (
                            <Tag tone="primary">SIMD-0376 {a.curveStatus.replace(/_/g, " ")}</Tag>
                          )}
                        </div>
                      </td>
                      <td className="px-3">
                        <span className="inline-flex items-center gap-1.5 font-mono text-[11px]">
                          <span className="h-1.5 w-1.5 rounded-full" style={{ background: sevVar(exposureTone(a.exposure) as "high") }} />
                          {EXPOSURE_LABEL[a.exposure]}
                        </span>
                      </td>
                      <td className="px-3 text-right font-mono text-[11px]" style={{ color: (a.lamportDelta ?? 0) < 0 ? sevVar("critical") : (a.lamportDelta ?? 0) > 0 ? sevVar("low") : undefined }}>
                        {a.lamportDelta == null ? "—" : a.lamportDelta > 0 ? `+${a.lamportDelta.toLocaleString()}` : a.lamportDelta.toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Program Logs */}
          {result.logs.length > 0 && (
            <Panel
              kicker="08"
              title={`On-chain program logs · ${result.logs.length}`}
              right={
                <button
                  data-testid="button-toggle-logs"
                  onClick={() => setShowLogs((v) => !v)}
                  className="inline-flex items-center gap-1 font-mono text-[10px] uppercase text-primary hover:underline"
                >
                  <Terminal className="h-3 w-3" /> {showLogs ? "Hide logs" : "Show logs"}
                </button>
              }
            >
              {showLogs ? (
                <pre className="font-mono text-[11px] bg-muted/60 p-3 rounded-sm overflow-x-auto max-h-[320px] whitespace-pre-wrap">
                  {result.logs.join("\n")}
                </pre>
              ) : (
                <p className="text-xs text-muted-foreground">
                  {result.logs.length} runtime log line(s) captured. Click Show logs to expand.
                </p>
              )}
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}

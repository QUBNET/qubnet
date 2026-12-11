import { useMemo, useState } from "react";
import { Link } from "wouter";
import { Boxes, Lock, Unlock, HelpCircle } from "lucide-react";
import type { ProgramInteraction } from "@workspace/api-client-react";
import { useScan } from "@/context/scan-context";
import { Panel, Sev, Addr, Tag, PageSkeleton, ErrorBox, Empty, Th, Stat } from "@/components/bits";
import { SEV_ORDER, sevVar } from "@/lib/format";
import { cn } from "@/lib/utils";

function Mutability({ p }: { p: ProgramInteraction }) {
  if (p.isImmutable) return <span className="inline-flex items-center gap-1 text-accent font-mono text-[11px]"><Lock className="h-3 w-3" />immutable</span>;
  if (p.isUpgradeable) return <span className="inline-flex items-center gap-1 font-mono text-[11px]" style={{ color: sevVar("medium") }}><Unlock className="h-3 w-3" />upgradeable</span>;
  return <span className="inline-flex items-center gap-1 text-muted-foreground font-mono text-[11px]"><HelpCircle className="h-3 w-3" />unknown</span>;
}

export default function Programs() {
  const { report: r, isLoading, error, retry } = useScan();
  const [sel, setSel] = useState<string | null>(null);
  const [mode, setMode] = useState<"all" | "cpi" | "upgradeable">("all");
  const list = useMemo(() => (r?.programs ?? [])
    .filter((p) => mode === "all" || (mode === "cpi" ? p.cpiCount > 0 : p.isUpgradeable))
    .sort((a, b) => SEV_ORDER.indexOf(a.riskLevel) - SEV_ORDER.indexOf(b.riskLevel) || b.invocationCount - a.invocationCount), [r, mode]);

  if (isLoading) return <PageSkeleton />;
  if (error && !r) return <ErrorBox message={error} onRetry={retry} />;
  if (!r) return <Empty icon={<Boxes className="h-4 w-4" />} title="No active scan" body="Run a scan from Overview first." />;

  const active = r.programs.find((p) => p.programId === sel) ?? list[0];
  const pf = active ? r.findings.filter((f) => f.affectedAddress === active.programId || (f.scope === "program" && f.affectedAddress === active.upgradeAuthority)) : [];
  const onCurveAuth = r.programs.filter((p) => p.upgradeAuthorityOnCurve).length;

  return (
    <div className="space-y-3">
      <div className="rise">
        <h1 className="font-display text-2xl font-bold uppercase tracking-wide">Connected programs & CPI surface</h1>
        <p className="text-sm text-muted-foreground">Every program this address invoked directly or reached through cross-program invocation, with BPF Upgradeable Loader mutability.</p>
      </div>
      <div className="rise grid grid-cols-2 md:grid-cols-4 border border-card-border bg-card rounded-sm">
        <Stat label="Programs" value={r.summary.uniqueProgramsInteracted} />
        <Stat label="CPI-reached" value={r.summary.cpiProgramsCount} />
        <Stat label="Upgradeable" value={r.summary.upgradeableProgramsCount} tone={sevVar("medium")} />
        <Stat label="On-curve authority" value={onCurveAuth} sub="single Ed25519 key can upgrade" tone={onCurveAuth ? sevVar("high") : undefined} />
      </div>
      {list.length === 0 && r.programs.length === 0 ? (
        <Empty icon={<Boxes className="h-4 w-4" />} title="No programs discovered" body="The scanned window contains no program invocations." />
      ) : (
        <div className="grid gap-3 xl:grid-cols-[1fr_380px]">
          <Panel kicker="P" title="Program registry"
            right={<div className="flex rounded-sm border border-input overflow-hidden">{(["all", "cpi", "upgradeable"] as const).map((m) => (
              <button key={m} data-testid={`button-filter-${m}`} onClick={() => setMode(m)} className={cn("px-2 py-0.5 font-mono text-[10px] uppercase", mode === m ? "bg-foreground text-background" : "hover:bg-muted")}>{m}</button>
            ))}</div>}>
            <div className="-m-3.5 overflow-x-auto">
              <table className="w-full text-[12px]">
                <thead className="border-b border-border"><tr><Th>Risk</Th><Th>Program</Th><Th>Category</Th><Th className="text-right">Inv</Th><Th className="text-right">Direct</Th><Th className="text-right">CPI</Th><Th className="text-right">Fail</Th><Th>Mutability</Th></tr></thead>
                <tbody className="divide-y divide-border">
                  {list.map((p) => (
                    <tr key={p.programId} data-testid={`row-program-${p.programId.slice(0, 8)}`} onClick={() => setSel(p.programId)}
                      className={cn("cursor-pointer transition-colors", active?.programId === p.programId ? "bg-primary/[0.06]" : "hover:bg-muted/50")}>
                      <td className="px-3 py-2"><Sev level={p.riskLevel} /></td>
                      <td className="px-3"><div className="font-medium">{p.label}</div><div className="font-mono text-[10px] text-muted-foreground">{p.programId.slice(0, 10)}…</div></td>
                      <td className="px-3"><Tag>{p.category}</Tag></td>
                      <td className="px-3 text-right font-mono">{p.invocationCount}</td>
                      <td className="px-3 text-right font-mono">{p.directCount}</td>
                      <td className="px-3 text-right font-mono text-primary">{p.cpiCount}</td>
                      <td className="px-3 text-right font-mono" style={{ color: p.failedCount ? sevVar("critical") : undefined }}>{p.failedCount}</td>
                      <td className="px-3"><Mutability p={p} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {list.length === 0 && <div className="p-6 text-center text-xs text-muted-foreground">No programs match this filter.</div>}
            </div>
          </Panel>
          {active && (
            <Panel key={active.programId} kicker="D" title={active.label} testId="panel-program-detail" className="xl:sticky xl:top-14 self-start">
              <div className="space-y-3 text-[12.5px]">
                <div><div className="font-mono text-[10px] uppercase text-muted-foreground">Program ID</div><Addr value={active.programId} full /></div>
                <div className="grid grid-cols-2 gap-3">
                  <div><div className="font-mono text-[10px] uppercase text-muted-foreground">Mutability</div><Mutability p={active} /></div>
                  <div><div className="font-mono text-[10px] uppercase text-muted-foreground">Risk</div><Sev level={active.riskLevel} /></div>
                </div>
                <div className="border border-border rounded-sm p-2.5 bg-background/60">
                  <div className="font-mono text-[10px] uppercase text-muted-foreground">Upgrade authority</div>
                  {active.upgradeAuthority ? <><Addr value={active.upgradeAuthority} full />
                    <div className="mt-1.5">{active.upgradeAuthorityOnCurve === true ? <Tag tone="primary">on-curve Ed25519 key — quantum-exposed</Tag> : active.upgradeAuthorityOnCurve === false ? <Tag tone="accent">off-curve (PDA / multisig)</Tag> : <Tag>curve unknown</Tag>}</div></>
                    : <div className="text-muted-foreground font-mono text-[11px]">{active.isImmutable ? "none — authority revoked" : "not resolved"}</div>}
                </div>
                {active.riskReasons.length > 0 && (
                  <div><div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Risk reasons</div>
                    <ul className="space-y-1">{active.riskReasons.map((x, i) => <li key={i} className="border-l-2 border-primary/50 pl-2">{x}</li>)}</ul></div>
                )}
                <div><div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Program findings · {pf.length}</div>
                  {pf.length === 0 ? <p className="text-muted-foreground text-xs">No program-specific findings.</p> :
                    <ul className="space-y-2">{pf.map((f) => <li key={f.id} className="flex gap-2"><Sev level={f.severity} /><span>{f.title}</span></li>)}</ul>}
                </div>
                <Link href="/" className="inline-block font-mono text-[10px] uppercase text-primary hover:underline">All findings on Overview</Link>
              </div>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}

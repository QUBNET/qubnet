import { FlaskConical, ShieldCheck, Clock } from "lucide-react";
import { useGetPqcStandards, getGetPqcStandardsQueryKey } from "@workspace/api-client-react";
import { Panel, Tag, PageSkeleton, ErrorBox, Th } from "@/components/bits";
import { sevVar } from "@/lib/format";

const isAudited = (s: string) => /independently audited|cmvp validated/i.test(s) && !/unaudited|not audited|teaching|not independently audited/i.test(s);

export default function Standards() {
  const q = useGetPqcStandards({ query: { queryKey: getGetPqcStandardsQueryKey(), staleTime: Infinity } });
  if (q.isLoading) return <PageSkeleton />;
  if (q.isError || !q.data) return <ErrorBox message="Could not load the PQC standards reference." onRetry={() => q.refetch()} />;
  const { curveAnalysis: c, standards, solanaLimits: L, solanaRoadmap, aiThreatNote } = q.data;
  const max = 12288;

  return (
    <div className="space-y-3">
      <div className="rise">
        <h1 className="font-display text-2xl font-bold uppercase tracking-wide">NIST PQC standards & quantum research</h1>
        <p className="text-sm text-muted-foreground">Conformance reference for migrating Solana signing away from {c.curveName}.</p>
      </div>

      {q.data.registryStatus && (
        <div data-testid="status-registry" className="rise rounded-sm border border-destructive/40 bg-destructive/5 p-3.5 text-[12.5px]">
          <div className="font-display font-semibold uppercase tracking-wider text-destructive">PQ key registry · demo only</div>
          <p className="mt-1">{q.data.registryStatus} <a className="underline" href="https://github.com/solana-program/pq-key-registry" target="_blank" rel="noreferrer">Source</a> · <a className="underline" href="https://github.com/solana-foundation/solana-improvement-documents/pull/782" target="_blank" rel="noreferrer">SIMD-0782</a></p>
        </div>
      )}

      <Panel kicker="D" title="ML-DSA-44 and ML-DSA-65" testId="panel-mldsa-categories">
        <div className="overflow-x-auto">
          <table className="w-full text-[12px]">
            <thead className="border-b border-border"><tr><Th>Parameter set</Th><Th>NIST security category</Th><Th className="text-right">Public key</Th><Th className="text-right">Signature</Th></tr></thead>
            <tbody className="divide-y divide-border">
              <tr><td className="px-3 py-2 font-semibold">ML-DSA-44</td><td className="px-3 py-2">2: at least as hard to break as finding a SHA-256 collision</td><td className="px-3 py-2 text-right font-mono">1,312 B</td><td className="px-3 py-2 text-right font-mono">2,420 B</td></tr>
              <tr><td className="px-3 py-2 font-semibold">ML-DSA-65</td><td className="px-3 py-2">3: at least as hard to break as an AES-192 key search</td><td className="px-3 py-2 text-right font-mono">1,952 B</td><td className="px-3 py-2 text-right font-mono">3,309 B</td></tr>
            </tbody>
          </table>
        </div>
        <p className="mt-2 text-[12px] text-muted-foreground">65 has the higher category; 44 is smaller. The right choice depends on your requirements and transaction budget. The SIMD-0759 v2 format on Edgenet enables ML-DSA-44 only. <a className="underline" href="https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf" target="_blank" rel="noreferrer">FIPS 204</a></p>
      </Panel>

      <Panel kicker="S" title="Squads · mixed approvals on Solana mainnet" testId="panel-squads-milestone">
        <div className="grid gap-3 md:grid-cols-[1fr_2fr] text-xs leading-relaxed">
          <div><div className="font-mono text-primary uppercase">14 Dec 2026 · reported test</div><div className="font-display text-base font-semibold">2 of 3 · Falcon-512 + ML-DSA-44</div><a className="underline text-muted-foreground" href="https://x.com/SimkinStepan/status/2132535269802811651" target="_blank" rel="noreferrer">Stepan Simkin’s announcement ↗</a></div>
          <p>Squads reported approval by two lattice-based signers alongside one Ed25519 member. Any two votes in this example require at least one PQC vote. This is application-level authorization, not native Solana signing or evidence of two independent mathematical families. The announcement does not establish the packet layout or general availability.</p>
        </div>
      </Panel>

      <Panel kicker="M" title="Conformance matrix" testId="panel-matrix">
        <div className="-m-3.5 overflow-x-auto">
          <table className="w-full text-[12px]">
            <thead className="border-b border-border"><tr><Th>Standard</Th><Th>Algorithm</Th><Th>Role</Th><Th>State</Th><Th className="text-right">Sig bytes</Th><Th className="text-right">PK bytes</Th><Th>v1 tx fit</Th><Th>Audit status</Th></tr></thead>
            <tbody className="divide-y divide-border">
              {standards.map((s) => (
                <tr key={s.standardId + s.algorithm} data-testid={`row-standard-${s.standardId}`} className="align-top hover:bg-muted/40">
                  <td className="px-3 py-2 font-display font-semibold whitespace-nowrap">{s.standardId}</td>
                  <td className="px-3 py-2"><div className="font-medium">{s.algorithm}</div><div className="text-[11px] text-muted-foreground max-w-xs mt-0.5">{s.guidance}</div></td>
                  <td className="px-3 py-2"><Tag>{s.role.replace("_", " ")}</Tag></td>
                  <td className="px-3 py-2">{s.stateful ? <Tag tone="primary">stateful</Tag> : <Tag>stateless</Tag>}</td>
                  <td className="px-3 py-2 text-right font-mono">{s.signatureBytes}</td>
                  <td className="px-3 py-2 text-right font-mono">{s.publicKeyBytes}</td>
                  <td className="px-3 py-2 font-mono text-[11px]" style={{ color: s.solanaTxFit === "fits_v1_4096" ? "hsl(var(--accent))" : s.solanaTxFit === "exceeds_v1_4096" ? sevVar("critical") : undefined }}>
                    {s.solanaTxFit === "fits_v1_4096" ? "fits 4,096" : s.solanaTxFit === "exceeds_v1_4096" ? "exceeds 4,096" : "n/a"}
                  </td>
                  <td className="px-3 py-2 min-w-[180px]">
                    <div className="flex items-start gap-1.5">
                      {isAudited(s.auditStatus) ? <ShieldCheck className="h-3.5 w-3.5 text-accent shrink-0 mt-0.5" /> : <FlaskConical className="h-3.5 w-3.5 shrink-0 mt-0.5" style={{ color: sevVar("medium") }} />}
                      <span className="text-[11px]">{s.auditStatus}</span>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-4 text-[11px] text-muted-foreground border-t border-border pt-2.5 flex gap-4 flex-wrap">
          <span className="inline-flex items-center gap-1"><ShieldCheck className="h-3 w-3 text-accent" /> audited / production-oriented</span>
          <span className="inline-flex items-center gap-1"><FlaskConical className="h-3 w-3" style={{ color: sevVar("medium") }} /> unaudited or teaching implementation — not production-ready</span>
        </p>
      </Panel>

      <div className="grid gap-3 xl:grid-cols-2">
        <Panel kicker="T" title="Solana transaction size budget" testId="panel-tx-limits">
          <div className="space-y-2.5">
            {[{ k: "Legacy tx", v: L.legacyTxBytes }, { k: "v1 tx · live", v: L.v1TxBytes }, { k: "Targeted Jan 2027", v: 8192 }, { k: "Targeted Feb 2027", v: 12288 }].map((x) => (
              <div key={x.k}>
                <div className="flex justify-between font-mono text-[11px]"><span>{x.k}</span><b>{x.v.toLocaleString()} bytes</b></div>
                <div className="h-3 bg-muted rounded-[2px] overflow-hidden"><div className="h-full bg-foreground/80 origin-left" style={{ transform: `scaleX(${x.v / max})` }} /></div>
              </div>
            ))}
            {standards.filter((s) => s.role === "signature").map((s) => {
              const n = parseInt(s.signatureBytes.replace(/[^\d]/g, "").slice(0, 6) || "0", 10);
              return (
                <div key={"b" + s.algorithm}>
                  <div className="flex justify-between font-mono text-[11px]"><span>{s.algorithm} signature</span><span>{s.signatureBytes}</span></div>
                  <div className="h-1.5 bg-muted rounded-[2px] overflow-hidden"><div className="h-full origin-left" style={{ transform: `scaleX(${Math.min(n / max, 1)})`, background: n > L.v1TxBytes ? sevVar("critical") : "hsl(var(--primary))" }} /></div>
                </div>
              );
            })}
            <p className="text-[12px] text-muted-foreground pt-1">{L.note}</p>
          </div>
        </Panel>

        <Panel kicker="Q" title="arXiv:2612.13694 — curve framing" testId="panel-arxiv">
          <div className="grid grid-cols-3 border border-border rounded-sm mb-3">
            <div className="p-2.5 border-r border-border"><div className="font-mono text-[10px] uppercase text-muted-foreground">secp256k1 recovery</div><div className="font-display text-3xl font-bold" style={{ color: sevVar("high") }}>~{c.secp256k1RecoverySeconds}s</div></div>
            <div className="p-2.5 border-r border-border"><div className="font-mono text-[10px] uppercase text-muted-foreground">Quantum machines</div><div className="font-display text-3xl font-bold">{c.secp256k1QuantumMachines}</div></div>
            <div className="p-2.5"><div className="font-mono text-[10px] uppercase text-muted-foreground">Classical machines</div><div className="font-display text-3xl font-bold">{c.secp256k1ClassicalMachines}</div></div>
          </div>
          <div className="space-y-2.5 text-[12.5px]">
            <div className="flex gap-2 p-2.5 rounded-sm border-l-2" style={{ borderColor: sevVar("medium"), background: `hsl(var(--sev-medium) / 0.08)` }}>
              <Clock className="h-4 w-4 shrink-0 mt-0.5" style={{ color: sevVar("medium") }} />
              <div><b>The ~{c.secp256k1RecoverySeconds}-second figure is for secp256k1</b>, networked, on hypothetical fast-clock fault-tolerant quantum hardware. {c.hardwareCaveat}</div>
            </div>
            <div><span className="font-mono text-[10px] uppercase text-muted-foreground">Ed25519 / Curve25519 · </span>{c.ed25519EstimateStatus}</div>
            <div><span className="font-mono text-[10px] uppercase text-muted-foreground">Off-curve PDAs · </span>{c.pdaOffCurveProtection}</div>
            <div><span className="font-mono text-[10px] uppercase text-muted-foreground">Address = public key · </span>{c.addressIsPublicKey ? "Yes — a Solana on-curve address is the raw Ed25519 public key, exposed from first receipt." : "No"}</div>
            <p className="text-muted-foreground">{c.arxiv261213694Summary}</p>
            <div className="p-2.5 rounded-sm border border-border bg-background/60 text-[12px]">
              <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Dual quantum + AI threat · cryptographic agility</div>
              <p className="text-foreground/85">{aiThreatNote}</p>
            </div>
          </div>
        </Panel>
      </div>

      {/* Solana Two-Phase Post-Quantum Roadmap */}
      <Panel kicker="R" title="Solana post-quantum roadmap (Anza & Solana Foundation · Dec 2026)" testId="panel-solana-roadmap">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
          {solanaRoadmap.map((m) => (
            <div key={m.title} className="border border-border rounded-sm p-3 bg-background/60 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">{m.phase}</span>
                <Tag tone={m.status === "live" ? "accent" : m.status === "prototype" ? "primary" : undefined}>{m.target}</Tag>
              </div>
              <div className="font-semibold text-[13px]">{m.title}</div>
              <p className="text-[12px] text-muted-foreground leading-snug">{m.detail}</p>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
}

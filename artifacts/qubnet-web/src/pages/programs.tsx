import { VaultLink } from "@/components/squads";
import { Bn254Panel } from "@/components/bn254";
import { ProgramMapPanel } from "@/components/program-map";
import { useEffect, useMemo, useState } from "react";
import { Link } from "wouter";
import { Boxes, Lock, Unlock, HelpCircle, Search, RefreshCw, ShieldCheck } from "lucide-react";
import {
  useInspectPrograms,
  type ProgramInteraction,
  type ProgramSecurityProfile,
  type SolanaNetwork,
} from "@workspace/api-client-react";
import { useScan } from "@/context/scan-context";
import { Panel, Sev, Addr, Tag, ErrorBox, Empty, Th, Stat, Skel } from "@/components/bits";
import { SEV_ORDER, sevVar } from "@/lib/format";
import { cn } from "@/lib/utils";

const TOP_SOLANA_PROGRAM_IDS = [
  "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8", // Raydium AMM v4
  "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK", // Raydium CLMM
  "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc", // Orca Whirlpools
  "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P", // Pump.fun
  "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4", // Jupiter Aggregator v6
  "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf", // Squads v4 Multisig
  "MarBmsSgKXdrN1egZf5sqe1TMai9K1rChYNDJgjq7aD", // Marinade Finance
  "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s", // Metaplex Token Metadata
];

const NETS: SolanaNetwork[] = ["mainnet-beta", "devnet", "testnet", "custom"];
const B58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

function Mutability({ isImmutable, isUpgradeable }: { isImmutable: boolean | null; isUpgradeable: boolean | null }) {
  if (isImmutable) return <span className="inline-flex items-center gap-1 text-accent font-mono text-[11px]"><Lock className="h-3 w-3" />immutable</span>;
  if (isUpgradeable) return <span className="inline-flex items-center gap-1 font-mono text-[11px]" style={{ color: sevVar("medium") }}><Unlock className="h-3 w-3" />upgradeable</span>;
  return <span className="inline-flex items-center gap-1 text-muted-foreground font-mono text-[11px]"><HelpCircle className="h-3 w-3" />unknown</span>;
}

export default function Programs() {
  const { report: r, lastRequest } = useScan();
  const topQuery = useInspectPrograms();
  const customQuery = useInspectPrograms();

  // Custom program checker form state
  const [customInput, setCustomInput] = useState("");
  const [customNetwork, setCustomNetwork] = useState<SolanaNetwork>("mainnet-beta");
  const [customRpcUrl, setCustomRpcUrl] = useState("");
  const [customResults, setCustomResults] = useState<(ProgramSecurityProfile & {sourceNetwork?:SolanaNetwork;sourceRpc?:string})[]>([]);
  const [customErr, setCustomErr] = useState<string | null>(null);

  // Top Solana programs live state
  const [topPrograms, setTopPrograms] = useState<ProgramSecurityProfile[]>([]);
  const [topMeta, setTopMeta] = useState<{ rpcEndpoint: string; scannedAt: string } | null>(null);
  const [topErr, setTopErr] = useState<string | null>(null);

  // Selection & filter state
  const [selectedTopId, setSelectedTopId] = useState<string | null>(null);
  const [selWalletProg, setSelWalletProg] = useState<string | null>(null);
  const [mode, setMode] = useState<"all" | "cpi" | "upgradeable">("all");

  const loadTopPrograms = () => {
    setTopErr(null);
    topQuery.mutate(
      { data: { programIds: TOP_SOLANA_PROGRAM_IDS, network: "mainnet-beta" } },
      {
        onSuccess: (res) => {
          setTopPrograms(res.programs);
          setTopMeta({ rpcEndpoint: res.rpcEndpoint, scannedAt: res.scannedAt });
        },
        onError: (e) => {
          const d = (e as { data?: { error?: string } })?.data;
          setTopErr(d?.error ?? (e as Error)?.message ?? "Failed to read top Solana programs from RPC");
        },
      },
    );
  };

  useEffect(() => {
    loadTopPrograms();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const validCustom = B58.test(customInput.trim());
  const customRpcOk = customNetwork !== "custom" || /^https?:\/\//.test(customRpcUrl);

  const inspectCustom = () => {
    const pid = customInput.trim();
    if (!validCustom || !customRpcOk) return;
    setCustomErr(null);
    customQuery.mutate(
      {
        data: {
          programIds: [pid],
          network: customNetwork,
          ...(customNetwork === "custom" ? { rpcUrl: customRpcUrl } : {}),
        },
      },
      {
        onSuccess: (res) => {
          if (res.programs[0]) {
            const p = {...res.programs[0],sourceNetwork:customNetwork,sourceRpc:customNetwork==="custom"?customRpcUrl:undefined};
            setCustomResults((prev) => [p, ...prev.filter((x) => x.programId !== p.programId)]);
            setSelectedTopId(p.programId);
            setCustomInput("");
          }
        },
        onError: (e) => {
          const d = (e as { data?: { error?: string } })?.data;
          setCustomErr(d?.error ?? (e as Error)?.message ?? "Program inspection failed");
        },
      },
    );
  };

  const combinedDirectory = useMemo(() => {
    const map = new Map<string, (typeof customResults)[number]>();
    for (const p of customResults) map.set(p.programId, p);
    for (const p of topPrograms) {
      if (!map.has(p.programId)) map.set(p.programId, p);
    }
    return Array.from(map.values());
  }, [customResults, topPrograms]);

  const activeDirProgram =
    combinedDirectory.find((p) => p.programId === selectedTopId) ?? combinedDirectory[0] ?? null;

  const walletProgramsList = useMemo(
    () =>
      (r?.programs ?? [])
        .filter((p) => mode === "all" || (mode === "cpi" ? p.cpiCount > 0 : p.isUpgradeable))
        .sort((a, b) => SEV_ORDER.indexOf(a.riskLevel) - SEV_ORDER.indexOf(b.riskLevel) || b.invocationCount - a.invocationCount),
    [r, mode],
  );

  const activeWalletProgram: ProgramInteraction | undefined =
    r?.programs.find((p) => p.programId === selWalletProg) ?? walletProgramsList[0];
  const walletProgramFindings = activeWalletProgram && r
    ? r.findings.filter(
        (f) =>
          f.affectedAddress === activeWalletProgram.programId ||
          (f.scope === "program" && f.affectedAddress === activeWalletProgram.upgradeAuthority),
      )
    : [];
  const onCurveAuthWallet = r ? r.programs.filter((p) => p.upgradeAuthorityOnCurve).length : 0;

  return (
    <div className="space-y-4">
      <div className="rise">
        <h1 className="font-display text-2xl font-bold uppercase tracking-wide">Programs & CPI security inspector</h1>
        <p className="text-sm text-muted-foreground">
          Inspect live on-chain BPF Upgradeable Loader mutability, upgrade authority Ed25519 exposure, and PQC risk for any Solana program or connected wallet CPI surface.
        </p>
      </div>

      <ProgramMapPanel />

      {/* Custom Program Address Checker Form */}
      <Panel
        kicker="01"
        title="Inspect any Solana program address"
        testId="panel-program-checker"
        right={<span className="font-mono text-[10px] uppercase tracking-wider text-accent">live rpc · bpf upgradeable loader</span>}
      >
        <div className="grid gap-2.5 lg:grid-cols-[1fr_auto]">
          <div className="relative">
            <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
            <input
              data-testid="input-program-address"
              value={customInput}
              onChange={(e) => setCustomInput(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && inspectCustom()}
              placeholder="Paste any Solana program ID (base58) to verify mutability & upgrade authority"
              spellCheck={false}
              className={cn(
                "w-full rounded-sm border bg-background pl-8 pr-3 py-2 font-mono text-[13px] outline-none transition-colors focus:border-primary",
                customInput && !validCustom ? "border-destructive" : "border-input",
              )}
            />
          </div>
          <div className="flex gap-2">
            <select
              data-testid="select-program-network"
              value={customNetwork}
              onChange={(e) => setCustomNetwork(e.target.value as SolanaNetwork)}
              className="rounded-sm border border-input bg-background px-2 py-2 font-mono text-xs outline-none focus:border-primary"
            >
              {NETS.map((n) => (
                <option key={n} value={n}>{n}</option>
              ))}
            </select>
            <button
              data-testid="button-inspect-program"
              onClick={inspectCustom}
              disabled={!validCustom || !customRpcOk || customQuery.isPending}
              className="inline-flex items-center gap-1.5 rounded-sm bg-primary px-4 py-2 text-xs font-semibold uppercase tracking-wider text-primary-foreground hover:brightness-110 disabled:opacity-45 transition"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {customQuery.isPending ? "Checking…" : "Check program"}
            </button>
          </div>
        </div>
        {customNetwork === "custom" && (
          <input
            data-testid="input-program-rpc-url"
            value={customRpcUrl}
            onChange={(e) => setCustomRpcUrl(e.target.value)}
            placeholder="https://mainnet.helius-rpc.com/?api-key=…"
            className="mt-2 w-full rounded-sm border border-input bg-background px-3 py-2 font-mono text-xs outline-none focus:border-primary"
          />
        )}
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
          {customInput && !validCustom && (
            <span className="text-destructive font-mono">Not a valid base58 Solana address (32–44 chars)</span>
          )}
          <span>Checks executable status, BPF ProgramData account, last deploy slot, and whether the upgrade authority is an on-curve Ed25519 key or off-curve PDA.</span>
        </div>
        {customErr && <div className="mt-2.5"><ErrorBox message={customErr} onRetry={inspectCustom} /></div>}
      </Panel>

      {/* Top Solana Programs (Live On-Chain Directory) + Inspector Detail */}
      <div className="grid gap-3 xl:grid-cols-[1fr_390px]">
        <Panel
          kicker="02"
          title={`Top Solana programs (live mainnet) · ${combinedDirectory.length}`}
          testId="panel-top-programs"
          right={
            <div className="flex items-center gap-2">
              {topMeta && (
                <span className="hidden sm:inline font-mono text-[10px] text-muted-foreground">
                  {new Date(topMeta.scannedAt).toLocaleTimeString()}
                </span>
              )}
              <button
                data-testid="button-refresh-top-programs"
                onClick={loadTopPrograms}
                disabled={topQuery.isPending}
                className="inline-flex items-center gap-1 rounded-sm border border-input bg-card px-2 py-0.5 font-mono text-[10px] uppercase hover:border-foreground/40 disabled:opacity-40"
              >
                <RefreshCw className={cn("h-3 w-3", topQuery.isPending && "animate-spin")} /> Refresh
              </button>
            </div>
          }
        >
          {topErr && <div className="mb-3"><ErrorBox message={topErr} onRetry={loadTopPrograms} /></div>}
          {topQuery.isPending && combinedDirectory.length === 0 ? (
            <Skel className="h-64" />
          ) : (
            <div className="-m-3.5 overflow-x-auto">
              <table className="w-full text-[12px]">
                <thead className="border-b border-border">
                  <tr>
                    <Th>Risk</Th>
                    <Th>Program</Th>
                    <Th>Category</Th>
                    <Th>Mutability</Th>
                    <Th>Authority curve</Th>
                    <Th className="text-right">Deploy slot</Th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {combinedDirectory.map((p) => (
                    <tr
                      key={p.programId}
                      data-testid={`row-top-program-${p.programId.slice(0, 8)}`}
                      onClick={() => setSelectedTopId(p.programId)}
                      className={cn(
                        "cursor-pointer transition-colors",
                        activeDirProgram?.programId === p.programId ? "bg-primary/[0.06]" : "hover:bg-muted/50",
                      )}
                    >
                      <td className="px-3 py-2"><Sev level={p.riskLevel} /></td>
                      <td className="px-3">
                        <div className="font-medium flex items-center gap-1.5">
                          {p.label}
                          {customResults.some((c) => c.programId === p.programId) && <Tag tone="primary">custom</Tag>}
                        </div>
                        <div className="font-mono text-[10px] text-muted-foreground">{p.programId.slice(0, 12)}…</div>
                      </td>
                      <td className="px-3"><Tag>{p.category}</Tag></td>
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
                      <td className="px-3 text-right font-mono text-[11px]">
                        {p.lastDeploySlot ? p.lastDeploySlot.toLocaleString() : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        {activeDirProgram && (
          <Panel
            key={activeDirProgram.programId}
            kicker="D"
            title={activeDirProgram.label}
            testId="panel-top-program-detail"
            className="xl:sticky xl:top-14 self-start"
          >
            <div className="space-y-3 text-[12.5px]">
              <div>
                <div className="font-mono text-[10px] uppercase text-muted-foreground">Program ID</div>
                <Addr value={activeDirProgram.programId} full />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <div className="font-mono text-[10px] uppercase text-muted-foreground">Mutability</div>
                  <Mutability isImmutable={activeDirProgram.isImmutable} isUpgradeable={activeDirProgram.isUpgradeable} />
                </div>
                <div>
                  <div className="font-mono text-[10px] uppercase text-muted-foreground">Risk</div>
                  <Sev level={activeDirProgram.riskLevel} />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3 font-mono text-[11px]">
                <div>
                  <div className="text-[10px] uppercase text-muted-foreground">Executable</div>
                  {activeDirProgram.executable ? "true" : "false"}
                </div>
                <div>
                  <div className="text-[10px] uppercase text-muted-foreground">Last deploy slot</div>
                  {activeDirProgram.lastDeploySlot ? activeDirProgram.lastDeploySlot.toLocaleString() : "—"}
                </div>
              </div>
              <div className="border border-border rounded-sm p-2.5 bg-background/60">
                <div className="font-mono text-[10px] uppercase text-muted-foreground">Upgrade authority</div>
                {activeDirProgram.upgradeAuthority ? (
                  <>
                    <Addr value={activeDirProgram.upgradeAuthority} full />
                    <div className="mt-1.5">
                      {activeDirProgram.upgradeAuthorityOnCurve === true ? (
                        <Tag tone="primary">on-curve Ed25519 key — quantum-exposed</Tag>
                      ) : activeDirProgram.upgradeAuthorityOnCurve === false ? (
                        <><Tag>off-curve · governance unconfirmed</Tag><VaultLink key={JSON.stringify([activeDirProgram.upgradeAuthority,activeDirProgram.sourceNetwork ?? "mainnet-beta",activeDirProgram.sourceRpc])} authority={activeDirProgram.upgradeAuthority} network={activeDirProgram.sourceNetwork ?? "mainnet-beta"} rpcUrl={activeDirProgram.sourceRpc}/></>
                      ) : (
                        <Tag>curve unknown</Tag>
                      )}
                    </div>
                  </>
                ) : (
                  <div className="text-muted-foreground font-mono text-[11px]">
                    {activeDirProgram.isImmutable ? "none — authority revoked" : "not resolved"}
                  </div>
                )}
              </div>
              {activeDirProgram.programDataAddress && (
                <div>
                  <div className="font-mono text-[10px] uppercase text-muted-foreground">BPF ProgramData</div>
                  <Addr value={activeDirProgram.programDataAddress} full />
                </div>
              )}
              <div>
                <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">PQC & governance assessment</div>
                <p className="text-foreground/85 leading-relaxed">{activeDirProgram.pqcNote}</p>
              </div>
              {activeDirProgram.riskReasons.length > 0 && (
                <div>
                  <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Observed signals</div>
                  <ul className="space-y-1">
                    {activeDirProgram.riskReasons.map((x, i) => (
                      <li key={i} className="border-l-2 border-primary/50 pl-2">{x}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </Panel>
        )}
      </div>

      {/* Wallet-Scanned Connected Programs & CPI Surface */}
      <div className="pt-2 space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h2 className="font-display text-lg font-bold uppercase tracking-wide">Connected wallet CPI surface</h2>
            <p className="text-xs text-muted-foreground">
              Programs invoked directly or via cross-program invocation in your active live wallet scan.
            </p>
          </div>
          {!r && (
            <Link href="/" className="font-mono text-[11px] uppercase text-primary hover:underline">
              Run a wallet scan on Overview
            </Link>
          )}
        </div>

        {!r ? (
          <Empty
            icon={<Boxes className="h-4 w-4" />}
            title="No wallet scan active"
            body="Connect your wallet or enter an address on Overview to map every direct and CPI program your wallet has interacted with."
          />
        ) : (
          <>
            <div className="rise grid grid-cols-2 md:grid-cols-4 border border-card-border bg-card rounded-sm">
              <Stat label="Programs" value={r.summary.uniqueProgramsInteracted} />
              <Stat label="CPI-reached" value={r.summary.cpiProgramsCount} />
              <Stat label="Upgradeable" value={r.summary.upgradeableProgramsCount} tone={sevVar("medium")} />
              <Stat label="On-curve authority" value={onCurveAuthWallet} sub="single Ed25519 key can upgrade" tone={onCurveAuthWallet ? sevVar("high") : undefined} />
            </div>
            <Bn254Panel key={`${r.wallet.address}-${r.network}`} programs={r.programs.filter((p) => p.category !== "system" && p.category !== "compute")} network={r.network as SolanaNetwork} rpcUrl={lastRequest?.rpcUrl} />
            {walletProgramsList.length === 0 && r.programs.length === 0 ? (
              <Empty icon={<Boxes className="h-4 w-4" />} title="No programs discovered" body="The scanned wallet window contains no program invocations." />
            ) : (
              <div className="grid gap-3 xl:grid-cols-[1fr_390px]">
                <Panel
                  kicker="03"
                  title="Wallet program registry"
                  right={
                    <div className="flex rounded-sm border border-input overflow-hidden">
                      {(["all", "cpi", "upgradeable"] as const).map((m) => (
                        <button
                          key={m}
                          data-testid={`button-filter-${m}`}
                          onClick={() => setMode(m)}
                          className={cn("px-2 py-0.5 font-mono text-[10px] uppercase", mode === m ? "bg-foreground text-background" : "hover:bg-muted")}
                        >
                          {m}
                        </button>
                      ))}
                    </div>
                  }
                >
                  <div className="-m-3.5 overflow-x-auto">
                    <table className="w-full text-[12px]">
                      <thead className="border-b border-border">
                        <tr>
                          <Th>Risk</Th>
                          <Th>Program</Th>
                          <Th>Category</Th>
                          <Th className="text-right">Inv</Th>
                          <Th className="text-right">Direct</Th>
                          <Th className="text-right">CPI</Th>
                          <Th className="text-right">Fail</Th>
                          <Th>Mutability</Th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border">
                        {walletProgramsList.map((p) => (
                          <tr
                            key={p.programId}
                            data-testid={`row-program-${p.programId.slice(0, 8)}`}
                            onClick={() => setSelWalletProg(p.programId)}
                            className={cn("cursor-pointer transition-colors", activeWalletProgram?.programId === p.programId ? "bg-primary/[0.06]" : "hover:bg-muted/50")}
                          >
                            <td className="px-3 py-2"><Sev level={p.riskLevel} /></td>
                            <td className="px-3">
                              <div className="font-medium">{p.label}</div>
                              <div className="font-mono text-[10px] text-muted-foreground">{p.programId.slice(0, 10)}…</div>
                            </td>
                            <td className="px-3"><Tag>{p.category}</Tag></td>
                            <td className="px-3 text-right font-mono">{p.invocationCount}</td>
                            <td className="px-3 text-right font-mono">{p.directCount}</td>
                            <td className="px-3 text-right font-mono text-primary">{p.cpiCount}</td>
                            <td className="px-3 text-right font-mono" style={{ color: p.failedCount ? sevVar("critical") : undefined }}>{p.failedCount}</td>
                            <td className="px-3"><Mutability isImmutable={p.isImmutable} isUpgradeable={p.isUpgradeable} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {walletProgramsList.length === 0 && <div className="p-6 text-center text-xs text-muted-foreground">No programs match this filter.</div>}
                  </div>
                </Panel>
                {activeWalletProgram && (
                  <Panel key={activeWalletProgram.programId} kicker="W" title={activeWalletProgram.label} testId="panel-program-detail" className="xl:sticky xl:top-14 self-start">
                    <div className="space-y-3 text-[12.5px]">
                      <div><div className="font-mono text-[10px] uppercase text-muted-foreground">Program ID</div><Addr value={activeWalletProgram.programId} full /></div>
                      <div className="grid grid-cols-2 gap-3">
                        <div><div className="font-mono text-[10px] uppercase text-muted-foreground">Mutability</div><Mutability isImmutable={activeWalletProgram.isImmutable} isUpgradeable={activeWalletProgram.isUpgradeable} /></div>
                        <div><div className="font-mono text-[10px] uppercase text-muted-foreground">Risk</div><Sev level={activeWalletProgram.riskLevel} /></div>
                      </div>
                      <div className="border border-border rounded-sm p-2.5 bg-background/60">
                        <div className="font-mono text-[10px] uppercase text-muted-foreground">Upgrade authority</div>
                        {activeWalletProgram.upgradeAuthority ? (
                          <>
                            <Addr value={activeWalletProgram.upgradeAuthority} full />
                            <div className="mt-1.5">
                              {activeWalletProgram.upgradeAuthorityOnCurve === true ? (
                                <Tag tone="primary">on-curve Ed25519 key — quantum-exposed</Tag>
                              ) : activeWalletProgram.upgradeAuthorityOnCurve === false ? (
                                <><Tag>off-curve · governance unconfirmed</Tag><VaultLink key={JSON.stringify([activeWalletProgram.upgradeAuthority,r.network as SolanaNetwork,lastRequest?.rpcUrl])} authority={activeWalletProgram.upgradeAuthority} network={r.network as SolanaNetwork} rpcUrl={lastRequest?.rpcUrl}/></>
                              ) : (
                                <Tag>curve unknown</Tag>
                              )}
                            </div>
                          </>
                        ) : (
                          <div className="text-muted-foreground font-mono text-[11px]">
                            {activeWalletProgram.isImmutable ? "none — authority revoked" : "not resolved"}
                          </div>
                        )}
                      </div>
                      {activeWalletProgram.riskReasons.length > 0 && (
                        <div>
                          <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Risk reasons</div>
                          <ul className="space-y-1">{activeWalletProgram.riskReasons.map((x, i) => <li key={i} className="border-l-2 border-primary/50 pl-2">{x}</li>)}</ul>
                        </div>
                      )}
                      <div>
                        <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Program findings · {walletProgramFindings.length}</div>
                        {walletProgramFindings.length === 0 ? (
                          <p className="text-muted-foreground text-xs">No program-specific findings.</p>
                        ) : (
                          <ul className="space-y-2">{walletProgramFindings.map((f) => <li key={f.id} className="flex gap-2"><Sev level={f.severity} /><span>{f.title}</span></li>)}</ul>
                        )}
                      </div>
                      <Link href="/" className="inline-block font-mono text-[10px] uppercase text-primary hover:underline">All findings on Overview</Link>
                    </div>
                  </Panel>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

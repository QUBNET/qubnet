import { useState } from "react";
import { useReadAuthorities, type SolanaNetwork } from "@workspace/api-client-react";
import { Addr, ErrorBox, Panel, Th } from "@/components/bits";
import { useScan } from "@/context/scan-context";
import { useWatch } from "@/context/watch-context";
import { canApprove, parseBaseline, toBaseline, type Baseline } from "@/lib/watch";
import { fmtNum } from "@/lib/format";

const NETS: SolanaNetwork[] = ["mainnet-beta", "devnet", "testnet", "custom"];
const button = "border border-border bg-card rounded-sm px-3 py-1.5 font-mono text-[11px] uppercase hover:border-foreground/40 disabled:opacity-40";
const primary = "bg-primary text-primary-foreground rounded-sm px-3 py-1.5 font-mono text-[11px] uppercase disabled:opacity-40";
const field = "border border-border bg-background rounded-sm p-2 font-mono text-[12px]";

function download(baseline: Baseline) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(baseline, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `qubnet-authority-baseline-${baseline.approvedAt.slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function Roles({ entries }: { entries: Baseline["entries"] }) {
  return (
    <div className="space-y-3">
      {entries.map((e) => (
        <div key={e.address} className="border border-border rounded-sm p-2.5">
          <div className="flex flex-wrap items-center gap-2"><Addr value={e.address} full /><span className="font-mono text-[10px] uppercase text-muted-foreground">{e.kind}</span></div>
          {e.kind === "missing" && <p className="text-destructive text-xs">No account at this address on this network.</p>}
          {e.kind === "unsupported" && <p className="text-destructive text-xs">Not a program, token mint or multisig that Qubnet can read.</p>}
          <dl className="mt-1 grid sm:grid-cols-[minmax(0,240px)_1fr] gap-x-3 text-xs">
            {Object.entries(e.roles).map(([role, value]) => (
              <div key={role} className="contents">
                <dt className="text-muted-foreground break-all">{role}</dt>
                <dd className="font-mono break-all">{value}</dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
    </div>
  );
}

export default function Watch() {
  const watch = useWatch()!;
  const { report } = useScan();
  const read = useReadAuthorities();
  const [network, setNetwork] = useState<SolanaNetwork>("mainnet-beta");
  const [rpcUrl, setRpcUrl] = useState("");
  const [text, setText] = useState("");
  const [fileError, setFileError] = useState<string | null>(null);
  const { baseline, changes, checkedAt, error } = watch;
  const addresses = [...new Set(text.split(/[\s,]+/).filter(Boolean))];
  const readError = read.error ? ((read.error as { data?: { error?: string } }).data?.error ?? "Could not read these addresses.") : null;

  const fromScan = report
    ? [...new Set([
        ...(report.programs ?? []).filter((p) => p.isUpgradeable).map((p) => p.programId),
        ...(report.squads ? [report.squads.address] : []),
      ])].slice(0, 20)
    : [];

  const importFile = async (file?: File) => {
    if (!file) return;
    try {
      watch.save(parseBaseline(await file.text()));
      setFileError(null);
    } catch {
      setFileError("That file is not a Qubnet authority baseline.");
    }
  };

  return (
    <div className="space-y-3 text-[13px] max-w-4xl">
      <h1 className="font-display text-2xl font-bold uppercase tracking-wide">Authority watch</h1>
      <p>Approve who controls your programs, token mints and multisigs today. Qubnet flags any difference later.</p>
      <p className="text-muted-foreground">Checks run when you open Qubnet and every 5 minutes while it stays open. <b>Nothing is checked or sent to you while it is closed.</b></p>

      {baseline && (
        <Panel kicker="01" title={`Approved baseline · ${baseline.network}`}>
          <div className="space-y-2">
            <p className="text-muted-foreground">Approved {new Date(baseline.approvedAt).toLocaleString()} at slot {fmtNum(baseline.slot)}. Saved in this browser.</p>
            {error && <ErrorBox message={`Last check failed, so changes may be missing. ${error}`} onRetry={() => void watch.check()} />}
            {baseline.network === "custom" && !checkedAt && (
              <p>Enter the custom RPC URL below, then select Check now. The URL is not saved.</p>
            )}
            <div role="status" data-testid="watch-status">
              {changes.length > 0 ? (
                <p className="font-semibold text-destructive">Alert: {changes.length} change{changes.length === 1 ? "" : "s"} from the approved baseline.</p>
              ) : checkedAt && !error ? (
                <p className="font-semibold text-accent">No changes found in the checked roles.</p>
              ) : (
                <p className="text-muted-foreground">{watch.checking ? "Checking…" : "Not verified."}</p>
              )}
              {checkedAt && <p className="text-muted-foreground text-xs">Last completed check: {new Date(checkedAt).toLocaleString()}</p>}
            </div>
            {changes.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-[12px]">
                  <thead className="border-b border-border"><tr><Th>Address</Th><Th>Role</Th><Th>Approved</Th><Th>Now</Th></tr></thead>
                  <tbody className="divide-y divide-border">
                    {changes.map((c) => (
                      <tr key={c.address + c.role}>
                        <td className="px-3 py-1"><Addr value={c.address} /></td>
                        <td className="px-3 break-all">{c.role}</td>
                        <td className="px-3 font-mono break-all">{c.before}</td>
                        <td className="px-3 font-mono break-all text-destructive">{c.after}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <button className={primary} disabled={watch.checking || (baseline.network === "custom" && !rpcUrl && !checkedAt)} onClick={() => void watch.check(rpcUrl.trim() || undefined)}>{watch.checking ? "Checking…" : "Check now"}</button>
              <button className={button} onClick={() => download(baseline)}>Download baseline</button>
              <button className={button} onClick={() => { if (window.confirm("Remove the approved baseline from this browser?")) watch.save(null); }}>Remove baseline</button>
            </div>
            <details><summary className="cursor-pointer font-mono text-xs">Approved roles</summary><div className="mt-2"><Roles entries={baseline.entries} /></div></details>
          </div>
        </Panel>
      )}

      <Panel kicker={baseline ? "02" : "01"} title={baseline ? "Approve a new baseline" : "Create a baseline"}>
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            read.mutate({ data: { network, addresses, rpcUrl: network === "custom" ? rpcUrl.trim() : undefined } });
          }}
        >
          <div className="flex flex-wrap gap-2">
            <select aria-label="Network" className={field} value={network} onChange={(e) => { read.reset(); setNetwork(e.target.value as SolanaNetwork); }}>
              {NETS.map((n) => <option key={n}>{n}</option>)}
            </select>
            {(network === "custom" || baseline?.network === "custom") && (
              <input aria-label="Custom RPC URL" type="url" className={`${field} flex-1 min-w-[220px]`} placeholder="https://your-rpc.example" value={rpcUrl} onChange={(e) => setRpcUrl(e.target.value)} />
            )}
          </div>
          <textarea aria-label="Addresses to watch" rows={4} className={`${field} w-full`} placeholder="Program IDs, token mints or multisig addresses, one per line (up to 20)" value={text} onChange={(e) => { read.reset(); setText(e.target.value); }} />
          <p className="text-muted-foreground text-xs">For a Squads vault, add the multisig address, not the vault.</p>
          <div className="flex flex-wrap gap-2 items-center">
            <button className={primary} disabled={!addresses.length || addresses.length > 20 || read.isPending || (network === "custom" && !rpcUrl)}>{read.isPending ? "Reading…" : "Read current state"}</button>
            {fromScan.length > 0 && (
              <button type="button" className={button} onClick={() => { read.reset(); setText(fromScan.join("\n")); setNetwork(report!.network as SolanaNetwork); }}>Use {fromScan.length} from current scan</button>
            )}
            <label className={`${button} cursor-pointer`}>
              Import baseline
              <input type="file" accept="application/json,.json" className="sr-only" onChange={(e) => { void importFile(e.target.files?.[0]); e.target.value = ""; }} />
            </label>
          </div>
          {addresses.length > 20 && <p className="text-destructive text-xs">Watch up to 20 addresses.</p>}
          {fileError && <p className="text-destructive text-xs" role="alert">{fileError}</p>}
        </form>
        {readError && <div className="mt-2"><ErrorBox message={readError} /></div>}
        {read.data && (
          <div className="mt-3 space-y-2" data-testid="watch-preview">
            <p>Check each role against what you expect before approving.</p>
            <Roles entries={read.data.entries} />
            {!canApprove(read.data) && <p className="text-destructive text-xs">Remove missing or unsupported addresses before approving.</p>}
            <button
              className={primary}
              disabled={!canApprove(read.data)}
              onClick={() => {
                if (baseline && !window.confirm("Replace the approved baseline with this state?")) return;
                watch.save(toBaseline(read.data!));
                if (network === "custom") void watch.check(rpcUrl.trim());
                read.reset();
              }}
            >
              Approve as baseline
            </button>
          </div>
        )}
      </Panel>
    </div>
  );
}

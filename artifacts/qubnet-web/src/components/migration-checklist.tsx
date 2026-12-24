import { useEffect } from "react";
import { Link } from "wouter";
import { useReadAuthorities, type SolanaNetwork, type WalletScanResponse } from "@workspace/api-client-react";
import { Addr, Panel } from "./bits";
import { roleItems, type Item } from "@/lib/ed25519-dependency";

const GROUPS = ["Keys", "Authorities", "Multisigs"] as const;

export function MigrationChecklist({ report, rpcUrl }: { report: WalletScanResponse; rpcUrl?: string }) {
  // A scanned program, mint or multisig also has roles of its own.
  const { mutate, data, isError } = useReadAuthorities();
  const address = report.wallet.address;
  const network = report.network as SolanaNetwork;
  useEffect(() => {
    mutate({ data: { network, addresses: [address], rpcUrl: network === "custom" ? rpcUrl : undefined } });
  }, [mutate, address, network, rpcUrl, report.scannedAt]);

  const entry = data?.entries.find((e) => e.address === address);
  const readable = entry && entry.kind !== "unsupported" && entry.kind !== "missing";
  const items: (Item & { used?: boolean })[] = [];
  // Program, mint and multisig addresses are not treated as somebody's wallet key.
  if (!readable && report.wallet.onCurve && report.wallet.exposure !== "SYSTEM")
    items.push({ group: "Keys", label: "Scanned address", address, ed25519: true });
  if (readable) items.push(...roleItems(entry));
  for (const p of report.programs)
    if (p.isUpgradeable && p.upgradeAuthority)
      items.push({ used: true, group: "Authorities", label: `Upgrade authority of ${p.label} (used by this address)`, address: p.upgradeAuthority, ed25519: p.upgradeAuthorityOnCurve === true });
  if (report.squads && entry?.kind !== "squads")
    for (const m of report.squads.members)
      items.push({ group: "Multisigs", label: "Multisig member", address: m.address, ed25519: m.family === "classical" });
  // Programs in recent history are usually other people's, so they are counted apart.
  const own = items.filter((i) => !i.used);
  const depends = own.filter((i) => i.ed25519).length;
  const unresolved = own.length - depends;
  const used = items.filter((i) => i.used && i.ed25519).length;

  return (
    <Panel title="Migration checklist" testId="panel-checklist">
      <p className="font-semibold">{depends} item{depends === 1 ? "" : "s"} of this address found that depend{depends === 1 ? "s" : ""} on Ed25519</p>
      {unresolved > 0 && <p className="text-xs">{unresolved} program-controlled: not cleared until you check who controls {unresolved === 1 ? "it" : "them"}.</p>}
      {used > 0 && <p className="text-xs text-muted-foreground">Also {used} upgrade authorit{used === 1 ? "y" : "ies"} with an Ed25519 key on programs seen in recent transactions. This number can change between scans.</p>}
      {!data && !isError && <p className="text-xs text-muted-foreground">Checking this address for its own authorities…</p>}
      {isError && <p className="text-xs text-destructive">Could not check this address’s own authorities, so this list may be incomplete.</p>}
      <div className="mt-2 space-y-3">
        {GROUPS.map((group) => {
          const rows = items.filter((i) => i.group === group);
          return (
            <div key={group}>
              <h3 className="text-xs font-semibold">{group}</h3>
              {rows.length === 0 && <p className="text-xs text-muted-foreground">None found in this scan.</p>}
              <ul className="divide-y divide-border">
                {rows.map((i, n) => (
                  <li key={n} className="flex flex-wrap items-center gap-x-3 py-1 text-xs">
                    <span className={i.ed25519 ? "font-semibold text-destructive" : "text-muted-foreground"}>{i.ed25519 ? "☐ Ed25519 key" : "Program-controlled: check who controls it"}</span>
                    <span>{i.label}</span>
                    <Addr value={i.address} n={5} />
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>
      <p className="mt-3 text-xs text-muted-foreground">
        This covers only what the scan could read. It cannot find every program or multisig your team controls: scan each one, or add them to <Link className="text-primary underline" href="/watch">Authority Watch</Link>.
      </p>
    </Panel>
  );
}

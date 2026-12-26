import { useState } from "react";
import { useMapProgram, type SolanaNetwork } from "@workspace/api-client-react";
import { Addr, ErrorBox, Panel, Tag } from "@/components/bits";

const NETS: SolanaNetwork[] = ["mainnet-beta", "devnet", "testnet", "custom"];
const field = "rounded-sm border border-input bg-background px-3 py-2 font-mono text-xs outline-none focus:border-primary";
const IDL = { anchor: "Anchor IDL", "program-metadata": "program-metadata IDL", none: "no readable IDL" } as const;

export function ProgramMapPanel() {
  const map = useMapProgram();
  const [programId, setProgramId] = useState("");
  const [network, setNetwork] = useState<SolanaNetwork>("mainnet-beta");
  const [rpcUrl, setRpcUrl] = useState("");
  const data = map.data;
  const error = (map.error as { data?: { error?: string } } | null)?.data?.error;
  return (
    <Panel kicker="M" title="Program authority map" testId="panel-program-map">
      <div className="space-y-3 text-xs">
        <p className="text-muted-foreground">Paste a program ID to see the keys that control it: upgrade authority, admin keys in its published IDL layout, referenced token mints and multisig members. It does not find every authority.</p>
        <form
          className="flex flex-wrap gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            map.mutate({ data: { programId: programId.trim(), network, ...(network === "custom" ? { rpcUrl } : {}) } });
          }}
        >
          <input data-testid="input-map-program" aria-label="Program ID" placeholder="Program ID" value={programId} onChange={(e) => { setProgramId(e.target.value); map.reset(); }} className={`${field} flex-1 min-w-[260px]`} />
          <select aria-label="Map network" value={network} onChange={(e) => { setNetwork(e.target.value as SolanaNetwork); map.reset(); }} className={field}>
            {NETS.map((n) => <option key={n}>{n}</option>)}
          </select>
          {network === "custom" && <input aria-label="Map RPC URL" placeholder="https://…" value={rpcUrl} onChange={(e) => setRpcUrl(e.target.value)} className={`${field} w-full`} />}
          <button data-testid="button-map-program" disabled={map.isPending || programId.trim().length < 32} className="rounded-sm bg-primary px-4 py-2 font-semibold uppercase tracking-wider text-primary-foreground disabled:opacity-45">
            {map.isPending ? "Mapping…" : "Map authorities"}
          </button>
        </form>
        {map.isError && <ErrorBox message={error ?? "Could not map this program. Try again."} />}
        {data && (
          <div data-testid="result-program-map" className="space-y-3">
            <p className="font-semibold">
              {data.idlName ? `${data.idlName} · ` : ""}{IDL[data.idlSource]} · {data.upgradeable ? "upgradeable" : "not upgradeable"} · {data.keys.length} controlling address(es), {data.keys.filter((k) => k.onCurve).length} ordinary Ed25519
            </p>
            <ul className="divide-y divide-border border-y border-border">
              {data.keys.map((k) => (
                <li key={k.address} className="py-2 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Addr value={k.address} full />
                    <Tag tone={k.onCurve ? "primary" : "muted"}>{k.onCurve ? "on-curve Ed25519 key" : k.multisig ? "off-curve · multisig traced" : "off-curve · controller not traced"}</Tag>
                  </div>
                  <ul className="space-y-0.5">
                    {k.roles.map((r) => (
                      <li key={`${r.role}${r.source}`} className="break-all">
                        <span className="font-semibold">{r.role}</span>
                        {r.match === "name_match" && <span className="text-primary"> · likely, matched by field name</span>}
                        {r.match === "idl_declared" && <span className="text-primary"> · declared by the IDL, not verified in code</span>}
                        {r.source && <span className="text-muted-foreground"> · {r.source}</span>}
                      </li>
                    ))}
                  </ul>
                  {k.multisig && (
                    <div className="border-l-2 border-primary/50 pl-2">
                      <div>Squads or token multisig: {k.multisig.threshold} of {k.multisig.members.length}{k.multisig.address !== k.address && <> · <Addr value={k.multisig.address} /></>}</div>
                      <ul>
                        {k.multisig.members.map((m) => (
                          <li key={m.address} className="flex items-center gap-2"><Addr value={m.address} /><Tag tone={m.onCurve ? "primary" : "muted"}>{m.onCurve ? "Ed25519" : "off-curve"}</Tag></li>
                        ))}
                      </ul>
                    </div>
                  )}
                </li>
              ))}
              {!data.keys.length && <li className="py-2">No controlling keys were found in what could be read.</li>}
            </ul>
            <div>
              <div className="font-mono text-[10px] uppercase text-muted-foreground mb-1">Not checked</div>
              <ul className="list-disc pl-4 text-muted-foreground max-h-52 overflow-y-auto">
                {data.notChecked.map((n, i) => <li key={i}>{n}</li>)}
              </ul>
            </div>
          </div>
        )}
      </div>
    </Panel>
  );
}

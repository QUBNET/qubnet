import { useCheckBn254, type SolanaNetwork } from "@workspace/api-client-react";
import { Addr, Panel, Tag } from "@/components/bits";

const STATUS = { uses_bn254: "BN254 calls found", not_found: "none found", unreadable: "could not check" } as const;

export function Bn254Panel({ programs, network, rpcUrl }: { programs: { programId: string; label: string }[]; network: SolanaNetwork; rpcUrl?: string }) {
  const check = useCheckBn254();
  const ids = programs.slice(0, 25).map((p) => p.programId);
  const results = check.data?.results ?? [];
  const found = results.filter((r) => r.status === "uses_bn254").length;
  const unread = results.filter((r) => r.status === "unreadable").length;
  return (
    <Panel kicker="B" title="BN254 use in these programs" testId="panel-bn254">
      <div className="space-y-2 text-xs leading-relaxed">
        <p className="text-muted-foreground">BN254 is the curve behind many zero-knowledge verifiers. It has a classical weakness today (about 100-bit security, below the usual 128), and a large quantum computer would also break it. This does not change your Qubnet score.</p>
        <button
          data-testid="button-check-bn254"
          disabled={check.isPending || !ids.length}
          onClick={() => check.mutate({ data: { network, programIds: ids, ...(network === "custom" ? { rpcUrl } : {}) } })}
          className="rounded-sm bg-primary px-3 py-1.5 font-semibold uppercase tracking-wider text-primary-foreground disabled:opacity-45"
        >
          {check.isPending ? "Reading program code…" : `Check ${ids.length} program${ids.length === 1 ? "" : "s"}`}
        </button>
        {programs.length > ids.length && <p className="text-muted-foreground">Checks the first 25 of {programs.length} programs.</p>}
        {check.isError && <p className="text-destructive">Could not read the programs. Try again.</p>}
        {check.data && (
          <>
            <p className="font-semibold">{found} of {results.length} call BN254 directly{unread ? ` · ${unread} could not be checked` : ""}</p>
            <ul className="divide-y divide-border">
              {results.map((r) => (
                <li key={r.programId} className="flex items-center justify-between gap-2 py-1">
                  <span className="flex items-center gap-2 min-w-0"><span className="truncate">{programs.find((p) => p.programId === r.programId)?.label}</span><Addr value={r.programId} /></span>
                  <Tag tone={r.status === "uses_bn254" ? "primary" : "muted"}>{STATUS[r.status]}</Tag>
                </li>
              ))}
            </ul>
            <p className="text-muted-foreground">This looks for BN254 system calls in each program's own code. “None found” does not rule out use through another program it calls, or custom arithmetic.</p>
          </>
        )}
      </div>
    </Panel>
  );
}

import { useState } from "react";
import {
  useReadSquads,
  type SquadsPolicy,
  type SolanaNetwork,
} from "@workspace/api-client-react";
import { Addr } from "./bits";
import { votingPolicy } from "@/lib/quorum";

export function Policy({ policy: p }: { policy: SquadsPolicy }) {
  const q = votingPolicy(p);
  return (
    <section
      className="mt-3 space-y-2 border-t border-border pt-3 text-xs"
      data-testid="squads-policy"
    >
      <div className="font-mono text-primary uppercase tracking-wide">
        Squads v4 · {p.threshold} of {q.voters} voters
      </div>
      <Addr value={p.address} full />
      <div className="font-semibold">{q.label}</div>
      <p>
        {q.classical} classical candidates · {q.lattice} lattice · {q.hash}{" "}
        hash-based · {q.unknown} unknown
      </p>
      <p>
        Minimum PQC votes per approval: {q.minimum}
        {q.unknown > 0 ? " (lower bound)" : ""}.{" "}
        {q.lattice && q.hash
          ? "Both PQC families represented."
          : q.lattice
            ? "Only lattice PQC observed."
            : q.hash
              ? "Only hash-based PQC observed."
              : "No recognized PQC headers."}
      </p>
      <p>
        Timelock:{" "}
        {p.timeLock ? `${p.timeLock.toLocaleString()} seconds` : "off"} ·{" "}
        {p.controlled
          ? "Separate authority can change configuration"
          : "Member-governed configuration"}
      </p>
      {p.partial && (
        <p role="status" className="text-primary">
          Incomplete member lookup. Unchecked accounts remain unknown.
        </p>
      )}
      <details>
        <summary className="cursor-pointer font-mono">
          Member permissions ({p.members.length})
        </summary>
        <div className="max-h-64 overflow-auto divide-y divide-border">
          {p.members.map((m) => (
            <div key={m.address} className="py-2">
              <Addr value={m.address} />
              <div>{m.scheme}</div>
              <span className="text-muted-foreground">
                {["Propose", "Vote", "Execute"]
                  .filter((_, i) => m.permissions & (1 << i))
                  .join(" · ") || "No permissions"}
              </span>
            </div>
          ))}
        </div>
      </details>
      <p className="text-muted-foreground">
        Voting model only. Curve position and Vector headers do not verify
        signer control, execution paths or verifier security. Unknowns count as
        non-PQC for the lower bound.
      </p>
    </section>
  );
}

export function VaultLink({
  authority,
  network,
  rpcUrl,
}: {
  authority: string;
  network: SolanaNetwork;
  rpcUrl?: string;
}) {
  const [address, setAddress] = useState(""),
    [index, setIndex] = useState("0");
  const query = useReadSquads();
  const error = (query.error as { data?: { error?: string } } | null)?.data
    ?.error;
  return (
    <details className="mt-2 text-xs">
      <summary className="cursor-pointer font-mono text-primary">
        Check Squads v4 vault link
      </summary>
      <p className="my-2 text-muted-foreground">
        Enter the governing multisig, not the vault. Qubnet will compare the
        derived vault with this authority on {network}.
      </p>
      <form
        className="space-y-2"
        onSubmit={(e) => {
          e.preventDefault();
          query.mutate({
            data: {
              address: address.trim(),
              index: Number(index),
              authority,
              network,
              rpcUrl,
            },
          });
        }}
      >
        <input
          required
          aria-label="Squads multisig address"
          className="w-full border border-border bg-background p-2 font-mono"
          placeholder="Multisig address"
          value={address}
          onChange={(e) => {
            query.reset();
            setAddress(e.target.value);
          }}
        />
        <div className="flex items-center gap-2 flex-wrap">
          <label>
            Vault index{" "}
            <input
              required
              type="number"
              min={0}
              max={255}
              className="w-16 bg-background border border-border p-1"
              value={index}
              onChange={(e) => {
                query.reset();
                setIndex(e.target.value);
              }}
            />
          </label>
          <button
            disabled={query.isPending}
            className="bg-primary text-primary-foreground px-3 py-1.5 rounded-sm"
          >
            {query.isPending ? "Reading…" : "Verify link"}
          </button>
        </div>
      </form>
      {query.isError && (
        <p className="mt-2 text-destructive" role="alert">
          {error || "Could not read this multisig."}
        </p>
      )}
      {query.data && (
        <>
          <p className="mt-2 text-accent">
            Vault address matched · index {index}
          </p>
          <Policy policy={query.data} />
        </>
      )}
    </details>
  );
}

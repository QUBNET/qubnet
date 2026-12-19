import { useRef, useState } from "react";
import { Panel } from "./bits";
import { readReport, type Snapshot } from "@/lib/export";
import { compareReports } from "@/lib/compare-reports";

function ReportInput({
  label,
  set,
}: {
  label: string;
  set: (r?: Snapshot) => void;
}) {
  const version = useRef(0);
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  async function select(file?: File) {
    const request = ++version.current;
    set();
    setError("");
    setStatus(file ? "Reading…" : "");
    if (!file) return;
    try {
      const report = await readReport(file);
      if (request !== version.current) return;
      set(report);
      setStatus(`${report.network} · ${report.scannedAt.replace("T", " ")}`);
    } catch (e) {
      if (request !== version.current) return;
      setStatus("");
      setError(e instanceof Error ? e.message : "Unable to read report.");
    }
  }
  return (
    <label className="min-w-0 space-y-1 text-xs font-medium">
      {label}
      <input
        type="file"
        accept=".json,application/json"
        aria-label={`${label} report`}
        onChange={(e) => select(e.currentTarget.files?.[0])}
        className="block mt-1 cursor-pointer w-full rounded-sm border border-input bg-background text-muted-foreground file:mr-3 file:cursor-pointer file:border-r file:border-input file:bg-secondary file:px-3 file:py-2 file:text-foreground hover:file:text-primary"
      />
      {status && (
        <span
          role="status"
          className="block font-mono text-[11px] text-muted-foreground"
        >
          {status}
        </span>
      )}
      {error && (
        <span role="alert" className="block text-destructive">
          {error}
        </span>
      )}
    </label>
  );
}

export function ComparisonResult({
  before,
  after,
}: {
  before: Snapshot;
  after: Snapshot;
}) {
  let result;
  try {
    result = compareReports(before, after);
  } catch (e) {
    return (
      <p role="alert" className="mt-3 text-xs text-destructive">
        {e instanceof Error ? e.message : "Unable to compare reports."}
      </p>
    );
  }
  return <Differences before={before} result={result} />;
}

type Comparison = ReturnType<typeof compareReports>;
const filters = ["All", "Permissions", "Balances", "Uncertain"] as const;

function Differences({
  before,
  result,
}: {
  before: Snapshot;
  result: Comparison;
}) {
  const [filter, setFilter] = useState<keyof Comparison["groups"]>("All");
  const { changes, notices, groups } = result;
  const confirmed = changes.length - groups.Uncertain.length;
  const visible = groups[filter];
  return (
    <div className="mt-3 border-t pt-3 text-xs space-y-2 [overflow-wrap:anywhere]">
      <p className="font-mono">
        {before.network} · {before.wallet.address}
      </p>
      <p role="status" className="font-semibold">
        {confirmed
          ? `${confirmed} confirmed difference${confirmed === 1 ? "" : "s"}`
          : "No confirmed differences"}{" "}
        · {changes.length - confirmed} uncertain
      </p>
      <p className="text-muted-foreground">
        Confirmation means the saved snapshots differ, not that a transaction
        was verified. Missing program history does not prove a permission was
        revoked.
      </p>
      {notices.length > 0 && (
        <details open className="text-accent">
          <summary className="cursor-pointer">
            Coverage limits and warnings ({notices.length})
          </summary>
          <ul className="mt-1 list-disc pl-4 text-muted-foreground">
            {notices.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </details>
      )}
      {!!changes.length && (
        <>
          <div
            role="group"
            aria-label="Filter differences"
            className="flex flex-wrap gap-2"
          >
            {filters.map((name) => (
              <button
                key={name}
                type="button"
                aria-pressed={filter === name}
                onClick={() => setFilter(name)}
                className="rounded-sm border px-3 py-2 font-medium hover:border-primary aria-pressed:border-primary aria-pressed:bg-primary/10 aria-pressed:text-primary"
              >
                {name} ({groups[name].length})
              </button>
            ))}
          </div>
          <p role="status" className="text-muted-foreground">
            Showing {visible.length} of {changes.length}{" "}
            {changes.length === 1 ? "difference" : "differences"}.
            {visible.length === 0 && " No matches for this filter."}
          </p>
        </>
      )}
      {!!visible.length && (
        <div
          key={filter}
          className="max-h-96 overflow-auto divide-y border rounded-sm"
        >
          {visible.map((c, i) => (
            <div key={i} className="p-3 grid gap-2 sm:grid-cols-[2fr_1fr_1fr]">
              <div>
                <strong
                  className={c.uncertain ? "text-accent" : "text-primary"}
                >
                  {c.uncertain ? "Uncertain" : "Confirmed"} · {c.field}
                </strong>
                <div className="font-mono text-[11px] text-muted-foreground">
                  {c.subject}
                </div>
              </div>
              <div>
                <div className="text-muted-foreground">Before</div>
                {c.before}
              </div>
              <div>
                <div className="text-muted-foreground">After</div>
                {c.after}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function ReportComparison() {
  const [before, setBefore] = useState<Snapshot>();
  const [after, setAfter] = useState<Snapshot>();
  const [reset, setReset] = useState(0);
  return (
    <Panel
      title="Compare saved reports"
      right={
        <button
          type="button"
          className="text-xs text-muted-foreground hover:text-primary"
          onClick={() => {
            setBefore(undefined);
            setAfter(undefined);
            setReset((n) => n + 1);
          }}
        >
          Clear files
        </button>
      }
    >
      <p className="mb-3 text-xs text-muted-foreground">
        Compare holdings and permissions for the same wallet and network. Both
        Qubnet JSON files stay in this browser.
      </p>
      <div key={reset} className="grid gap-3 sm:grid-cols-2">
        <ReportInput label="Before" set={setBefore} />
        <ReportInput label="After" set={setAfter} />
      </div>
      {before && after && <ComparisonResult before={before} after={after} />}
    </Panel>
  );
}

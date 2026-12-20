import { useGetMainnetObservatory, getGetMainnetObservatoryQueryKey } from "@workspace/api-client-react";
import { Link } from "wouter";
import { Activity, AlertTriangle, Clock3, Radio, RefreshCw, ShieldCheck, Waves } from "lucide-react";
import { ErrorBox, Panel, Skel } from "@/components/bits";

type MetricState = "live" | "stale" | "missing" | "error";

const numberFormat = new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 });

function formatNumber(value: number | null | undefined, digits = 0) {
  if (value === null || value === undefined || !Number.isFinite(value)) return "Not reported";
  return new Intl.NumberFormat("en-US", { maximumFractionDigits: digits }).format(value);
}

function formatTimestamp(value: string | null | undefined) {
  if (!value) return "Timestamp unavailable";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return `Unparseable timestamp · ${value}`;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
  });
}

function getMetricState(observedAt: string | null | undefined, hasValue: boolean, error?: string | null): MetricState {
  if (error) return "error";
  if (!hasValue) return "missing";
  if (!observedAt || Number.isNaN(new Date(observedAt).getTime())) return "missing";
  return Date.now() - new Date(observedAt).getTime() > 90_000 ? "stale" : "live";
}

function StateBadge({ state, testId }: { state: MetricState; testId: string }) {
  const styles: Record<MetricState, string> = {
    live: "border-accent/35 bg-accent/10 text-accent",
    stale: "border-amber-700/30 bg-amber-700/10 text-amber-800",
    missing: "border-border bg-muted text-muted-foreground",
    error: "border-destructive/35 bg-destructive/10 text-destructive",
  };
  const label: Record<MetricState, string> = {
    live: "Current",
    stale: "Stale",
    missing: "Unavailable",
    error: "RPC error",
  };
  return (
    <span data-testid={testId} className={`inline-flex items-center gap-1.5 border px-2 py-1 font-mono text-[10px] uppercase tracking-[0.1em] ${styles[state]}`}>
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${state === "live" ? "bg-accent" : state === "error" ? "bg-destructive" : state === "stale" ? "bg-amber-700" : "bg-muted-foreground"}`} />
      {label[state]}
    </span>
  );
}

function SourceStamp({ source, observedAt, testId }: { source: string; observedAt: string; testId: string }) {
  return (
    <div className="mt-4 border-t border-card-border pt-3 text-[11px] leading-relaxed text-muted-foreground">
      <div className="flex items-start gap-2">
        <Radio aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-primary" />
        <div className="min-w-0">
          <div data-testid={`${testId}-source`} className="break-words font-mono text-foreground/80">{source || "Source not reported"}</div>
          <time data-testid={`${testId}-observed-at`} dateTime={observedAt || undefined} className="mt-1 block">
            RPC observation · {formatTimestamp(observedAt)}
          </time>
        </div>
      </div>
    </div>
  );
}

function MetricCard({
  title,
  value,
  detail,
  source,
  observedAt,
  state,
  error,
  testId,
}: {
  title: string;
  value: string;
  detail: string;
  source: string;
  observedAt: string;
  state: MetricState;
  error?: string | null;
  testId: string;
}) {
  return (
    <Panel title={title} testId={`panel-${testId}`} right={<StateBadge state={state} testId={`status-metric-${testId}-${state}`} />}>
      <div data-testid={`value-${testId}`} className="min-h-[3rem] font-display text-3xl font-semibold leading-none tracking-tight tabular-nums sm:text-[2.65rem]">
        {value}
      </div>
      <p data-testid={`detail-${testId}`} className="mt-2 min-h-5 text-xs text-muted-foreground">{detail}</p>
      {error && <p data-testid={`error-${testId}`} className="mt-2 border-l-2 border-destructive pl-2 text-xs text-destructive">{error}</p>}
      <SourceStamp source={source} observedAt={observedAt} testId={testId} />
    </Panel>
  );
}

function LoadingState() {
  return (
    <div data-testid="status-loading" aria-label="Loading Mainnet RPC telemetry" className="space-y-4">
      <Skel className="h-36" />
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[0, 1, 2, 3].map((item) => <Skel key={item} className="h-44" />)}
      </div>
      <Skel className="h-48" />
    </div>
  );
}

export default function Observatory() {
  const { data, isLoading, isFetching, isError, error, refetch } = useGetMainnetObservatory({
    query: {
      queryKey: getGetMainnetObservatoryQueryKey(),
      refetchInterval: 30000,
      refetchIntervalInBackground: false,
      staleTime: 15000,
    },
  });

  if (isLoading && !data) return <div className="observatory-page space-y-4"><LoadingState /></div>;

  if (isError && !data) {
    return (
      <div className="observatory-page space-y-4">
        <PageHeading onRefresh={() => void refetch()} refreshing={isFetching} />
        <ErrorBox message={error instanceof Error ? error.message : "Mainnet telemetry could not be loaded from the RPC service."} onRetry={() => void refetch()} />
        <div data-testid="status-empty" className="grid-paper border border-dashed border-border bg-card/60 px-5 py-8 text-center">
          <AlertTriangle aria-hidden="true" className="mx-auto h-5 w-5 text-muted-foreground" />
          <h2 className="mt-3 font-display text-lg font-semibold">No observation to display</h2>
          <p className="mx-auto mt-1 max-w-lg text-sm text-muted-foreground">The observatory will show each RPC value only after the endpoint returns it. No values are inferred or filled with zero.</p>
        </div>
        <RoadmapNote />
      </div>
    );
  }

  if (!data) {
    return (
      <div className="observatory-page space-y-4">
        <PageHeading onRefresh={() => void refetch()} refreshing={isFetching} />
        <div data-testid="status-empty" className="grid-paper border border-dashed border-border bg-card/60 px-5 py-10 text-center">
          <Activity aria-hidden="true" className="mx-auto h-5 w-5 text-muted-foreground" />
          <h2 className="mt-3 font-display text-lg font-semibold">Waiting for Mainnet evidence</h2>
          <p className="mx-auto mt-1 max-w-lg text-sm text-muted-foreground">No RPC observation is available yet. The page refreshes periodically while open.</p>
        </div>
        <RoadmapNote />
      </div>
    );
  }

  const slotState = getMetricState(data.slot.observedAt, data.slot.value !== null, data.slot.error);
  const heightState = getMetricState(data.blockHeight.observedAt, data.blockHeight.value !== null, data.blockHeight.error);
  const epochState = getMetricState(data.epoch.observedAt, data.epoch.epoch !== null || data.epoch.progressPercent !== null, data.epoch.error);
  const throughputState = getMetricState(data.throughput.observedAt, data.throughput.transactionsPerSecond !== null || data.throughput.samples.length > 0, data.throughput.error);
  const states = [slotState, heightState, epochState, throughputState];
  const aggregateState: MetricState = states.every((state) => state === "live")
    ? "live"
    : states.includes("error")
      ? "error"
      : states.includes("stale")
        ? "stale"
        : "missing";
  const sampleWindowSeconds = data.throughput.samples.reduce((total, sample) => total + sample.samplePeriodSeconds, 0);
  const sampleTransactions = data.throughput.samples.reduce((total, sample) => total + sample.transactions, 0);
  const sampleTps = sampleWindowSeconds > 0 ? sampleTransactions / sampleWindowSeconds : null;
  const maxSampleTx = Math.max(1, ...data.throughput.samples.map((sample) => sample.transactions));

  return (
    <div className="observatory-page space-y-4">
      <PageHeading onRefresh={() => void refetch()} refreshing={isFetching} />

      <section data-testid="status-live-evidence" className="relative overflow-hidden border border-card-border bg-card px-4 py-4 sm:px-5 sm:py-5">
        <div aria-hidden="true" className="pointer-events-none absolute inset-y-0 right-0 hidden w-[34%] opacity-45 sm:block">
          <div className="absolute inset-0 bg-[linear-gradient(90deg,hsl(var(--card)),transparent_38%),repeating-linear-gradient(0deg,transparent_0,transparent_17px,hsl(var(--accent)/.16)_18px),repeating-linear-gradient(90deg,transparent_0,transparent_31px,hsl(var(--accent)/.13)_32px)]" />
          <div className="absolute right-8 top-1/2 h-28 w-28 -translate-y-1/2 rounded-full border border-accent/30" />
          <div className="absolute right-[4.15rem] top-1/2 h-16 w-16 -translate-y-1/2 rounded-full border border-primary/30" />
          <div className="absolute right-[6.15rem] top-1/2 h-1.5 w-1.5 -translate-y-1/2 rounded-full bg-primary" />
        </div>
        <div className="relative flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div className="max-w-2xl">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-[10px] uppercase tracking-[0.18em] text-primary">Live RPC telemetry</span>
              <span data-testid="badge-network" className="border border-accent/30 bg-accent/10 px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-accent">{data.network}</span>
              <StateBadge state={aggregateState} testId={`status-observatory-${aggregateState}`} />
            </div>
            <h1 data-testid="heading-observatory" className="mt-3 font-display text-3xl font-semibold tracking-tight sm:text-[2.6rem]">Mainnet observatory</h1>
            <p className="mt-2 max-w-xl text-sm leading-relaxed text-muted-foreground">
              A read-only view of what this public RPC endpoint reports. Each metric carries its own method, timestamp, and availability state.
            </p>
          </div>
          <div data-testid="text-response-observed-at" className="shrink-0 border-l-2 border-primary/50 pl-3 font-mono text-[10px] uppercase leading-relaxed tracking-wide text-muted-foreground">
            Response timestamp
            <time dateTime={data.observedAt} className="mt-1 block text-xs normal-case tracking-normal text-foreground">{formatTimestamp(data.observedAt)}</time>
          </div>
        </div>
      </section>

      {isError && data && (
        <div data-testid="status-refresh-warning" role="status" className="flex items-start gap-2 border border-amber-700/30 bg-amber-700/5 px-3 py-2.5 text-xs text-amber-900">
          <AlertTriangle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
          <span>Latest refresh failed. Showing the last returned observation; check the individual freshness labels below.</span>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          title="Finalized slot"
          value={formatNumber(data.slot.value)}
          detail="RPC-reported slot; not an independent verification."
          source={data.slot.source}
          observedAt={data.slot.observedAt}
          state={slotState}
          error={data.slot.error}
          testId="slot"
        />
        <MetricCard
          title="Block height"
          value={formatNumber(data.blockHeight.value)}
          detail="Latest block height returned by this RPC."
          source={data.blockHeight.source}
          observedAt={data.blockHeight.observedAt}
          state={heightState}
          error={data.blockHeight.error}
          testId="block-height"
        />
        <MetricCard
          title="Current epoch"
          value={data.epoch.epoch === null ? "Not reported" : formatNumber(data.epoch.epoch)}
          detail={data.epoch.progressPercent === null
            ? "Epoch progress not reported."
            : `${formatNumber(data.epoch.progressPercent, 2)}% progress${data.epoch.slotsRemaining === null ? "" : ` · ${formatNumber(data.epoch.slotsRemaining)} slots remain`}`}
          source={data.epoch.source}
          observedAt={data.epoch.observedAt}
          state={epochState}
          error={data.epoch.error}
          testId="epoch"
        />
        <MetricCard
          title="Reported TPS"
          value={data.throughput.transactionsPerSecond === null ? "Not reported" : formatNumber(data.throughput.transactionsPerSecond, 2)}
          detail={data.throughput.totalTransactions === null
            ? `No reported transaction total · ${data.throughput.sampleCount} samples`
            : `${formatNumber(data.throughput.totalTransactions)} transactions · ${formatNumber(data.throughput.measuredSeconds)} s measured`}
          source={data.throughput.source}
          observedAt={data.throughput.observedAt}
          state={throughputState}
          error={data.throughput.error}
          testId="throughput"
        />
      </div>

      <Panel
        kicker="01"
        title="Throughput sample windows"
        testId="panel-throughput-samples"
        right={<span data-testid="text-sample-count" className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">{data.throughput.samples.length} returned samples</span>}
      >
        {data.throughput.samples.length === 0 ? (
          <div data-testid="status-samples-empty" className="border border-dashed border-border px-4 py-7 text-center">
            <Waves aria-hidden="true" className="mx-auto h-5 w-5 text-muted-foreground" />
            <p className="mt-2 text-sm font-medium">No sample windows returned</p>
            <p className="mt-1 text-xs text-muted-foreground">Sample-based throughput cannot be calculated without transaction counts and window durations.</p>
          </div>
        ) : (
          <>
            <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_280px]">
              <div className="min-w-0">
                <div className="mb-2 grid grid-cols-[minmax(0,1fr)_72px_80px] gap-3 border-b border-border pb-2 font-mono text-[9px] uppercase tracking-wider text-muted-foreground sm:grid-cols-[minmax(0,1fr)_100px_105px]">
                  <span>Sample slot</span><span className="text-right">Transactions</span><span className="text-right">Window</span>
                </div>
                <ol className="space-y-2">
                  {data.throughput.samples.map((sample, index) => (
                    <li key={`${sample.slot}-${index}`} data-testid={`row-throughput-sample-${index}`} className="grid grid-cols-[minmax(0,1fr)_72px_80px] items-center gap-3 sm:grid-cols-[minmax(0,1fr)_100px_105px]">
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs tabular-nums">{formatNumber(sample.slot)}</div>
                        <div className="mt-1 h-1 overflow-hidden bg-muted" aria-hidden="true">
                          <div className="h-full origin-left bg-primary" style={{ transform: `scaleX(${sample.transactions / maxSampleTx})` }} />
                        </div>
                      </div>
                      <span data-testid={`text-sample-transactions-${index}`} className="text-right font-mono text-xs tabular-nums">{formatNumber(sample.transactions)}</span>
                      <span data-testid={`text-sample-window-${index}`} className="text-right font-mono text-xs tabular-nums">{formatNumber(sample.samplePeriodSeconds)} s</span>
                    </li>
                  ))}
                </ol>
              </div>
              <aside data-testid="summary-sample-throughput" className="border-l-2 border-accent/50 bg-muted/40 px-3 py-3 lg:self-start">
                <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Sample-window average</div>
                <div data-testid="value-sample-throughput" className="mt-2 font-display text-3xl font-semibold tabular-nums">
                  {sampleTps === null ? "Not calculable" : `${numberFormat.format(sampleTps)} TPS`}
                </div>
                <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
                  {formatNumber(sampleTransactions)} sampled transactions ÷ {formatNumber(sampleWindowSeconds)} s summed across returned windows.
                </p>
                <p className="mt-2 border-t border-border pt-2 text-[11px] leading-relaxed text-muted-foreground">
                  This is a weighted average over the returned sample windows, not a network-wide capacity claim. It may differ from the RPC-reported TPS.
                </p>
              </aside>
            </div>
            <SourceStamp source={data.throughput.source} observedAt={data.throughput.observedAt} testId="throughput-samples" />
          </>
        )}
      </Panel>

      {data.warnings.length > 0 && (
        <Panel kicker="02" title={`RPC warnings · ${data.warnings.length}`} testId="panel-rpc-warnings">
          <ul className="space-y-2">
            {data.warnings.map((warning, index) => (
              <li key={`${index}-${warning}`} data-testid={`text-rpc-warning-${index}`} className="flex gap-2 border-l-2 border-amber-700/60 bg-amber-700/5 px-3 py-2 text-xs leading-relaxed text-foreground/85">
                <AlertTriangle aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-800" />
                <span>{warning}</span>
              </li>
            ))}
          </ul>
        </Panel>
      )}

      <section data-testid="panel-verification-boundary" className="grid gap-3 border border-card-border bg-card px-4 py-4 sm:grid-cols-[auto_1fr] sm:gap-4 sm:px-5">
        <div className="grid h-9 w-9 place-items-center border border-primary/30 bg-primary/5 text-primary">
          <ShieldCheck aria-hidden="true" className="h-4 w-4" />
        </div>
        <div>
          <h2 className="font-display text-base font-semibold">An observed slot is not independent block verification</h2>
          <p data-testid="text-verification-boundary" className="mt-1 text-xs leading-relaxed text-muted-foreground">
            These values reflect RPC responses and their stated methods. An RPC-observed slot does not establish that Qubnet independently verified the block, replayed validator execution, or confirmed consensus.
          </p>
        </div>
      </section>

      <RoadmapNote />
    </div>
  );
}

function PageHeading({ onRefresh, refreshing }: { onRefresh: () => void; refreshing: boolean }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
        <span className="text-primary">QUBNET</span><span className="mx-2 text-border">/</span>Read-only instrument
      </div>
      <button
        type="button"
        data-testid="button-refresh-observatory"
        onClick={onRefresh}
        disabled={refreshing}
        aria-label={refreshing ? "Refreshing Mainnet telemetry" : "Refresh Mainnet telemetry"}
        className="inline-flex min-h-9 items-center gap-2 border border-input bg-card px-3 font-mono text-[10px] uppercase tracking-wider transition-colors hover:border-primary hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-wait disabled:opacity-60"
      >
        <RefreshCw aria-hidden="true" className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
        {refreshing ? "Refreshing" : "Refresh"}
      </button>
    </div>
  );
}

function RoadmapNote() {
  return (
    <section data-testid="panel-roadmap-context" className="border border-card-border bg-muted/35 px-4 py-4 sm:px-5">
      <div className="flex items-start gap-3">
        <Clock3 aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-primary">Roadmap context · separate from live telemetry</div>
          <h2 className="mt-1 font-display text-base font-semibold">PQC readiness is not measured here</h2>
          <p data-testid="text-roadmap-status" className="mt-1 max-w-4xl text-xs leading-relaxed text-muted-foreground">
            Today’s Mainnet telemetry does not measure post-quantum adoption or verifier execution. Published quantum estimates are research projections, not observed chain metrics; Solana migration dates are roadmap targets, not completed capabilities.
          </p>
          <p data-testid="text-qubnet-evidence-boundary" className="mt-2 max-w-4xl text-xs leading-relaxed text-muted-foreground">
            A finalized Qubnet memo receipt can establish publication of a record hash. It does not establish that Solana verified the ML-DSA signature on-chain.
          </p>
          <Link href="/standards" data-testid="link-observatory-standards" className="mt-3 inline-flex min-h-8 items-center border border-border bg-card px-2.5 font-mono text-[10px] uppercase tracking-wider text-foreground transition-colors hover:border-primary hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
            Review PQC standards
          </Link>
        </div>
      </div>
    </section>
  );
}

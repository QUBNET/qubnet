import { useState, type ReactNode } from "react";
import { Check, Copy, AlertTriangle, RotateCw } from "lucide-react";
import { cn } from "@/lib/utils";
import { sevVar, short } from "@/lib/format";
import type { SeverityLevel, RiskLevel } from "@workspace/api-client-react";

export function Panel({ title, kicker, right, children, className, testId }: {
  title?: string; kicker?: string; right?: ReactNode; children: ReactNode; className?: string; testId?: string;
}) {
  return (
    <section data-testid={testId} className={cn("rise border border-card-border bg-card rounded-sm", className)}>
      {(title || right) && (
        <header className="flex items-center justify-between gap-3 border-b border-card-border px-3.5 py-2">
          <div className="flex items-baseline gap-2 min-w-0">
            {kicker && <span className="font-mono text-[10px] text-primary">{kicker}</span>}
            <h2 className="font-display text-[13px] font-semibold uppercase tracking-[0.08em] truncate">{title}</h2>
          </div>
          {right}
        </header>
      )}
      <div className="p-3.5">{children}</div>
    </section>
  );
}

export function Sev({ level, className }: { level: SeverityLevel | RiskLevel; className?: string }) {
  return (
    <span
      data-testid={`badge-severity-${level}`}
      className={cn("inline-flex items-center gap-1.5 rounded-[2px] px-1.5 py-[1px] font-mono text-[10px] font-semibold uppercase tracking-wider", className)}
      style={{ color: sevVar(level), background: `hsl(var(--sev-${level}) / 0.1)`, boxShadow: `inset 0 0 0 1px hsl(var(--sev-${level}) / 0.35)` }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: sevVar(level) }} />
      {level}
    </span>
  );
}

export function Tag({ children, tone = "muted" }: { children: ReactNode; tone?: "muted" | "accent" | "primary" }) {
  const t = { muted: "bg-muted text-muted-foreground", accent: "bg-accent/10 text-accent ring-1 ring-accent/30", primary: "bg-primary/10 text-primary ring-1 ring-primary/30" }[tone];
  return <span className={cn("inline-flex rounded-[2px] px-1.5 py-[1px] font-mono text-[10px] uppercase tracking-wide", t)}>{children}</span>;
}

export function Addr({ value, n = 4, full }: { value?: string | null; n?: number; full?: boolean }) {
  const [ok, setOk] = useState(false);
  if (!value) return <span className="font-mono text-muted-foreground">—</span>;
  return (
    <button
      type="button"
      data-testid={`button-copy-${value.slice(0, 6)}`}
      title={value}
      onClick={() => { navigator.clipboard?.writeText(value); setOk(true); setTimeout(() => setOk(false), 1100); }}
      className="group inline-flex items-center gap-1 font-mono text-[12px] hover:text-primary transition-colors break-all text-left"
    >
      {full ? value : short(value, n)}
      {ok ? <Check className="h-3 w-3 text-accent shrink-0" /> : <Copy className="h-3 w-3 opacity-0 group-hover:opacity-60 transition-opacity shrink-0" />}
    </button>
  );
}

export function Stat({ label, value, sub, tone, testId }: { label: string; value: ReactNode; sub?: ReactNode; tone?: string; testId?: string }) {
  return (
    <div className="px-3.5 py-3 border-r border-b border-card-border last:border-r-0">
      <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">{label}</div>
      <div data-testid={testId} className="mt-1 font-display text-2xl font-semibold leading-none tabular-nums" style={tone ? { color: tone } : undefined}>{value}</div>
      {sub && <div className="mt-1 text-[11px] text-muted-foreground">{sub}</div>}
    </div>
  );
}

export function Skel({ className }: { className?: string }) {
  return (
    <div className={cn("relative overflow-hidden rounded-sm bg-muted", className)}>
      <div className="scanline absolute inset-y-0 w-1/4 bg-gradient-to-r from-transparent via-foreground/[0.06] to-transparent" />
    </div>
  );
}

export function PageSkeleton() {
  return (
    <div className="space-y-3" data-testid="status-loading">
      <Skel className="h-20" />
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">{[0, 1, 2, 3].map((i) => <Skel key={i} className="h-24" />)}</div>
      <Skel className="h-64" />
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div data-testid="status-error" className="rise flex items-start gap-3 border border-destructive/40 bg-destructive/5 rounded-sm p-3.5">
      <AlertTriangle className="h-4 w-4 text-destructive mt-0.5 shrink-0" />
      <div className="flex-1 min-w-0">
        <div className="font-display text-[13px] font-semibold uppercase tracking-wider text-destructive">Request failed</div>
        <div className="text-sm mt-0.5 break-words">{message}</div>
      </div>
      {onRetry && (
        <button data-testid="button-retry" onClick={onRetry} className="inline-flex items-center gap-1.5 border border-destructive/40 px-2.5 py-1 text-xs font-mono uppercase hover:bg-destructive/10 rounded-sm">
          <RotateCw className="h-3 w-3" /> Retry
        </button>
      )}
    </div>
  );
}

export function Empty({ title, body, icon }: { title: string; body: string; icon: ReactNode }) {
  return (
    <div className="grid-paper flex flex-col items-center justify-center text-center py-10 px-6 rounded-sm border border-dashed border-border">
      <div className="h-10 w-10 grid place-items-center rounded-full border border-border bg-card text-muted-foreground">{icon}</div>
      <div className="mt-3 font-display font-semibold uppercase tracking-wider text-sm">{title}</div>
      <p className="mt-1 text-xs text-muted-foreground max-w-xs">{body}</p>
    </div>
  );
}

export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return <th className={cn("px-3 py-2 text-left font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-muted-foreground whitespace-nowrap", className)}>{children}</th>;
}

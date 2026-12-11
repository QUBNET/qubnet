import { type ReactNode } from "react";
import { Link, useLocation } from "wouter";
import { Radar, Boxes, Wallet, FileBadge, Lock, FileJson, FileText } from "lucide-react";
import { cn } from "@/lib/utils";
import { useScan } from "@/context/scan-context";
import { exportJson, exportMarkdown } from "@/lib/export";
import { short, sevVar } from "@/lib/format";

const NAV = [
  { href: "/", label: "Overview", code: "01", icon: Radar },
  { href: "/programs", label: "Programs & CPI", code: "02", icon: Boxes },
  { href: "/accounts", label: "Holdings & Accounts", code: "03", icon: Wallet },
  { href: "/standards", label: "PQC Standards", code: "04", icon: FileBadge },
];

function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="h-7 w-7" aria-hidden>
      <rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="hsl(var(--sidebar-primary))" strokeWidth="2" />
      <circle cx="15" cy="15" r="7" fill="none" stroke="currentColor" strokeWidth="2.4" />
      <path d="M19 19 L26 26" stroke="hsl(var(--sidebar-primary))" strokeWidth="3" strokeLinecap="square" />
    </svg>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const [loc] = useLocation();
  const { report, isScanning } = useScan();
  const sample = report?.mode === "sample";
  return (
    <div className="min-h-[100dvh] md:grid md:grid-cols-[232px_1fr]">
      <aside className="bg-sidebar text-sidebar-foreground md:sticky md:top-0 md:h-[100dvh] flex md:flex-col border-r border-sidebar-border">
        <div className="flex items-center gap-2.5 px-4 py-4 md:border-b border-sidebar-border">
          <Mark />
          <div>
            <div className="font-display text-lg font-bold tracking-[0.06em] leading-none">QUBNET</div>
            <div className="font-mono text-[9px] uppercase tracking-[0.2em] text-sidebar-foreground/50 mt-1 hidden md:block">PQC audit instrument</div>
          </div>
        </div>
        <nav className="flex md:flex-col gap-0.5 p-2 overflow-x-auto flex-1">
          {NAV.map((n) => {
            const active = loc === n.href;
            return (
              <Link key={n.href} href={n.href} data-testid={`link-nav-${n.code}`}
                className={cn("group relative flex items-center gap-2.5 rounded-sm px-2.5 py-2 text-[13px] whitespace-nowrap transition-colors",
                  active ? "bg-sidebar-accent text-sidebar-accent-foreground" : "text-sidebar-foreground/65 hover:text-sidebar-foreground hover:bg-sidebar-accent/50")}>
                <span className={cn("absolute left-0 top-1.5 bottom-1.5 w-[2px] bg-sidebar-primary transition-transform origin-center", active ? "scale-y-100" : "scale-y-0")} />
                <span className="font-mono text-[10px] text-sidebar-foreground/35 hidden md:inline">{n.code}</span>
                <n.icon className="h-4 w-4" />
                <span className="hidden sm:inline">{n.label}</span>
              </Link>
            );
          })}
        </nav>
        <div className="hidden md:block p-3 border-t border-sidebar-border space-y-2.5">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-sidebar-foreground/70" data-testid="status-readonly">
            <Lock className="h-3 w-3 text-sidebar-primary" /> Read-only. No signing.
          </div>
          <p className="text-[11px] leading-snug text-sidebar-foreground/45">
            Qubnet reads public keys and RPC data only. It never requests signatures, builds transactions, or asks for seed phrases.
          </p>
        </div>
      </aside>

      <div className="min-w-0 grid-paper">
        <div className="sticky top-0 z-20 flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-border bg-background/90 backdrop-blur px-4 md:px-6 py-2">
          <div className="flex items-center gap-2 min-w-0" data-testid="status-active-report">
            <span className={cn("h-2 w-2 rounded-full", isScanning && "blink")} style={{ background: isScanning ? "hsl(var(--primary))" : report ? (sample ? "hsl(var(--sev-medium))" : "hsl(var(--accent))") : "hsl(var(--muted-foreground))" }} />
            <span className="font-mono text-[11px] uppercase tracking-wider">
              {isScanning ? "Scanning…" : !report ? "No report" : sample ? "Offline Sample" : `Live · ${report.network}`}
            </span>
            {report && <span className="font-mono text-[11px] text-muted-foreground truncate">{short(report.wallet.address, 6)}</span>}
            {report && (
              <span className="font-mono text-[10px] uppercase px-1.5 rounded-[2px]" style={{ color: sevVar(report.summary.overallRiskLevel), boxShadow: `inset 0 0 0 1px ${sevVar(report.summary.overallRiskLevel)}` }}>
                risk {report.summary.overallRiskLevel}
              </span>
            )}
          </div>
          <div className="ml-auto flex items-center gap-1.5">
            <button disabled={!report} data-testid="button-export-json" onClick={() => report && exportJson(report)}
              className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-card px-2.5 py-1 font-mono text-[11px] uppercase hover:border-foreground/40 disabled:opacity-40 transition-colors">
              <FileJson className="h-3.5 w-3.5" /> JSON
            </button>
            <button disabled={!report} data-testid="button-export-md" onClick={() => report && exportMarkdown(report)}
              className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-card px-2.5 py-1 font-mono text-[11px] uppercase hover:border-foreground/40 disabled:opacity-40 transition-colors">
              <FileText className="h-3.5 w-3.5" /> Markdown
            </button>
          </div>
        </div>
        {sample && (
          <div className="border-b border-[hsl(var(--sev-medium)/0.35)] bg-[hsl(var(--sev-medium)/0.08)] px-4 md:px-6 py-1.5 font-mono text-[11px] text-foreground/80" data-testid="banner-sample">
            OFFLINE SAMPLE — deterministic demonstration data, not a live chain read. Run a live scan from Overview to analyze a real address.
          </div>
        )}
        <main className="px-4 md:px-6 py-5 max-w-[1440px]">{children}</main>
      </div>
    </div>
  );
}

import { type ReactNode } from "react";
import { Link, useLocation } from "wouter";
import { KeyRound, Radar, Boxes, Wallet, FileBadge, Lock, FileJson, FileText, Layers, Terminal, Activity, Info, Eye } from "lucide-react";
import { cn } from "@/lib/utils";
import { useScan } from "@/context/scan-context";
import { useWatch } from "@/context/watch-context";
import { exportJson, exportMarkdown, exportSummaryMarkdown } from "@/lib/export";
import { short, sevVar } from "@/lib/format";
import type { WalletScanResponse } from "@workspace/api-client-react";
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger,
} from "@/components/ui/alert-dialog";

const NAV = [
  { href: "/", label: "Overview", code: "01", icon: Radar },
  { href: "/programs", label: "Programs & CPI", code: "02", icon: Boxes },
  { href: "/accounts", label: "Holdings & Accounts", code: "03", icon: Wallet },
  { href: "/transactions", label: "Tx Inspector", code: "04", icon: Layers },
  { href: "/ascii", label: "ASCII Studio", code: "05", icon: Terminal },
  { href: "/standards", label: "PQC Standards", code: "06", icon: FileBadge },
  { href: "/signing", label: "PQC Signing Studio", code: "07", icon: KeyRound },
  { href: "/observatory", label: "Quantum Observatory", code: "08", icon: Activity },
  { href: "/watch", label: "Authority Watch", code: "09", icon: Eye },
  { href: "/about", label: "About", code: "10", icon: Info },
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

function FullReportDownload({ report, format }: {
  report?: WalletScanResponse | null;
  format: "json" | "md";
}) {
  const json = format === "json";
  const label = json ? "JSON" : "Markdown";
  const Icon = json ? FileJson : FileText;
  return (
    <AlertDialog>
      <AlertDialogTrigger disabled={!report} data-testid={`button-export-${format}`}
        className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-card px-2.5 py-1 font-mono text-[11px] uppercase hover:border-foreground/40 disabled:opacity-40 transition-colors">
        <Icon className="h-3.5 w-3.5" /> {json ? "JSON" : "Full Markdown"}
      </AlertDialogTrigger>
      <AlertDialogContent className="max-h-[90dvh] w-[calc(100%-2rem)] overflow-y-auto">
        <AlertDialogHeader>
          <AlertDialogTitle>Full {label} identifies your wallet</AlertDialogTitle>
          <AlertDialogDescription className="leading-relaxed">
            This file includes your wallet address, balances, network, RPC endpoint and scan time.
            {" "}It can also include account addresses, token mints, program IDs, delegate and authority addresses
            {json ? ", and transaction signatures" : " and transaction dates"}.
            {" "}The filename contains the first eight characters of your address and the scan date.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <p className="text-sm">For sharing, the redacted summary includes only aggregate results and general guidance.</p>
        <div className="grid gap-2">
          <AlertDialogAction className="whitespace-normal" onClick={() => report && exportSummaryMarkdown(report)}>
            Download redacted summary (.md)
          </AlertDialogAction>
          <AlertDialogAction className="bg-background text-foreground border-border"
            onClick={() => report && (json ? exportJson : exportMarkdown)(report)}>
            Download full {label}
          </AlertDialogAction>
          <AlertDialogCancel className="mt-0">Cancel</AlertDialogCancel>
        </div>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const [loc] = useLocation();
  const { report, isScanning } = useScan();
  const watch = useWatch();
  const alerts = watch?.changes.length ?? 0;
  const unverified = Boolean(watch?.baseline && watch.error);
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
              <Link key={n.href} href={n.href} aria-label={n.label} data-testid={`link-nav-${n.code}`}
                className={cn("group relative flex items-center gap-2.5 rounded-sm px-2.5 py-2 text-[13px] whitespace-nowrap transition-colors",
                  active ? "bg-sidebar-accent text-sidebar-accent-foreground" : "text-sidebar-foreground/65 hover:text-sidebar-foreground hover:bg-sidebar-accent/50")}>
                <span className={cn("absolute left-0 top-1.5 bottom-1.5 w-[2px] bg-sidebar-primary transition-transform origin-center", active ? "scale-y-100" : "scale-y-0")} />
                <span className="font-mono text-[10px] text-sidebar-foreground/35 hidden md:inline">{n.code}</span>
                <n.icon className="h-4 w-4" />
                <span className="hidden sm:inline">{n.label}</span>
                {n.href === "/watch" && (alerts > 0 || unverified) && (
                  <span className="ml-auto rounded-sm bg-destructive px-1.5 font-mono text-[10px] text-destructive-foreground" data-testid="badge-watch">
                    {alerts || "!"}<span className="sr-only">{alerts ? " authority changes" : " authority check failed"}</span>
                  </span>
                )}
              </Link>
            );
          })}
        </nav>
        <div className="hidden md:block p-3 border-t border-sidebar-border space-y-2.5">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-sidebar-foreground/70" data-testid="status-readonly">
            <Lock className="h-3 w-3 text-sidebar-primary" /> {loc==="/signing"?"Local signing · Mainnet":"Read-only analyzer"}
          </div>
          <p className="text-[11px] leading-snug text-sidebar-foreground/45">
            {loc==="/signing"?"Only the Studio requests signatures. Publishing a public memo requires wallet approval and a network fee. Never enter a seed phrase.":"Scans use public RPC data only. Signing is optional and confined to the Signing Studio. Never enter a seed phrase."}
          </p>
        </div>
      </aside>

      <div className="min-w-0 grid-paper">
        {loc!=="/signing" && <div className="sticky top-0 z-20 flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-border bg-background/90 backdrop-blur px-4 md:px-6 py-2">
          <div className="flex items-center gap-2 min-w-0" data-testid="status-active-report">
            <span className={cn("h-2 w-2 rounded-full", isScanning && "blink")} style={{ background: isScanning ? "hsl(var(--primary))" : report ? "hsl(var(--accent))" : "hsl(var(--muted-foreground))" }} />
            <span className="font-mono text-[11px] uppercase tracking-wider">
              {isScanning ? "Scanning…" : !report ? "Ready · Live RPC" : `Live · ${report.network}`}
            </span>
            {report && <span className="font-mono text-[11px] text-muted-foreground truncate">{short(report.wallet.address, 6)}</span>}
            {report && (
              <span className="font-mono text-[10px] uppercase px-1.5 rounded-[2px]" style={{ color: sevVar(report.summary.overallRiskLevel), boxShadow: `inset 0 0 0 1px ${sevVar(report.summary.overallRiskLevel)}` }}>
                risk {report.summary.overallRiskLevel}
              </span>
            )}
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            <FullReportDownload report={report} format="json" />
            <FullReportDownload report={report} format="md" />
            <button disabled={!report} data-testid="button-export-summary-md" onClick={() => report && exportSummaryMarkdown(report)}
              title="Download a Markdown summary without addresses, signatures, dates or RPC endpoints"
              className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-card px-2.5 py-1 font-mono text-[11px] uppercase hover:border-foreground/40 disabled:opacity-40 transition-colors">
              <Lock className="h-3.5 w-3.5" /> Redacted summary (.md)
            </button>
          </div>
        </div>}
        {alerts > 0 && loc !== "/watch" && (
          <div role="alert" className="border-b border-destructive/40 bg-destructive/10 px-4 md:px-6 py-2 text-sm">
            Authority watch: {alerts} change{alerts === 1 ? "" : "s"} from your approved baseline. <Link href="/watch" className="underline font-semibold">Review</Link>
          </div>
        )}
        <main className="px-4 md:px-6 py-5 max-w-[1440px]">{children}</main>
      </div>
    </div>
  );
}

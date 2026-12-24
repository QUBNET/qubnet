import type { SeverityLevel, RiskLevel, ExposureClass } from "@workspace/api-client-react";

export const short = (a?: string | null, n = 4) =>
  !a ? "—" : a.length <= n * 2 + 3 ? a : `${a.slice(0, n)}…${a.slice(-n)}`;

export const fmtNum = (n: number, d = 4) =>
  n.toLocaleString(undefined, { maximumFractionDigits: d });

export const fmtTime = (t?: number | null) =>
  t == null ? "—" : new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16) + "Z";

export const SEV_ORDER: SeverityLevel[] = ["critical", "high", "medium", "low", "info"];

export const sevVar = (s: SeverityLevel | RiskLevel) => `hsl(var(--sev-${s}))`;

export const EXPOSURE_LABEL: Record<ExposureClass, string> = {
  ON_CURVE_FUNDED: "On-curve, funded",
  ON_CURVE_EMPTY: "On-curve, empty",
  OFF_CURVE_PDA: "Off-curve PDA",
  SYSTEM: "System / builtin",
  INVALID: "Invalid",
};

export const exposureTone = (e: ExposureClass) =>
  e === "ON_CURVE_FUNDED" ? "high" : e === "ON_CURVE_EMPTY" ? "medium" : e === "OFF_CURVE_PDA" ? "low" : "info";

type Holding = {
  amountRaw: string;
  mint: string;
  state: string;
  delegate: string | null;
  closeAuthority: string | null;
  riskFlags: string[];
};

// Display heuristic only. A "pump" mint suffix marks a Pump.fun launch, which is
// often spam but not always. Tokens with account-level permissions stay visible.
export function holdingNoise(h: Holding, wallet: string) {
  const tags = [
    ...(h.amountRaw === "0" ? ["zero balance"] : []),
    ...(h.mint.endsWith("pump") ? ["Pump.fun mint"] : []),
  ];
  const needsAttention =
    Boolean(h.delegate) ||
    Boolean(h.closeAuthority && h.closeAuthority !== wallet) ||
    h.state === "frozen" ||
    h.riskFlags.includes("Token ownership mismatch");
  return { tags, hidden: tags.length > 0 && !needsAttention };
}

export function coverageLabel(c: {
  signaturesScanned: number;
  transactionsFetched: number;
  hasMoreHistory: boolean;
  warnings: string[];
}) {
  if (!c.signaturesScanned && c.warnings.some((w) => w.startsWith("Transaction history unavailable")))
    return "Transaction history unavailable";
  const noun = c.signaturesScanned === 1 ? "transaction" : "transactions";
  return `Based on ${c.transactionsFetched} of ${c.signaturesScanned} ${noun}${c.hasMoreHistory ? " · older history not scanned" : ""}`;
}

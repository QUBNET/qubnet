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

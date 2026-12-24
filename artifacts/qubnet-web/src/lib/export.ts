import { z } from "zod";
import { base58 } from "@scure/base";
import { coverageLabel } from "./format";
import type { WalletScanResponse } from "@workspace/api-client-react";

function download(name: string, body: string, type: string) {
  const url = URL.createObjectURL(new Blob([body], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 500);
}

const base = (r: WalletScanResponse) =>
  `qubnet-${r.mode}-${r.wallet.address.slice(0, 8)}-${r.scannedAt.slice(0, 10)}`;

export function exportJson(r: WalletScanResponse) {
  download(`${base(r)}.json`, JSON.stringify(r, null, 2), "application/json");
}

// Never reuse the full report's filename, free text or per-account records here.
export function exportSummaryMarkdown({ summary: s, coverage: c }: WalletScanResponse) {
  const count = (n: number) => Number.isSafeInteger(n) && n >= 0 ? n : "unknown";
  const risk = ["low", "medium", "high", "critical"].includes(s.overallRiskLevel)
    ? s.overallRiskLevel : "unknown";
  const severity = (["critical", "high", "medium", "low", "info"] as const)
    .map(level => `${level} ${count(s.findingsBySeverity[level])}`).join(", ");
  const body = [
    "# Qubnet scan summary",
    "",
    `- Overall risk: **${risk}**`,
    `- PQC readiness score: ${count(s.pqcReadinessScore)} (based on ${count(c.transactionsFetched)} of ${count(c.signaturesScanned)} transactions)`,
    `- Findings: ${count(s.totalFindings)} (${severity})`,
    `- Accounts touched: ${count(s.uniqueAccountsTouched)}`,
    `- Programs used: ${count(s.uniqueProgramsInteracted)}`,
    `- Transactions fetched: ${count(c.transactionsFetched)} (failed to fetch: ${count(c.transactionsFailedToFetch)})`,
    "",
    "Risk label: the most severe finding. Score: 100 minus points for each issue (minimum 10; higher is better). The two are calculated separately.",
    "",
    "Coverage is limited to available RPC history and may be incomplete.",
    "",
    "## PQC standards guidance (not certification)",
    "",
    "- Evaluate ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for post-quantum signatures.",
    "- For stateful signatures (SP 800-208), prevent signing leaf reuse.",
    "- ML-KEM (FIPS 203) is for key establishment, not signing.",
    "",
  ].join("\n");
  download("qubnet-summary.md", body, "text/markdown");
}

export function exportMarkdown(r: WalletScanResponse) {
  const s = r.summary;
  const c = r.coverage;
  const L: string[] = [];
  L.push(`# Qubnet Security Report`, "");
  L.push(`- Address: \`${r.wallet.address}\``, `- Network: ${r.network}`, `- RPC: ${r.rpcEndpoint}`, `- Scanned: ${r.scannedAt}`, `- Mode: ${r.mode} (read-only, no signatures requested)`, "");
  L.push(`## Summary`, `- Overall risk: **${s.overallRiskLevel}**`, `- PQC readiness score: ${s.pqcReadinessScore} (${coverageLabel(c)})`, `- Findings: ${s.totalFindings} (critical ${s.findingsBySeverity.critical}, high ${s.findingsBySeverity.high}, medium ${s.findingsBySeverity.medium}, low ${s.findingsBySeverity.low}, info ${s.findingsBySeverity.info})`, `- SOL balance: ${r.wallet.solBalance} SOL (no fiat valuation)`, "");
  L.push("Risk label: the most severe finding. Score: 100 minus points for each issue (minimum 10; higher is better). The two are calculated separately.", ...(s.scoreBreakdown ?? []).map((row) => `- ${row.label}: ${row.count} × ${row.pointsEach} points`), "");
  L.push(`## Coverage`, `- Signatures scanned: ${c.signaturesScanned}`, `- Transactions fetched: ${c.transactionsFetched} (failed to fetch: ${c.transactionsFailedToFetch})`, `- More history available: ${c.hasMoreHistory}`, "Coverage reflects available RPC history only, not guaranteed full genesis history.", ...c.warnings.map((w) => `- Warning: ${w}`), "");
  L.push(`- History window (UTC): ${c.oldestBlockTime==null?'unknown':new Date(c.oldestBlockTime*1000).toISOString()} to ${c.newestBlockTime==null?'unknown':new Date(c.newestBlockTime*1000).toISOString()}`);
  const curve=r.pqcAssessment.curveAnalysis;
  L.push('## PQC implementation guidance (not certification)',curve.arxiv261213694Summary,curve.ed25519EstimateStatus,curve.pdaOffCurveProtection,curve.hardwareCaveat);
  for(const item of r.pqcAssessment.standards)L.push(`- ${item.standardId} · ${item.algorithm}: ${item.guidance} ${item.auditStatus}`);
  L.push(`## Findings`);
  r.findings.forEach((f) => {
    L.push(`### [${f.severity.toUpperCase()}] ${f.title}`, f.description, "", `- Scope: ${f.scope}`, f.affectedAddress ? `- Affected: \`${f.affectedAddress}\`` : "", f.affectedAddresses ? `- Affected: ${f.affectedAddresses.map((a) => `\`${a}\``).join(", ")}` : "", f.standardRef ? `- Standard: ${f.standardRef}` : "", `- Evidence: ${f.evidence}`, `- Recommendation: ${f.recommendation}`, "");
  });
  L.push(`## Programs`, `| Program | Label | Invocations | CPI | Upgradeable | Authority |`, `|---|---|---|---|---|---|`);
  r.programs.forEach((p) => L.push(`| \`${p.programId}\` | ${p.label} | ${p.invocationCount} | ${p.cpiCount} | ${p.isUpgradeable ?? "unknown"} | ${p.upgradeAuthority ?? "-"} |`));
  L.push("", `## Holdings`, `| Mint | Program | UI amount | Delegate |`, `|---|---|---|---|`);
  r.holdings.forEach((h) => L.push(`| \`${h.mint}\` | ${h.tokenProgram} | ${h.uiAmount} | ${h.delegate ?? "-"} |`));
  download(`${base(r)}.md`, L.filter((x) => x !== "").join("\n").replace(/\n###/g, "\n\n###"), "text/markdown");
}

// Keep only the fields used by the local comparison, not transaction logs or RPC data.
const key = z
  .string()
  .refine(
    (s) =>
      /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s) && base58.decode(s).length === 32,
  );
const countSchema = z.int().nonnegative();
const raw = z.string().regex(/^(0|[1-9]\d{0,19})$/);
const snapshot = z
  .object({
    mode: z.literal("live"),
    scannedAt: z.iso.datetime(),
    network: z.enum(["mainnet-beta", "devnet", "testnet", "custom"]),
    rpcEndpoint: z.string().trim().min(1),
    genesisHash: key.optional(),
    wallet: z.object({
      address: key,
      owner: key.nullable(),
      lamports: z.number().nonnegative().refine(Number.isInteger),
    }),
    summary: z.object({ tokenAccountsCount: countSchema }),
    coverage: z.object({
      warnings: z.array(z.string()),
      signaturesScanned: countSchema,
      transactionsFetched: countSchema,
      transactionsFailedToFetch: countSchema,
      hasMoreHistory: z.boolean(),
    }),
    holdings: z.array(
      z.object({
        tokenAccount: key,
        mint: key,
        tokenProgram: z.enum(["spl-token", "token-2022"]),
        amountRaw: raw,
        decimals: countSchema.max(255),
        state: z.string().min(1).max(64),
        delegate: key.nullable(),
        delegatedAmountRaw: raw.nullable(),
        closeAuthority: key.nullable(),
        extensions: z.array(z.string().max(128)),
        riskFlags: z.array(z.string()),
      }),
    ),
    programs: z.array(
      z.object({
        programId: key,
        upgradeAuthority: key.nullable(),
        isImmutable: z.boolean().nullable(),
      }),
    ),
    squads: z
      .object({
        address: key,
        threshold: countSchema,
        timeLock: countSchema,
        controlled: z.boolean(),
        partial: z.boolean(),
        members: z.array(
          z.object({ address: key, permissions: countSchema.max(255) }),
        ),
      })
      .optional(),
  })
  .refine(
    (r) =>
      r.summary.tokenAccountsCount === r.holdings.length &&
      new Set(r.holdings.map((h) => h.tokenAccount)).size ===
        r.holdings.length &&
      new Set(r.programs.map((p) => p.programId)).size === r.programs.length &&
      (!r.squads ||
        (r.squads.address === r.wallet.address &&
          new Set(r.squads.members.map((m) => m.address)).size ===
            r.squads.members.length)),
  );
export type Snapshot = z.infer<typeof snapshot>;

export async function readReport(file: File): Promise<Snapshot> {
  if (file.size > 64 * 1024 * 1024) throw Error("Choose a report under 64 MB.");
  let data: unknown;
  try {
    data = JSON.parse(await file.text());
  } catch {
    throw Error("Cannot read JSON. Choose a saved Qubnet JSON report.");
  }
  const parsed = snapshot.safeParse(data);
  if (!parsed.success)
    throw Error(
      "Invalid or incomplete Qubnet wallet report. Choose the original JSON export.",
    );
  return parsed.data;
}

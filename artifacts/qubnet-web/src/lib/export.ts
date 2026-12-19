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
    `- PQC readiness score: ${count(s.pqcReadinessScore)}`,
    `- Findings: ${count(s.totalFindings)} (${severity})`,
    `- Accounts touched: ${count(s.uniqueAccountsTouched)}`,
    `- Programs used: ${count(s.uniqueProgramsInteracted)}`,
    `- Transactions fetched: ${count(c.transactionsFetched)} (failed to fetch: ${count(c.transactionsFailedToFetch)})`,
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
  L.push(`## Summary`, `- Overall risk: **${s.overallRiskLevel}**`, `- PQC readiness score: ${s.pqcReadinessScore}`, `- Findings: ${s.totalFindings} (critical ${s.findingsBySeverity.critical}, high ${s.findingsBySeverity.high}, medium ${s.findingsBySeverity.medium}, low ${s.findingsBySeverity.low}, info ${s.findingsBySeverity.info})`, `- SOL balance: ${r.wallet.solBalance} SOL (no fiat valuation)`, "");
  L.push(`## Coverage`, `- Signatures scanned: ${c.signaturesScanned}`, `- Transactions fetched: ${c.transactionsFetched} (failed to fetch: ${c.transactionsFailedToFetch})`, `- More history available: ${c.hasMoreHistory}`, "Coverage reflects available RPC history only, not guaranteed full genesis history.", ...c.warnings.map((w) => `- Warning: ${w}`), "");
  L.push(`- History window (UTC): ${c.oldestBlockTime==null?'unknown':new Date(c.oldestBlockTime*1000).toISOString()} to ${c.newestBlockTime==null?'unknown':new Date(c.newestBlockTime*1000).toISOString()}`);
  const curve=r.pqcAssessment.curveAnalysis;
  L.push('## PQC implementation guidance (not certification)',curve.arxiv261213694Summary,curve.ed25519EstimateStatus,curve.pdaOffCurveProtection,curve.hardwareCaveat);
  for(const item of r.pqcAssessment.standards)L.push(`- ${item.standardId} · ${item.algorithm}: ${item.guidance} ${item.auditStatus}`);
  L.push(`## Findings`);
  r.findings.forEach((f) => {
    L.push(`### [${f.severity.toUpperCase()}] ${f.title}`, f.description, "", `- Scope: ${f.scope}`, f.affectedAddress ? `- Affected: \`${f.affectedAddress}\`` : "", f.standardRef ? `- Standard: ${f.standardRef}` : "", `- Evidence: ${f.evidence}`, `- Recommendation: ${f.recommendation}`, "");
  });
  L.push(`## Programs`, `| Program | Label | Invocations | CPI | Upgradeable | Authority |`, `|---|---|---|---|---|---|`);
  r.programs.forEach((p) => L.push(`| \`${p.programId}\` | ${p.label} | ${p.invocationCount} | ${p.cpiCount} | ${p.isUpgradeable ?? "unknown"} | ${p.upgradeAuthority ?? "-"} |`));
  L.push("", `## Holdings`, `| Mint | Program | UI amount | Delegate |`, `|---|---|---|---|`);
  r.holdings.forEach((h) => L.push(`| \`${h.mint}\` | ${h.tokenProgram} | ${h.uiAmount} | ${h.delegate ?? "-"} |`));
  download(`${base(r)}.md`, L.filter((x) => x !== "").join("\n").replace(/\n###/g, "\n\n###"), "text/markdown");
}

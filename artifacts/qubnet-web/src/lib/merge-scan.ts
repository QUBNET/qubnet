import type { WalletScanResponse as Report } from "@workspace/api-client-react";

// Cursor pages are exclusive. Balance and authority metadata are snapshots, not additive.
export function mergeScan(prev: Report, page: Report): Report {
  if (
    prev.wallet.address !== page.wallet.address ||
    prev.network !== page.network ||
    prev.rpcEndpoint !== page.rpcEndpoint ||
    prev.genesisHash !== page.genesisHash
  )
    throw Error("Scan target changed. Start a fresh scan.");
  const transactions = [...prev.transactions, ...page.transactions];
  if (
    new Set(transactions.map((t) => t.signature)).size !==
      transactions.length ||
    (page.coverage.nextBeforeSignature &&
      prev.coverage.nextBeforeSignature === page.coverage.nextBeforeSignature)
  )
    throw Error(
      "RPC returned overlapping history. Previous results preserved.",
    );
  const touched = new Map(prev.accounts.map((a) => [a.address, a]));
  for (const a of page.accounts) {
    const old = touched.get(a.address);
    touched.set(
      a.address,
      old
        ? {
            ...a,
            touchCount: old.touchCount + a.touchCount,
            signerCount: old.signerCount + a.signerCount,
            writableCount: old.writableCount + a.writableCount,
          }
        : a,
    );
  }
  const accounts = [...touched.values()].sort(
    (a, b) => b.touchCount - a.touchCount,
  );
  const byProgram = new Map(prev.programs.map((p) => [p.programId, p]));
  for (const p of page.programs) {
    const old = byProgram.get(p.programId);
    if (!old) {
      byProgram.set(p.programId, p);
      continue;
    }
    const latest = p.isImmutable === null ? old : p;
    const cpiCount = old.cpiCount + p.cpiCount;
    const riskReasons = latest.riskReasons.filter(
      (r) => !r.startsWith("Invoked "),
    );
    if (cpiCount) riskReasons.push(`Invoked ${cpiCount}x via CPI`);
    byProgram.set(p.programId, {
      ...latest,
      riskReasons,
      cpiCount,
      invocationCount: p.invocationCount + old.invocationCount,
      directCount: p.directCount + old.directCount,
      failedCount: p.failedCount + old.failedCount,
    });
  }
  const programs = [...byProgram.values()].sort(
    (a, b) => b.invocationCount - a.invocationCount,
  );
  const days = new Map(prev.activitySeries.map((d) => [d.date, d]));
  for (const d of page.activitySeries) {
    const old = days.get(d.date);
    days.set(
      d.date,
      old
        ? {
            ...d,
            total: d.total + old.total,
            success: d.success + old.success,
            failed: d.failed + old.failed,
            cpiInvocations: d.cpiInvocations + old.cpiInvocations,
          }
        : d,
    );
  }
  const activitySeries = [...days.values()].sort((a, b) =>
    a.date.localeCompare(b.date),
  );
  const a = prev.coverage,
    b = page.coverage;
  const warnings = [
    ...new Set([
      ...a.warnings,
      ...b.warnings,
      "Combined history: balances reflect the latest lookup, program observations span pages and readiness shows the lowest page score.",
    ]),
  ];
  const coverage = {
    ...b,
    warnings,
    signaturesScanned: a.signaturesScanned + b.signaturesScanned,
    transactionsFetched: transactions.length,
    transactionsFailedToFetch:
      a.transactionsFailedToFetch + b.transactionsFailedToFetch,
    newestBlockTime: a.newestBlockTime ?? b.newestBlockTime,
    oldestBlockTime: b.oldestBlockTime ?? a.oldestBlockTime,
  };
  const retained = prev.findings.filter(
    (f) =>
      f.scope === "program" ||
      f.id.startsWith("prog-") ||
      (f.scope === "token" &&
        b.warnings.some((w) =>
          /lookup failed|balance unavailable|mint metadata unavailable/.test(w),
        )),
  );
  const byFinding = new Map<string, Report["findings"][number]>();
  for (const f of [...retained, ...page.findings]) {
    const key = f.id + ":" + f.affectedAddress;
    // A partial token lookup must not shrink an earlier, fuller group.
    if ((byFinding.get(key)?.affectedAddresses?.length ?? 0) > (f.affectedAddresses?.length ?? 0))
      continue;
    byFinding.set(key, f);
  }
  const findings = [...byFinding.values()].map((f) => ({ ...f }));
  // Thresholds can be crossed by combining smaller pages.
  for (const p of programs) {
    if (p.cpiCount < 3 && p.invocationCount < 10) continue;
    const id = `dependency-${p.programId}`;
    const evidence = `${p.directCount} direct and ${p.cpiCount} CPI transaction appearances.`;
    const existing = findings.find((f) => f.id === id);
    if (existing) existing.evidence = evidence;
    else
      findings.push({
        id,
        scope: "program",
        severity: "info",
        title: `Frequent program dependency: ${p.label}`,
        description:
          "Repeated program use is a dependency, not evidence of compromise.",
        affectedAddress: p.programId,
        affectedLabel: p.label,
        evidence,
        standardRef: "Solana CPI",
        recommendation:
          "Confirm this dependency is expected and review change controls.",
      });
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity]++;
    if (f.id === "pqc-standards-conformance-note")
      f.affectedLabel = `${accounts.filter((a) => a.onCurve).length} on-curve account(s) in scan`;
  }
  const summary: Report["summary"] = {
    ...page.summary,
    overallRiskLevel: counts.critical
      ? "critical"
      : counts.high
        ? "high"
        : counts.medium
          ? "medium"
          : "low",
    pqcReadinessScore: Math.min(
      prev.summary.pqcReadinessScore,
      page.summary.pqcReadinessScore,
    ),
    findingsBySeverity: counts,
    // The breakdown must explain whichever page supplied the score.
    scoreBreakdown: (prev.summary.pqcReadinessScore < page.summary.pqcReadinessScore
      ? prev
      : page
    ).summary.scoreBreakdown,
    totalFindings: findings.length,
    uniqueAccountsTouched: accounts.length,
    onCurveAccountsTouched: accounts.filter((a) => a.onCurve).length,
    offCurvePdasTouched: accounts.filter((a) => a.exposure === "OFF_CURVE_PDA")
      .length,
    uniqueProgramsInteracted: programs.length,
    upgradeableProgramsCount: programs.filter((p) => p.isUpgradeable).length,
    cpiProgramsCount: programs.filter((p) => p.cpiCount).length,
    failedTransactionsCount: transactions.filter((t) => t.status === "failed")
      .length,
  };
  return {
    ...page,
    coverage,
    summary,
    transactions,
    accounts,
    programs,
    activitySeries,
    findings,
  };
}

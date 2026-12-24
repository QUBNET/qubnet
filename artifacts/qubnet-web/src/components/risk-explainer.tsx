import type { WalletScanResponse } from "@workspace/api-client-react";

export function RiskExplainer({ report: r }: { report: WalletScanResponse }) {
  const { overallRiskLevel: level, pqcReadinessScore: score, scoreBreakdown: rows } = r.summary;
  const deciding = r.findings.filter((f) => f.severity === level);
  const lost = rows?.reduce((n, row) => n + row.pointsEach * row.count, 0) ?? 0;
  return (
    <div data-testid="risk-explainer" className="mt-3 border-t border-border pt-2 text-[11px] leading-relaxed">
      <p data-testid="text-risk-reason">
        <b className="capitalize">{level}</b> is the most severe finding, not an average.
        {deciding.length > 0 && level !== "low" && (
          <> Set by: {deciding[0].title}{deciding.length > 1 && ` (+${deciding.length - 1} more)`}.</>
        )}
      </p>
      <details className="mt-1">
        <summary className="cursor-pointer text-primary underline">How are these calculated?</summary>
        <div className="mt-2 space-y-2">
          <p><b>Label:</b> the highest severity among all findings (critical, high, medium, otherwise low). One critical finding is enough, including one about a program this wallet only interacted with.</p>
          <p><b>Score:</b> starts at 100 and loses points for each issue, with a minimum of 10. Higher is better. Many smaller issues can lower the score without raising the label.</p>
          {rows ? (
            <table className="w-full font-mono text-[10px]">
              <tbody>
                {rows.map((row) => (
                  <tr key={row.label} className="align-top">
                    <td className="pr-2">{row.label}<div className="text-muted-foreground">{row.count} × {row.pointsEach}</div></td>
                    <td className="text-right">−{row.pointsEach * row.count}</td>
                  </tr>
                ))}
                <tr className="border-t border-border font-bold">
                  <td className="pt-1">100 − {lost}{100 - lost < 10 && ", raised to the minimum"}</td>
                  <td className="pt-1 text-right">{Math.max(10, 100 - lost)}</td>
                </tr>
              </tbody>
            </table>
          ) : (
            <p>Run a new scan to see the point-by-point breakdown.</p>
          )}
          {rows && Math.max(10, 100 - lost) !== score && <p>The combined report shows {score}.</p>}
          <p className="text-muted-foreground">These weights are Qubnet's own heuristic, not a standard. Many deductions are general permission or program risks, not quantum-specific.</p>
        </div>
      </details>
    </div>
  );
}

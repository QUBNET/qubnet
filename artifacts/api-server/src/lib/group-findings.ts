import type { SecurityFinding } from "@workspace/api-zod";

// One entry per repeated token warning. Every affected address and evidence
// line is kept; scoring happens before grouping and is unaffected.
export function groupTokenFindings(findings: SecurityFinding[]): SecurityFinding[] {
  const groups = new Map<string, SecurityFinding[]>();
  for (const f of findings) {
    const key = f.scope === "token" ? `${f.severity}:${f.title}` : f.id;
    const group = groups.get(key);
    if (group) group.push(f);
    else groups.set(key, [f]);
  }
  return [...groups.values()].map((group) => {
    const [first] = group;
    if (group.length === 1) return first;
    const addresses = [...new Set(group.flatMap((f) => f.affectedAddress ?? []))];
    return {
      ...first,
      id: `group-${first.severity}-${first.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
      title: `${first.title} (${group.length} token accounts)`,
      affectedAddress: null,
      affectedLabel: `${group.length} token accounts`,
      affectedAddresses: addresses,
      evidence: group.map((f) => f.evidence).join("\n"),
    };
  });
}

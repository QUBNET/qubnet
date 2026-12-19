import type { Snapshot } from "./export";

type Change = {
  field: string;
  subject: string;
  before: string;
  after: string;
  uncertain: boolean;
};
function pairs<T>(before: T[], after: T[], key: (row: T) => string) {
  const a = new Map(before.map((x) => [key(x), x])),
    b = new Map(after.map((x) => [key(x), x]));
  return [...new Set([...a.keys(), ...b.keys()])].map(
    (id) => [id, a.get(id), b.get(id)] as const,
  );
}
function amount(raw: string, decimals: number) {
  if (!decimals) return raw;
  const digits = raw.padStart(decimals + 1, "0");
  return `${digits.slice(0, -decimals)}.${digits.slice(-decimals)}`
    .replace(/0+$/, "")
    .replace(/\.$/, "");
}
function rights(mask: number) {
  const names = ["Propose", "Vote", "Execute"].filter(
    (_, i) => mask & (1 << i),
  );
  if (mask & ~7) names.push(`Other bits: ${mask & ~7}`);
  return names.join(", ") || "None";
}
export function compareReports(a: Snapshot, b: Snapshot) {
  if (a.wallet.address !== b.wallet.address)
    throw Error("Wallet addresses differ. Choose reports for the same wallet.");
  if (
    a.network !== b.network ||
    (a.network === "custom" && a.rpcEndpoint !== b.rpcEndpoint)
  )
    throw Error(
      "Networks differ. Choose the same network and custom RPC host.",
    );
  if (a.genesisHash && b.genesisHash && a.genesisHash !== b.genesisHash)
    throw Error("Networks differ. The saved genesis hashes identify different chains.");
  if (Date.parse(a.scannedAt) > Date.parse(b.scannedAt))
    throw Error(
      "Choose the earlier scan as Before and the later scan as After.",
    );
  const changes: Change[] = [];
  const permissions: Change[] = [];
  const balances: Change[] = [];
  const uncertainObservations: Change[] = [];
  const add = (
    category: Change[],
    field: string,
    subject: string,
    before: string,
    after: string,
    uncertain = false,
  ) => {
    if (before === after) return;
    const change = { field, subject, before, after, uncertain };
    changes.push(change);
    category.push(change);
    if (uncertain) uncertainObservations.push(change);
  };
  const notices: string[] = [];
  const reports = [a, b];
  if (a.network === "custom" && (!a.genesisHash || !b.genesisHash))
    notices.push(
      "At least one report identifies only the RPC host. Confirm both used the same chain.",
    );
  reports.forEach(({ coverage: c, squads }, i) => {
    const side = i ? "After" : "Before";
    if (
      c.hasMoreHistory ||
      c.transactionsFailedToFetch ||
      c.transactionsFetched < c.signaturesScanned
    )
      notices.push(
        `${side}: partial history (${c.transactionsFetched} of ${c.signaturesScanned} transactions fetched${c.hasMoreHistory ? ", older history available" : ""}).`,
      );
    if (squads?.partial) notices.push(`${side}: partial multisig coverage.`);
    for (const w of c.warnings) notices.push(`${side}: ${w}`);
  });
  const missingWallet = (r: Snapshot) =>
    r.coverage.warnings.some((w) =>
      /no current account|wallet.*unavailable/i.test(w),
    );
  const sol = (r: Snapshot) =>
    missingWallet(r) ? "Unknown" : amount(String(r.wallet.lamports), 9);
  const unsafe = reports.some((r) => !Number.isSafeInteger(r.wallet.lamports));
  if (unsafe)
    notices.push("SOL amounts exceed the report’s exact lamport precision.");
  add(
    balances,
    "SOL balance",
    "Wallet",
    sol(a),
    sol(b),
    unsafe || reports.some(missingWallet),
  );
  add(
    permissions,
    "Owner program",
    "Wallet",
    a.wallet.owner ?? "Unknown",
    b.wallet.owner ?? "Unknown",
    !a.wallet.owner || !b.wallet.owner || reports.some(missingWallet),
  );

  // Transaction pagination does not limit current token lookups. Only infer absence
  // when the missing side has reliable coverage for that token program.
  const incomplete = reports.map((r) =>
    r.coverage.warnings.filter(
      (w) =>
        !/^(Genesis hash unavailable|Transaction history|Program upgradeability|Upgrade status|The configured RPC rate-limited transaction|\d+ transaction details|CPI details|Combined history|Current owner and balance .*touched account|Squads-owned|Token-2022 mint metadata)/i.test(
          w,
        ),
    ),
  );
  const mintGap = reports.some((r) =>
    r.coverage.warnings.some((w) => /mint metadata|extension checks/i.test(w)),
  );
  for (const [id, x, y] of pairs(
    a.holdings,
    b.holdings,
    (h) => h.tokenAccount,
  )) {
    const h = x ?? y!;
    const subject = `${h.tokenProgram} · ${id} · Mint ${h.mint}`;
    const mismatch = [x, y].some((t) =>
      t?.riskFlags.includes("Token ownership mismatch"),
    );
    const balance = (t: typeof x) =>
      t ? amount(t.amountRaw, t.decimals) : "Not observed";
    if (!x || !y) {
      const gap =
        mismatch ||
        incomplete[x ? 1 : 0]!.some((w) =>
          h.tokenProgram === "spl-token"
            ? !/^token-2022 /i.test(w)
            : !/^spl[ -]token /i.test(w),
        );
      add(
        balances,
        gap ? "Token account" : x ? "Holding removed" : "Holding added",
        subject,
        balance(x),
        balance(y),
        gap,
      );
      const observedPermissions = [
        h.delegate &&
          `Delegate ${h.delegate} (${h.delegatedAmountRaw ?? "unknown"} raw)`,
        h.closeAuthority && `Close authority ${h.closeAuthority}`,
        ...h.extensions,
      ]
        .filter(Boolean)
        .join(", ");
      if (observedPermissions)
        add(
          permissions,
          "Observed permissions & extensions",
          subject,
          x ? observedPermissions : "Not observed",
          y ? observedPermissions : "Not observed",
          gap,
        );
      continue;
    }
    if (
      x.mint !== y.mint ||
      x.tokenProgram !== y.tokenProgram ||
      x.decimals !== y.decimals
    ) {
      const describe = (t: typeof h) =>
        `${t.tokenProgram} · ${t.mint} · ${t.decimals} decimals · ${balance(t)}`;
      add(
        balances,
        "Different token metadata",
        id,
        describe(x),
        describe(y),
        true,
      );
      continue;
    }
    add(balances, "Token balance", subject, balance(x), balance(y), mismatch);
    add(
      permissions,
      "Delegate",
      subject,
      x.delegate ?? "None",
      y.delegate ?? "None",
      mismatch,
    );
    add(
      permissions,
      "Delegated amount (raw)",
      subject,
      x.delegatedAmountRaw ?? "None",
      y.delegatedAmountRaw ?? "None",
      mismatch ||
        [x, y].some((t) => !!t.delegate && t.delegatedAmountRaw === null),
    );
    add(
      permissions,
      "Close authority",
      subject,
      x.closeAuthority ?? "None",
      y.closeAuthority ?? "None",
      mismatch,
    );
    add(permissions, "Account state", subject, x.state, y.state, mismatch);
    const extensions = (t: typeof h) =>
      [...new Set(t.extensions)].sort().join(", ") || "None observed";
    add(
      permissions,
      "Extensions",
      subject,
      extensions(x),
      extensions(y),
      mismatch || (mintGap && h.tokenProgram === "token-2022"),
    );
  }
  for (const [id, x, y] of pairs(a.programs, b.programs, (p) => p.programId)) {
    const authority = (p: typeof x) =>
      !p
        ? "Not observed"
        : (p.upgradeAuthority ?? (p.isImmutable ? "Immutable" : "Unknown"));
    add(
      permissions,
      "Program upgrade authority",
      id,
      authority(x),
      authority(y),
      [x, y].some((p) => !p?.upgradeAuthority && !p?.isImmutable),
    );
  }
  const p = a.squads,
    q = b.squads;
  if (p && q) {
    const partial = p.partial || q.partial;
    add(
      permissions,
      "Voting threshold",
      "Squads",
      String(p.threshold),
      String(q.threshold),
      partial,
    );
    add(
      permissions,
      "Time lock (seconds)",
      "Squads",
      String(p.timeLock),
      String(q.timeLock),
      partial,
    );
    add(
      permissions,
      "Controlled",
      "Squads",
      String(p.controlled),
      String(q.controlled),
      partial,
    );
    for (const [id, x, y] of pairs(p.members, q.members, (m) => m.address))
      add(
        permissions,
        "Member permissions",
        id,
        x ? rights(x.permissions) : "Not listed",
        y ? rights(y.permissions) : "Not listed",
        partial,
      );
  } else if (p || q)
    add(
      permissions,
      "Squads policy",
      "Wallet",
      p ? "Observed" : "Unknown",
      q ? "Observed" : "Unknown",
      true,
    );
  // Uncertainty overlaps both topics; All retains the original order without duplicates.
  return {
    changes,
    notices,
    groups: {
      All: changes,
      Permissions: permissions,
      Balances: balances,
      Uncertain: uncertainObservations,
    },
  };
}

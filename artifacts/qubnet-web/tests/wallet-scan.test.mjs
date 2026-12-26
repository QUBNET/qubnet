import { ComparisonResult } from "../src/components/report-comparison";
import { compareReports } from "../src/lib/compare-reports";
import { readReport } from "../src/lib/export";
// pnpm --filter @workspace/qubnet-web test:scan
import "./scan-dom.mjs";
import "./watch.test.mjs";
import { createRoot } from "react-dom/client";
import { flushSync } from "react-dom";
import test from "node:test";
import { readFileSync } from "node:fs";
import About, { SCORE_WEIGHTS } from "../src/pages/about";
import { groupTokenFindings } from "../../api-server/src/lib/group-findings";
import { holdingNoise } from "../src/lib/format";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Router } from "wouter";
import Overview from "../src/pages/overview";
import Accounts from "../src/pages/accounts";
import Observatory from "../src/pages/observatory";
import { readPublicKey, readStandardKey } from "../src/lib/wallet";
import { mergeScan } from "../src/lib/merge-scan";
import { scanWalletLive } from "../../api-server/src/lib/solana-scanner";
import { decodeFields, fixedSigners } from "../../api-server/src/lib/program-map";
import { findBn254Syscalls } from "../../api-server/src/lib/bn254";
import { readMainnetObservatory } from "../../api-server/src/lib/mainnet-observatory";
import { GetMainnetObservatoryResponse } from "@workspace/api-zod";
import {
  encodeBase58,
  decodeBase58,
  TOKEN_2022_PROGRAM_ID as t22,
  SPL_TOKEN_PROGRAM_ID as spl,
  SYSTEM_PROGRAM_ID as system,
  BPF_UPGRADEABLE_LOADER_ID as loader,
} from "../../api-server/src/lib/ed25519";
import { exportMarkdown, exportJson, exportSummaryMarkdown } from "../src/lib/export";
import { Shell } from "../src/components/shell";
import { getGetMainnetObservatoryQueryKey } from "@workspace/api-client-react";
const id = (n) => encodeBase58(new Uint8Array(32).fill(n));
const address = id(3),
  input = { address, network: "devnet", maxTransactions: 2 };
const details = (tag, key) => {
  const b = Buffer.alloc(45);
  b[0] = tag;
  if (tag === 3) b[12] = Number(!!key);
  if (key) b.set(decodeBase58(key), tag === 3 ? 13 : 4);
  return {
    owner: loader,
    executable: tag === 2,
    data: [b.toString("base64"), "base64"],
  };
};
function rpc(t, opts = {}) {
  const calls = [];
  const sigs = Array.from({ length: 8 }, (_, i) => ({
    signature: `sig${i}`,
    slot: 9 - i,
    blockTime: 1735100000 - i * 43200,
    err: null,
  }));
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const { method, params } = JSON.parse(init.body);
    calls.push({ method, params, url });
    const ok = (result) => Response.json({ result });
    const rate = () => new Response("", { status: 429 });
    if (method === "getProgramAccounts") {
      if (opts.nonceRefused && params[0] === system && url !== "https://api.mainnet-beta.solana.com")
        return Response.json({ error: { code: opts.nonceRefused } });
      const offset = params[1].filters[1].memcmp.offset;
      if (opts.controlled && params[0] === system)
        return ok([{ pubkey: id(61), account: { lamports: 1500000, data: ["", "base64"] } }]);
      if (opts.controlled) {
        const data = Buffer.alloc(76);
        data.set(decodeBase58(address), offset);
        return ok([{ pubkey: id(60), account: { lamports: 2e9, data: [data.toString("base64"), "base64"] } }]);
      }
      return ok([]);
    }
    if (method === "getGenesisHash")
      return opts.genesisFail ? rate() : ok(opts.genesisHash ?? id(42));
    if (method === "getAccountInfo")
      return ok({ value: { lamports: 1, owner: system, executable: false } });
    if (method === "getTokenAccountsByOwner") {
      const owner = params[1].programId,
        classic = owner === spl;
      if (opts.tokenFail && !classic) return rate();
      return ok({
        value: [
          {
            pubkey: id(classic ? 5 : 6),
            account: {
              owner,
              data: {
                parsed: {
                  info: {
                    owner: classic ? address : id(19),
                    mint: id(classic ? 7 : 8),
                    delegate: classic ? id(10) : undefined,
                    delegatedAmount: { amount: "9" },
                    closeAuthority: id(11),
                    tokenAmount: { amount: "125", decimals: 2, uiAmount: null },
                  },
                },
              },
            },
          },
        ],
      });
    }
    if (method === "getSignaturesForAddress") {
      if (opts.historyFail) return rate();
      const cursor = params[1].before,
        start = cursor ? sigs.findIndex((x) => x.signature === cursor) + 1 : 0;
      return ok(sigs.slice(start, start + params[1].limit));
    }
    if (method === "getTransaction") {
      const i = Number(params[0].slice(3));
      if (opts.partial && i === 0) return rate();
      if (opts.partial && i === 1) return ok(null);
      return ok({
        version: i === 0 ? 0 : i === 1 ? 1 : "legacy",
        transaction: {
          message: {
            accountKeys: [
              { pubkey: address, signer: true, writable: true },
              { pubkey: id(22 + i), source: "lookupTable", writable: true },
            ],
            instructions: [{ programId: system }],
          },
        },
        meta: {
          err: i === 0 ? "failed" : null,
          fee: 2,
          loadedAddresses:
            i === 0 ? { writable: [id(22)], readonly: [id(90)] } : undefined,
          innerInstructions: [
            { instructions: [{ programId: i < 2 ? id(12) : id(13) }] },
          ],
        },
      });
    }
    if (method === "getMultipleAccounts")
      return ok({
        value: params[0].map((k) => {
          if (k === id(8))
            return {
              owner: t22,
              data: {
                parsed: {
                  info: {
                    extensions: [
                      { extension: "transferHook" },
                      { extension: "permanentDelegate" },
                    ],
                  },
                },
              },
            };
          if (k === id(12) || k === id(13))
            return details(2, k === id(12) ? id(14) : id(15));
          if (k === id(14)) return details(3, address);
          if (k === id(15)) return details(3, null);
          return { owner: system, lamports: 100 };
        }),
      });
    throw Error(`Unexpected RPC ${method}`);
  });
  return calls;
}
test("a scan reads balances, two non-overlapping pages, versioned keys, CPI, permissions and program metadata", async (t) => {
  const calls = rpc(t),
    first = await scanWalletLive(input);
  assert.equal(first.wallet.solBalance, 1e-9);
  assert.equal(first.holdings.length, 2);
  assert.equal(first.holdings[0].uiAmount, 1.25);
  assert.equal(first.transactions[0].loadedAddressesCount, 2);
  assert.equal(first.transactions[1].loadedAddressesCount, 1);
  assert.equal(first.transactions[0].status, "failed");
  assert.equal(first.accounts.find((a) => a.address === id(22)).touchCount, 1);
  assert.deepEqual(
    first.transactions.map((x) => x.version),
    ["0", "1"],
  );
  assert.deepEqual(first.transactions[0].directProgramIds, [system]);
  assert.deepEqual(first.transactions[0].cpiProgramIds, [id(12)]);
  assert.equal(
    first.programs.find((p) => p.programId === id(12)).upgradeAuthority,
    address,
  );
  for (const prefix of [
    "token-delegate",
    "token-close",
    "owner-",
    "token2022-ext",
    "prog-upgrade",
    "wallet-ed25519",
  ])
    assert.ok(
      first.findings.some(
        (f) =>
          f.id.startsWith(prefix) ||
          (prefix === "token-close" && f.title.startsWith("External close authority") && f.affectedAddresses.length === 2),
      ),
      prefix,
    );
  assert.deepEqual(first.holdings[1].extensions, [
    "transferHook",
    "permanentDelegate",
  ]);
  const second = await scanWalletLive({
    ...input,
    beforeSignature: first.coverage.nextBeforeSignature,
  });
  assert.equal(
    second.programs.find((p) => p.programId === id(13)).isImmutable,
    true,
  );
  const r = mergeScan(first, second);
  assert.equal(r.summary.uniqueProgramsInteracted, 3);
  assert.equal(r.coverage.signaturesScanned, 4);
  assert.equal(r.summary.failedTransactionsCount, 1);
  assert.equal(r.accounts.find((a) => a.address === address).touchCount, 4);
  assert.equal(
    r.activitySeries.reduce((n, d) => n + d.total, 0),
    4,
  );
  assert.equal(r.summary.totalFindings, r.findings.length);
  assert.equal(r.summary.overallRiskLevel, "critical");
  assert.equal(r.coverage.oldestBlockTime, second.coverage.oldestBlockTime);
  assert.equal(r.coverage.newestBlockTime, first.coverage.newestBlockTime);
  assert.throws(() => mergeScan(first, first));
  assert.ok(
    calls.every(
      (c) =>
        c.method.startsWith("get") && c.url === "https://api.devnet.solana.com",
    ),
  );
  assert.deepEqual(
    calls
      .filter((c) => c.method === "getSignaturesForAddress")
      .map((c) => c.params[1]),
    [{ limit: 3 }, { limit: 3, before: "sig1" }],
  );
});
test("RPC 429, skipped batches, null transactions and token lookup errors are explicit", async (t) => {
  rpc(t, { partial: true, tokenFail: true });
  const r = await scanWalletLive({ ...input, maxTransactions: 6 });
  // Only the two unavailable details are missing; later ones are not skipped.
  assert.equal(r.coverage.transactionsFailedToFetch, 2);
  assert.equal(r.transactions.length, 4);
  assert.equal(r.coverage.nextBeforeSignature, "sig5");
  assert.match(r.coverage.warnings.join(" "), /429/);
  assert.match(r.coverage.warnings.join(" "), /Token-2022 lookup failed/);
  assert.equal(r.holdings.length, 1);
});
test("unavailable history still shows wallet balances; an older-page failure preserves the cursor", async (t) => {
  rpc(t, { historyFail: true });
  const r = await scanWalletLive(input);
  assert.equal(r.holdings.length, 2);
  assert.match(r.coverage.warnings.join(" "), /history unavailable/);
  await assert.rejects(
    scanWalletLive({ ...input, beforeSignature: "sig1" }),
    /older signatures/,
  );
});
test("both connection paths request only a public key", async () => {
  const calls = [];
  const provider = new Proxy(
    { connect: async () => ({ publicKey: address, accounts: [{ address }] }) },
    {
      get(o, k) {
        calls.push(k);
        return o[k];
      },
    },
  );
  assert.equal(await readPublicKey(provider), address);
  assert.equal(
    await readStandardKey({ features: { "standard:connect": provider } }),
    address,
  );
  assert.deepEqual(calls, ["connect", "connect"]);
});
test("full report warnings allow cancel, redacted download or unchanged full download", async (t) => {
  rpc(t);
  const report = await scanWalletLive(input);
  globalThis.scanFixture = { report };
  const files = [], blobs = [];
  t.mock.method(URL, "createObjectURL", (blob) => {
    blobs.push(blob);
    return `blob:test-${blobs.length}`;
  });
  t.mock.method(window.HTMLAnchorElement.prototype, "click", function () {
    files.push(this.download);
  });
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  t.after(() => { root.unmount(); host.remove(); });
  flushSync(() => root.render(createElement(Router, { hook: () => ["/", () => {}] }, createElement(Shell))));
  for (const [format, label, original] of [["json", "JSON", exportJson], ["md", "Markdown", exportMarkdown]]) {
    const trigger = host.querySelector(`[data-testid="button-export-${format}"]`);
    const choose = (action) => {
      const before = [files.length, blobs.length];
      flushSync(() => trigger.click());
      const dialog = document.querySelector('[role="alertdialog"]');
      assert.ok(dialog.textContent.includes(`Full ${label}`));
      assert.match(dialog.textContent, /wallet address.*RPC endpoint.*program IDs/);
      if (format === "json") assert.match(dialog.textContent, /transaction signatures/);
      assert.deepEqual([files.length, blobs.length], before);
      const button = [...dialog.querySelectorAll("button")].find(b => b.textContent === action);
      flushSync(() => button.click());
      assert.equal(document.querySelector('[role="alertdialog"]'), null);
    };
    files.length = blobs.length = 0;
    choose("Cancel");
    assert.deepEqual([files.length, blobs.length], [0, 0]);
    choose("Download redacted summary (.md)");
    assert.deepEqual(files, ["qubnet-summary.md"]);
    assert.equal(blobs.length, 1);
    assert.ok(!(await blobs[0].text()).includes(address));
    choose(`Download full ${label}`);
    assert.deepEqual([files.length, blobs.length], [2, 2]);
    original(report);
    assert.equal(files[1], files[2]);
    assert.equal(blobs[1].type, blobs[2].type);
    assert.equal(await blobs[1].text(), await blobs[2].text());
    assert.ok((await blobs[1].text()).includes(address));
  }
});

test("report renders with coverage, public-only controls, mint flags, standards and client exports", async (t) => {
  rpc(t);
  const r = await scanWalletLive(input);
  globalThis.scanFixture = { report: r, lastRequest: input };
  const render = (Page) =>
    renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: new QueryClient() },
        createElement(Router, { ssrPath: "/" }, createElement(Page)),
      ),
    );
  const html = render(Overview);
  assert.match(render(Shell), /Redacted summary \(\.md\)/);
  assert.match(html, /Connect wallet/);
  assert.equal(html.match(/type="file"/g)?.length, 2);
  assert.match(html, />Scan</);
  assert.match(html, /Scan coverage/i);
  assert.match(html, /Security findings/);
  assert.match(html, /sig0/);
  assert.match(render(Accounts), /permanentDelegate/);
  const blobs = [];
  t.mock.method(URL, "createObjectURL", (b) => {
    blobs.push(b);
    return "blob:test";
  });
  t.mock.method(window.HTMLAnchorElement.prototype, "click", () => {});
  exportJson(r);
  exportMarkdown(r);
  assert.deepEqual(JSON.parse(await blobs[0].text()), r);
  const md = await blobs[1].text();
  for (const re of [
    /21 seconds.*secp256k1 recovery only/,
    /hypothetical fast-clock fault-tolerant/,
    /cofactor-8/,
    /no Ed25519-specific recovery time/,
    /PDAs.*no private key/,
    /ML-KEM.*not signing/,
    /FIPS 204/,
    /FIPS 205/,
    /7,856 B.*4,096 B/,
    /800-208/,
    /no leaf reuse/,
    /not production-ready/,
  ])
    assert.match(md, re);
});

test("summary download allows only aggregate metrics and fixed guidance", async (t) => {
  rpc(t);
  const r = await scanWalletLive(input);
  let blob, filename;
  t.mock.method(URL, "createObjectURL", (value) => {
    blob = value;
    return "blob:summary";
  });
  t.mock.method(window.HTMLAnchorElement.prototype, "click", function () { filename = this.download; });
  exportSummaryMarkdown(r);
  const md = await blob.text();
  assert.ok(md.includes(`Overall risk: **${r.summary.overallRiskLevel}**`));
  assert.ok(md.includes(`Findings: ${r.summary.totalFindings} (critical ${r.summary.findingsBySeverity.critical}`));
  assert.ok(md.includes(`Transactions fetched: ${r.coverage.transactionsFetched}`));
  for (const text of ["FIPS 204", "FIPS 205", "SP 800-208", "FIPS 203", "not signing", "not certification"])
    assert.ok(md.includes(text));

  // Change every string, including nested findings, standards, labels and warnings.
  const marked = JSON.parse(JSON.stringify(r, (_, v) => typeof v === "string" ? "SENTINEL" : v));
  marked.summary.overallRiskLevel = r.summary.overallRiskLevel;
  marked.wallet.address = id(88);
  marked.wallet.solBalance = 1234.56789;
  marked.scannedAt = "2099-12-31T12:34:56Z";
  marked.rpcEndpoint = "https://rpc.sentinel.invalid/private";
  marked.transactions[0].signature = "SENTINEL_SIGNATURE";
  marked.coverage.oldestBlockTime = 1987654321;
  marked.coverage.warnings = ["SENTINEL_WARNING"];
  marked.summary.extra = "SENTINEL_EXTRA";
  exportSummaryMarkdown(marked);
  assert.equal(filename, "qubnet-summary.md");
  assert.equal(blob.type, "text/markdown");
  assert.equal(await blob.text(), md);

  marked.summary.overallRiskLevel = "SENTINEL_RISK";
  marked.summary.totalFindings = "SENTINEL_COUNT";
  exportSummaryMarkdown(marked);
  assert.doesNotMatch(await blob.text(), /SENTINEL/);
});

const local = r => readReport(new File([JSON.stringify(r)], 'report.json'));
test("same-host custom reports check saved chain identity offline", async t => {
  const opts = { genesisHash: id(40) };
  const calls = rpc(t, opts);
  const scan = path => scanWalletLive({
    ...input, network: "custom", rpcUrl: `https://rpc.example/${path}?key=fixture-query-marker`,
  });
  const first = await scan("chain-one");
  opts.genesisHash = id(41);
  const second = await scan("chain-two");
  assert.equal(first.rpcEndpoint, second.rpcEndpoint);
  assert.doesNotMatch(JSON.stringify(first), /chain-one|fixture-query-marker/);
  assert.deepEqual(calls.filter(c => c.method === "getGenesisHash").map(c => c.params), [[], []]);
  assert.throws(() => mergeScan(first, second), /target changed/);
  const requests = fetch.mock.callCount();
  const before = await local(first), after = await local(second);
  assert.equal(before.genesisHash, id(40));
  assert.equal(after.genesisHash, id(41));
  assert.match(renderToStaticMarkup(createElement(ComparisonResult, { before, after })), /different chains/);
  const legacy = await local({ ...first, genesisHash: undefined });
  const warns = (a, b) => compareReports(a, b).notices.some(n => n.includes("RPC host"));
  assert.equal(warns(before, before), false);
  assert.ok(warns(legacy, legacy) && warns(legacy, after) && warns(before, legacy));
  await assert.rejects(local({ ...first, genesisHash: "2".repeat(32) }), /Invalid/);
  assert.equal(fetch.mock.callCount(), requests);
});
test("unavailable or malformed genesis results leave a usable report with a warning", async t => {
  const opts = { genesisHash: "not a hash" };
  rpc(t, opts);
  for (const genesisFail of [false, true]) {
    opts.genesisFail = genesisFail;
    const report = await local(await scanWalletLive(input));
    assert.equal(report.genesisHash, undefined);
    assert.ok(report.coverage.warnings.some(w => w.includes("Genesis hash unavailable")));
  }
});
test('local files and rendered comparison make no network requests', async t => {
  const calls = rpc(t);
  const report = await scanWalletLive(input);
  calls.length = 0;
  const initialRequests=fetch.mock.callCount();
  const attempts = [];
  for (const name of ['XMLHttpRequest','WebSocket','EventSource']) {
    const old = globalThis[name];
    globalThis[name] = function(){ attempts.push(name); throw Error('offline'); };
    t.after(()=>{globalThis[name]=old;});
  }
  const previous = navigator.sendBeacon;
  navigator.sendBeacon = () => attempts.push('beacon');
  t.after(()=>{navigator.sendBeacon=previous;});
  const before = await local(report);
  Object.assign(report.holdings[0], {amountRaw:'9007199254740993',delegate:id(17),delegatedAmountRaw:'5',closeAuthority:null,state:'frozen'});
  report.wallet.lamports=2;
  report.holdings.reverse();
  const after = await local(report);
  const render = () => renderToStaticMarkup(createElement(ComparisonResult,{before,after}));
  const html = render();
  for (const label of ['SOL balance','90071992547409.93','Delegate','Delegated amount','Close authority','Account state','partial history','6 confirmed differences']) assert.ok(html.includes(label),label);
  assert.match(html, /Showing 6 of 6 differences/);
  const { groups } = compareReports(before,after);
  assert.deepEqual(groups.Permissions.map(c=>c.field), ['Delegate','Delegated amount (raw)','Close authority','Account state']);
  assert.deepEqual(groups.Balances.map(c=>c.field), ['SOL balance','Token balance']);
  assert.deepEqual(groups.Uncertain, []);
  assert.deepEqual(compareReports(before,before).changes,[]);
  after.network='testnet';
  assert.match(render(),/Networks differ/);
  after.wallet.address=id(21);
  assert.match(render(),/Wallet addresses differ/);
  await assert.rejects(readReport(new File(['{'], 'bad.json')), /Cannot read/);
  await assert.rejects(local({...report,holdings:[]}),/Invalid/);
  await assert.rejects(local({...report,coverage:{}}),/Invalid/);
  assert.deepEqual(calls,[]);
  assert.deepEqual(attempts,[]);
  assert.equal(fetch.mock.callCount(),initialRequests);
});

test('partial token, program and multisig coverage does not confirm revocation',async t=>{
  rpc(t);
  const report=await scanWalletLive(input);
  report.squads={address,threshold:1,timeLock:0,controlled:false,partial:false,members:[{address:id(10),permissions:7}]};
  const a=await local(report),b=structuredClone(a);
  b.holdings.shift();
  b.programs=[];
  b.squads.members[0].permissions=1;
  b.squads.partial=true;
  b.coverage.warnings=['SPL Token lookup failed: HTTP 429'];
  const {changes:rows, groups, notices}=compareReports(a,b);
  assert.deepEqual(groups.Uncertain,groups.All);
  assert.equal(groups.All.length,groups.Permissions.length+groups.Balances.length);
  assert.ok(groups.Permissions.some(c=>c.field==='Member permissions'));
  assert.ok(groups.Permissions.some(c=>c.field==='Program upgrade authority'));
  assert.ok(groups.Balances.some(c=>c.field==='Token account'));
  assert.ok(notices.some(n=>n.includes('HTTP 429')));
  assert.ok(rows.length>=3 && rows.every(c=>c.uncertain));
  assert.ok(compareReports(b,a).changes.every(c=>c.uncertain));
  b.coverage.warnings=[];
  b.squads.partial=false;
  const confirmed=compareReports(a,b).changes.filter(c=>!c.uncertain);
  assert.ok(confirmed.some(c=>c.field==='Holding removed'));
  assert.ok(confirmed.some(c=>c.field==='Member permissions' && c.after==='Propose'));
  a.network=b.network='custom';
  b.rpcEndpoint='custom (https://other.example)';
  assert.throws(()=>compareReports(a,b),/Networks differ/);
});

test("Mainnet Observatory combines finalized RPC metrics and weighted performance samples", async (t) => {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    requests.push({ method, params });
    const values = {
      getSlot: 483355985,
      getBlockHeight: 461357698,
      getEpochInfo: { epoch: 1118, slotIndex: 64000, slotsInEpoch: 200000 },
      getRecentPerformanceSamples: [
        { slot: 483355980, numTransactions: 800, numSlots: 20, samplePeriodSecs: 10 },
        { slot: 483355985, numTransactions: 1200, numSlots: 21, samplePeriodSecs: 20 },
      ],
    };
    return Response.json({ result: values[method] });
  });
  const data = GetMainnetObservatoryResponse.parse(await readMainnetObservatory());
  assert.equal(data.network, "mainnet-beta");
  assert.equal(data.slot.value, 483355985);
  assert.equal(data.blockHeight.value, 461357698);
  assert.equal(data.epoch.progressPercent, 32);
  assert.equal(data.epoch.slotsRemaining, 136000);
  assert.equal(data.throughput.totalTransactions, 2000);
  assert.equal(data.throughput.measuredSeconds, 30);
  assert.equal(data.throughput.transactionsPerSecond, 2000 / 30);
  assert.equal(data.throughput.sampleCount, 2);
  assert.ok(
    [data.slot, data.blockHeight, data.epoch, data.throughput].every(
      (metric) => metric.observedAt && metric.source && !metric.error,
    ),
  );
  assert.deepEqual(
    requests.map((r) => r.method).sort(),
    ["getBlockHeight", "getEpochInfo", "getRecentPerformanceSamples", "getSlot"],
  );
  assert.ok(
    requests
      .filter((r) =>
        ["getBlockHeight", "getSlot", "getEpochInfo"].includes(r.method),
      )
      .every((r) => r.params[0].commitment === "finalized"),
  );
  assert.deepEqual(
    requests.find((r) => r.method === "getRecentPerformanceSamples").params,
    [12],
  );
});

test("Mainnet Observatory preserves metrics when an RPC method is rate-limited", async (t) => {
  const requests = [];
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    requests.push(method);
    if (method === "getSlot") return new Response("", { status: 429 });
    const values = {
      getBlockHeight: 44,
      getEpochInfo: { epoch: 8, slotIndex: 9, slotsInEpoch: 10 },
      getRecentPerformanceSamples: [
        { slot: 20, numTransactions: 100, numSlots: 3, samplePeriodSecs: 10 },
        { slot: 21, numTransactions: -1, numSlots: 4, samplePeriodSecs: 10 },
      ],
    };
    return Response.json({ result: values[method] });
  });
  const data = GetMainnetObservatoryResponse.parse(await readMainnetObservatory());
  assert.equal(data.slot.value, null);
  assert.match(data.slot.error, /rate limit/i);
  assert.equal(data.blockHeight.value, 44);
  assert.equal(data.epoch.progressPercent, 90);
  assert.equal(data.throughput.totalTransactions, 100);
  assert.equal(data.throughput.sampleCount, 1);
  assert.ok(data.warnings.some((w) => /Finalized slot.*rate limit/i.test(w)));
  assert.ok(data.warnings.some((w) => /invalid and excluded/i.test(w)));
  // Only the rate-limited method is retried.
  assert.equal(new Set(requests).size, 4);
  assert.equal(requests.filter((m) => m === "getSlot").length, 5);
  assert.equal(requests.length, 8);
});

test("Mainnet Observatory marks every RPC metric unavailable instead of inventing zero values", async (t) => {
  t.mock.method(globalThis, "fetch", async () => new Response("", { status: 503 }));
  const data = GetMainnetObservatoryResponse.parse(await readMainnetObservatory());
  assert.equal(data.slot.value, null);
  assert.equal(data.blockHeight.value, null);
  assert.equal(data.epoch.epoch, null);
  assert.equal(data.epoch.progressPercent, null);
  assert.equal(data.throughput.transactionsPerSecond, null);
  assert.equal(data.warnings.length, 4);
  assert.equal(data.slot.error, "Mainnet RPC request unavailable. Retry shortly.");
});

test("Observatory UI labels sources, freshness, throughput windows, and verification boundaries", async (t) => {
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method } = JSON.parse(init.body);
    const values = {
      getSlot: 483355985,
      getBlockHeight: 461357698,
      getEpochInfo: { epoch: 1118, slotIndex: 64000, slotsInEpoch: 200000 },
      getRecentPerformanceSamples: [
        { slot: 483355980, numTransactions: 800, numSlots: 20, samplePeriodSecs: 10 },
      ],
    };
    return Response.json({ result: values[method] });
  });
  const observation = await readMainnetObservatory();
  const render = (data) => {
    const queryClient = new QueryClient();
    queryClient.setQueryData(getGetMainnetObservatoryQueryKey(), data);
    const html = renderToStaticMarkup(createElement(
      QueryClientProvider,
      { client: queryClient },
      createElement(Router, { ssrPath: "/observatory" }, createElement(Observatory)),
    ));
    queryClient.clear();
    return html;
  };
  const html = render(observation);
  for (const text of [
    "Mainnet observatory",
    "Finalized slot",
    "getSlot",
    "api.mainnet-beta.solana.com",
    "Throughput sample windows",
    "80 TPS",
    "An observed slot is not independent block verification",
    "research projections, not observed chain metrics",
    "does not establish that Solana verified the ML-DSA signature on-chain",
  ]) assert.ok(html.includes(text), text);
  assert.match(html, /status-metric-slot-live/);

  const stale = structuredClone(observation);
  stale.slot.observedAt = new Date(Date.now() - 120_000).toISOString();
  const staleHtml = render(stale);
  assert.match(staleHtml, /status-metric-slot-stale/);
  assert.match(staleHtml, /Stale/);

  const partial = structuredClone(observation);
  partial.slot.value = null;
  partial.slot.error = "Mainnet RPC rate limit reached. Retry shortly.";
  partial.warnings.push("Finalized slot: Mainnet RPC rate limit reached. Retry shortly.");
  const partialHtml = render(partial);
  assert.match(partialHtml, /status-metric-slot-error/);
  assert.match(partialHtml, /RPC warnings/);
  assert.match(partialHtml, /rate limit reached/);
});

test("temporary RPC failures are retried until the scan is complete", async (t) => {
  rpc(t);
  const answer = globalThis.fetch;
  const seen = new Set();
  t.mock.method(globalThis, "fetch", async (url, init) => {
    if (!seen.has(init.body)) {
      seen.add(init.body);
      return new Response("", { status: seen.size % 2 ? 429 : 503 });
    }
    return answer(url, init);
  });
  const r = await scanWalletLive({ ...input, maxTransactions: 6 });
  assert.equal(r.coverage.transactionsFetched, 6);
  assert.equal(r.coverage.transactionsFailedToFetch, 0);
  assert.equal(r.holdings.length, 2);
});

test("a dedicated RPC key never reaches the report or error messages", async (t) => {
  process.env.SOLANA_RPC_URL = "https://rpc.example/path-marker?api-key=key-marker";
  t.after(() => delete process.env.SOLANA_RPC_URL);
  const calls = rpc(t);
  const r = await scanWalletLive({ ...input, network: "mainnet-beta" });
  assert.ok(calls.every((c) => c.url === process.env.SOLANA_RPC_URL));
  assert.equal(r.rpcEndpoint, "mainnet-beta (https://rpc.example)");
  assert.doesNotMatch(JSON.stringify(r), /key-marker|path-marker/);
  t.mock.method(globalThis, "fetch", async (url) => {
    throw new TypeError("Failed to reach " + url);
  });
  await assert.rejects(
    scanWalletLive({ ...input, network: "mainnet-beta" }),
    (err) => !/marker/.test(err.message),
  );
});

test("the score states how much history it covers", async (t) => {
  rpc(t, { partial: true });
  const report = await scanWalletLive({ ...input, maxTransactions: 6 });
  globalThis.scanFixture = { report };
  const html = renderToStaticMarkup(createElement(QueryClientProvider, { client: new QueryClient() },
    createElement(Router, { ssrPath: "/" }, createElement(Overview))));
  assert.match(html, /Based on 4 of 6 transactions · older history not scanned/);
});

test("repeated token warnings are grouped without losing accounts", () => {
  const warning = (n) => ({ id: `token2022-ext-${n}`, scope: "token", severity: "medium", title: "Sensitive extension: transferHook",
    description: "d", affectedAddress: id(n), affectedLabel: "Mint", evidence: `account ${n}`, standardRef: null, recommendation: "r" });
  const other = { ...warning(99), id: "wallet", scope: "wallet" };
  const out = groupTokenFindings([...Array.from({ length: 46 }, (_, i) => warning(i + 1)), other]);
  assert.equal(out.length, 2);
  assert.match(out[0].title, /\(46 token accounts\)/);
  assert.equal(out[0].affectedAddresses.length, 46);
  assert.equal(out[0].evidence.split("\n").length, 46);
  assert.equal(out[1], other);
});

test("empty and Pump.fun tokens are hidden unless an account permission needs attention", () => {
  const h = { amountRaw: "0", mint: id(7), state: "initialized", delegate: null, closeAuthority: null, riskFlags: [] };
  assert.equal(holdingNoise(h, address).hidden, true);
  assert.equal(holdingNoise({ ...h, amountRaw: "5", mint: "abcpump" }, address).hidden, true);
  assert.equal(holdingNoise({ ...h, amountRaw: "5" }, address).hidden, false);
  assert.equal(holdingNoise({ ...h, delegate: id(9) }, address).hidden, false);
  assert.equal(holdingNoise({ ...h, closeAuthority: id(9) }, address).hidden, false);
});

test("the score breakdown adds up and the label rule is explained", async (t) => {
  rpc(t);
  const report = await scanWalletLive(input);
  const lost = report.summary.scoreBreakdown.reduce((n, row) => n + row.pointsEach * row.count, 0);
  assert.equal(report.summary.pqcReadinessScore, Math.max(10, 100 - lost));
  globalThis.scanFixture = { report };
  const html = renderToStaticMarkup(createElement(QueryClientProvider, { client: new QueryClient() },
    createElement(Router, { ssrPath: "/" }, createElement(Overview))));
  assert.match(html, /is the most severe finding, not an average/);
  assert.match(html, /How are these calculated/);
  assert.match(html, /Upgradeable program controlled by a single key/);
});

test("the About page publishes the same weights the server applies", () => {
  const server = readFileSync("../api-server/src/lib/solana-scanner.ts", "utf8");
  const used = [...server.matchAll(/deduct\("([^"]+)", (\d+)\)/g)].map((m) => `${m[1]}:${m[2]}`).sort();
  assert.deepEqual(SCORE_WEIGHTS.map(([label, points]) => `${label}:${points}`).sort(), used);
  const html = renderToStaticMarkup(createElement(About));
  assert.match(html, /max\(10, 100 − sum of deductions\)/);
  assert.match(html, /not affiliated with or endorsed by IBM or Solana/);
});

test("stake and nonce authorities are listed, and a refused search is never shown as none", async (t) => {
  rpc(t, { controlled: true });
  const found = await scanWalletLive(input);
  assert.equal(found.controlledAccounts.stake[0].isWithdrawer, true);
  assert.equal(found.controlledAccounts.nonceTotal, 1);
  assert.ok(found.findings.some((f) => f.id === "wallet-stake-authority"));
  assert.ok(found.findings.some((f) => f.id === "wallet-nonce-authority"));
  t.mock.restoreAll();
  rpc(t, { nonceRefused: -32010 });
  const refused = await scanWalletLive(input);
  assert.equal(refused.controlledAccounts.nonceChecked, false);
  assert.ok(refused.coverage.warnings.some((w) => w.startsWith("Durable-nonce authorities not checked")));
});

test("only the provider's refusal sends a nonce search to the public endpoint", async (t) => {
  process.env.SOLANA_RPC_URL = "https://rpc.example/key";
  t.after(() => delete process.env.SOLANA_RPC_URL);
  const calls = rpc(t, { nonceRefused: -32600 });
  const r = await scanWalletLive({ ...input, network: "mainnet-beta" });
  assert.equal(r.controlledAccounts.nonceChecked, true);
  const other = calls.filter((c) => c.url !== process.env.SOLANA_RPC_URL);
  assert.deepEqual(other.map((c) => [c.method, c.params[0]]), [["getProgramAccounts", system]]);
});

test("BN254 syscalls are found by symbol and by SBPF v3 hash", () => {
  const elf = Buffer.alloc(128);
  assert.deepEqual(findBn254Syscalls(elf), []);
  elf.write("sol_alt_bn128_group_op", 64);
  assert.deepEqual(findBn254Syscalls(elf), ["sol_alt_bn128_group_op"]);
  const v3 = Buffer.alloc(128);
  v3.writeUInt32LE(3, 48);
  v3[64] = 0x85;
  v3.writeUInt32LE(0xae0c318b, 68); // murmur3("sol_alt_bn128_group_op")
  assert.deepEqual(findBn254Syscalls(v3), ["sol_alt_bn128_group_op"]);
});

test("program map decodes IDL layouts and reports what it could not read", () => {
  const idl = { types: [{ name: "Cfg", type: { kind: "struct", fields: [{ name: "admin", type: "pubkey" }] } }] };
  const data = Buffer.concat([Buffer.from([1, 0, 0, 0]), Buffer.from("x"), Buffer.from([1]), Buffer.from(decodeBase58(address))]);
  const fields = [{ name: "label", type: "string" }, { name: "config", type: { option: { defined: { name: "Cfg" } } } }];
  assert.deepEqual(decodeFields(idl, fields, data, 0), { hits: [{ path: "config.admin", address }], complete: true });
  const cut = decodeFields(idl, fields, data.subarray(0, 20), 0);
  assert.deepEqual(cut, { hits: [], complete: false });
  const signers = fixedSigners({ instructions: [{ name: "drain", accounts: [{ accounts: [{ address, signer: true }] }, { address: id(4) }] }] });
  assert.deepEqual([...signers], [[address, ["drain"]]]);
});

import test from "node:test";
import { readFileSync } from "node:fs";
import { isKeyAddress, roleItems } from "../src/lib/ed25519-dependency";
import assert from "node:assert/strict";
import { createElement } from "react";
import { createRoot } from "react-dom/client";
import { flushSync } from "react-dom";
import { readAuthorities } from "../../api-server/src/lib/authorities";
import { canApprove, compare, parseBaseline, toBaseline, WATCH_KEY } from "../src/lib/watch";
import { WatchProvider, useWatch } from "../src/context/watch-context";
import {
  encodeBase58, decodeBase58,
  BPF_UPGRADEABLE_LOADER_ID as loader, TOKEN_2022_PROGRAM_ID as t22,
} from "../../api-server/src/lib/ed25519";

const id = (n) => encodeBase58(new Uint8Array(32).fill(n));
const [program, programData, mint] = [id(21), id(22), id(23)];
const header = (authority, slot) => {
  const b = Buffer.alloc(45);
  b.writeUInt32LE(3, 0);
  b.writeBigUInt64LE(BigInt(slot), 4);
  if (authority) { b[12] = 1; b.set(decodeBase58(authority), 13); }
  return b.toString("base64");
};
function chain(t, state) {
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    const { method, params } = JSON.parse(init.body);
    if (method === "getGenesisHash") return Response.json({ result: id(42) });
    const [keys, options] = params;
    const value = keys.map((key) => {
      if (key === program) return { owner: loader, executable: true, data: { parsed: { type: "program", info: { programData } } } };
      if (key === programData) {
        assert.deepEqual(options.dataSlice, { offset: 0, length: 45 });
        return state.noProgramData ? null : { owner: loader, executable: false, data: [header(state.upgrade, state.slot), "base64"] };
      }
      if (key === mint) return { owner: t22, executable: false, data: { parsed: { type: "mint", info: {
        mintAuthority: state.mintAuthority, freezeAuthority: null,
        extensions: [{ extension: "permanentDelegate", state: { delegate: state.delegate } }],
      } } } };
      return null;
    });
    return Response.json({ result: { context: { slot: 100 }, value } });
  });
}
const before = { upgrade: id(31), slot: 7, mintAuthority: id(32), delegate: id(33) };
const read = (addresses = [program, mint]) => readAuthorities({ network: "devnet", addresses });

test("authority watch reports changed, removed and new control", async (t) => {
  const state = { ...before };
  chain(t, state);
  const base = toBaseline(await read());
  assert.deepEqual(compare(base, await read()), []);
  Object.assign(state, { upgrade: null, slot: 9, delegate: id(34), mintAuthority: null });
  assert.deepEqual(compare(base, await read()).map((c) => c.role).sort(), [
    "code last deployed at slot", "mint authority", "permanentDelegate: delegate", "upgrade authority",
  ]);
  assert.throws(() => compare({ ...base, genesisHash: id(1) }, { ...base }), /different Solana network/);
  assert.throws(() => parseBaseline('{"version":1,"entries":[]}'), /baseline/);
});

test("authority watch never treats missing data as unchanged", async (t) => {
  const state = { ...before };
  chain(t, state);
  const gone = await read([id(50)]);
  assert.equal(gone.entries[0].kind, "missing");
  assert.equal(canApprove(gone), false);
  state.noProgramData = true;
  await assert.rejects(read(), /Incomplete/);
});

test("authority watch raises an alert, and keeps it when a later check fails", async (t) => {
  globalThis.localStorage = window.localStorage;
  const entry = { address: mint, kind: "mint", roles: { "mint authority": id(32) } };
  const snapshot = { network: "devnet", genesisHash: id(42), slot: 2, observedAt: new Date().toISOString(), entries: [{ ...entry, roles: { "mint authority": id(35) } }] };
  localStorage.setItem(WATCH_KEY, JSON.stringify({ version: 1, network: "devnet", genesisHash: id(42), approvedAt: snapshot.observedAt, slot: 1, entries: [entry] }));
  let fail = false;
  t.mock.method(globalThis, "fetch", async () => fail
    ? new Response('{"error":"Unable to read authorities from RPC."}', { status: 502, headers: { "content-type": "application/json" } })
    : Response.json(snapshot));
  let watch;
  const Probe = () => { watch = useWatch(); return null; };
  const root = createRoot(document.createElement("div"));
  t.after(() => { root.unmount(); localStorage.clear(); });
  const settle = () => new Promise((done) => setTimeout(done, 20));
  flushSync(() => root.render(createElement(WatchProvider, null, createElement(Probe))));
  await settle();
  assert.equal(watch.changes.length, 1);
  fail = true;
  await watch.check();
  await settle();
  assert.equal(watch.changes.length, 1);
  assert.match(watch.error, /Unable to read/);
});

test("checklist marks key-held roles and multisig members as depending on Ed25519", () => {
  const key = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const items = roleItems({ kind: "squads", roles: { "approval threshold": "1", "config authority": "none", [`member ${key}`]: "vote" } });
  assert.deepEqual(items, [{ group: "Multisigs", label: "Multisig member", address: key, ed25519: isKeyAddress(key) }]);
  assert.equal(isKeyAddress("not an address"), null);
  assert.equal(roleItems({ kind: "mint", roles: { "transferHook: programId": key, "freeze authority": "none" } }).length, 0);
});

test("the published API description matches the source and lists every route", () => {
  const published = JSON.parse(readFileSync("public/openapi.json", "utf8"));
  const source = readFileSync("../../lib/api-spec/openapi.yaml", "utf8");
  assert.deepEqual(
    Object.keys(published.paths).sort(),
    [...source.matchAll(/^  (\/\S+):$/gm)].map((m) => m[1]).sort(),
  );
  const routes = ["health", "mainnet", "scan"].flatMap((f) =>
    [...readFileSync(`../api-server/src/routes/${f}.ts`, "utf8").matchAll(/router\.(?:get|post)\(["']([^"']+)/g)].map((m) => m[1]));
  assert.deepEqual(Object.keys(published.paths).sort(), routes.sort());
});

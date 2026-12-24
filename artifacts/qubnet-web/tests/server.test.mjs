// node --test tests/server.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { APP_ROUTES, createStaticServer } from "../server.mjs";

test("app routes return 200, unknown paths 404, and every response has security headers", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "qubnet-"));
  mkdirSync(join(root, "assets"));
  writeFileSync(join(root, "index.html"), "<div id=root></div>");
  writeFileSync(join(root, "assets/app.js"), "1");
  const server = createStaticServer(root).listen(0);
  t.after(() => { server.close(); rmSync(root, { recursive: true }); });
  const get = (path, init) => fetch(`http://127.0.0.1:${server.address().port}${path}`, init);
  const expected = [...APP_ROUTES.map((p) => [p, 200]), ["/signing/?x=1", 200], ["/assets/app.js", 200],
    ["/nope", 404], ["/assets/missing.js", 404], ["/..%2f..%2fetc/passwd", 404]];
  for (const [path, status] of expected) {
    const res = await get(path);
    assert.equal(res.status, status, path);
    assert.match(res.headers.get("content-security-policy"), /frame-ancestors 'none'/);
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res.headers.get("x-powered-by"), null);
  }
  assert.equal((await get("/", { method: "POST" })).status, 405);
});

test("server routes match the app, and pages allow zooming", () => {
  const app = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
  assert.deepEqual([...app.matchAll(/<Route path="([^"]+)"/g)].map((m) => m[1]).sort(), [...APP_ROUTES].sort());
  for (const file of ["../index.html", "../../qubnet-overview/index.html"])
    assert.doesNotMatch(readFileSync(new URL(file, import.meta.url), "utf8"), /maximum-scale|user-scalable=no/);
});

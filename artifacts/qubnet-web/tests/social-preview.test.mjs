import { readFileSync } from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";

const indexPath = new URL("../index.html", import.meta.url);
const publicPath = new URL("../public/", import.meta.url);
const html = readFileSync(indexPath, "utf8");
const metaContent = (name) => {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = html.match(
    new RegExp(`<meta\\s+(?:name|property)="${escaped}"\\s+content="([^"]*)"\\s*\\/>`),
  );
  return match?.[1];
};

test("share metadata has real Qubnet copy and absolute social image URLs", () => {
  const description = metaContent("description");
  assert.ok(description);
  assert.ok(description.length >= 100 && description.length <= 160);
  assert.doesNotMatch(description, /built on Replit|update this description/i);
  assert.equal(metaContent("og:description"), description);
  assert.equal(metaContent("twitter:description"), description);
  assert.match(metaContent("og:title"), /Solana Ed25519 Migration Checklist/);
  assert.equal(metaContent("twitter:title"), metaContent("og:title"));
  assert.equal(metaContent("og:url"), "https://qubnetzip.replit.app/");
  assert.equal(
    metaContent("og:image"),
    "https://qubnetzip.replit.app/og.png",
  );
  assert.equal(metaContent("twitter:image"), metaContent("og:image"));
  assert.equal(metaContent("og:image:width"), "1200");
  assert.equal(metaContent("og:image:height"), "630");
  assert.equal(metaContent("twitter:card"), "summary_large_image");
});

test("social preview is a real 1200 by 630 PNG asset", () => {
  const png = readFileSync(new URL("og.png", publicPath));
  assert.deepEqual([...png.subarray(0, 8)], [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  ]);
  assert.equal(png.readUInt32BE(16), 1200);
  assert.equal(png.readUInt32BE(20), 630);
});

test("brand assets include a recognizable mark and wordmark", () => {
  const favicon = readFileSync(new URL("favicon.svg", publicPath), "utf8");
  const logo = readFileSync(new URL("logo.svg", publicPath), "utf8");
  assert.match(favicon, /<circle/);
  assert.match(favicon, /<path/);
  assert.match(logo, />QUBNET<\/text>/);
  assert.match(logo, /<circle/);
});

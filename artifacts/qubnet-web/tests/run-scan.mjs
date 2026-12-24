import { build } from "esbuild";
import { resolve } from "node:path";
const { outputFiles } = await build({
  entryPoints: ["tests/wallet-scan.test.mjs"],
  bundle: true,
  external: ["jsdom"],
  write: false,
  platform: "node",
  format: "cjs",
  jsx: "automatic",
  alias: {
    "@": resolve("src"),
    "@workspace/api-zod": resolve("../../lib/api-zod/src/index.ts"),
  },
  define: {
    "import.meta.env.BASE_URL": '"/"',
    "process.env.NODE_ENV": '"production"',
  },
  plugins: [
    {
      name: "mock-context",
      setup(b) {
        b.onResolve({ filter: /scan-context$/ }, () => ({
          namespace: "test",
          path: "scan-context",
        }));
        b.onLoad({ filter: /.*/, namespace: "test" }, () => ({
          contents: "export const useScan=()=>globalThis.scanFixture",
        }));
      },
    },
  ],
});
// Tests use mocked RPC: no dedicated endpoint, pacing or real backoff delays.
delete process.env.SOLANA_RPC_URL;
process.env.SOLANA_RPC_MAX_RPS = "0";
process.env.SOLANA_RPC_RETRY_BASE_MS = "1";
const { spawnSync } = await import("node:child_process");
const result = spawnSync(process.execPath, ["--input-type=commonjs"], {
  input: outputFiles[0].contents,
  stdio: ["pipe", "inherit", "inherit"],
});
process.exitCode = result.status ?? 1;

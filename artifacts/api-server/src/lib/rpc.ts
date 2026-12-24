// Read-only JSON-RPC with pacing and retries. Error messages never include the
// endpoint URL, because a dedicated RPC URL can carry an API key.
const PUBLIC_MAINNET = "https://api.mainnet-beta.solana.com";
const MAX_ATTEMPTS = 5;
const MAX_DELAY_MS = 5000;
// JSON-RPC codes that describe a temporary node condition.
const TRANSIENT_CODES = new Set([429, -32004, -32005, -32014, -32016, -32603]);

export function mainnetRpcUrl(): string {
  const configured = process.env.SOLANA_RPC_URL?.trim();
  if (!configured) return PUBLIC_MAINNET;
  let protocol = "";
  try {
    protocol = new URL(configured).protocol;
  } catch {
    // reported below without echoing the value
  }
  if (protocol !== "https:") throw new Error("SOLANA_RPC_URL must be a valid https URL");
  return configured;
}

const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const nextStart = new Map<string, number>();

// Space request starts per host so parallel lookups stay under provider limits.
// SOLANA_RPC_MAX_RPS=0 turns pacing off.
async function pace(url: string) {
  const host = new URL(url).host;
  const fallback = host === new URL(PUBLIC_MAINNET).host ? 4 : 8;
  const rps = Number(process.env.SOLANA_RPC_MAX_RPS ?? fallback);
  if (!(rps > 0)) return;
  const now = Date.now();
  const start = Math.max(now, nextStart.get(host) ?? 0);
  nextStart.set(host, start + 1000 / rps);
  if (start > now) await sleep(start - now);
}

class RpcError extends Error {
  constructor(message: string, readonly transient: boolean, readonly retryAfterMs = 0) {
    super(message);
  }
}

async function attempt<T>(url: string, body: string, timeoutMs: number): Promise<T> {
  await pace(url);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal: controller.signal,
    });
    if (!res.ok) {
      const retryAfter = Number(res.headers.get("retry-after")) * 1000;
      throw new RpcError(
        `RPC HTTP ${res.status}`,
        res.status === 429 || res.status >= 500,
        retryAfter > 0 ? retryAfter : 0,
      );
    }
    const json = (await res.json()) as { result?: T; error?: { code: number } };
    if (json.error)
      throw new RpcError(`RPC error ${json.error.code}`, TRANSIENT_CODES.has(json.error.code));
    return json.result as T;
  } catch (err) {
    if (err instanceof RpcError) throw err;
    throw new RpcError(controller.signal.aborted ? "RPC request timed out" : "RPC network error", true);
  } finally {
    clearTimeout(timer);
  }
}

export async function rpcCall<T>(
  rpcUrl: string,
  method: string,
  params: unknown[],
  timeoutMs = 12000,
): Promise<T> {
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
  const base = Number(process.env.SOLANA_RPC_RETRY_BASE_MS ?? 300);
  for (let n = 1; ; n++) {
    try {
      return await attempt<T>(rpcUrl, body, timeoutMs);
    } catch (err) {
      const failure = err as RpcError;
      if (!failure.transient || n >= MAX_ATTEMPTS) throw failure;
      const backoff = base * 2 ** (n - 1) * (1 + Math.random() / 2);
      await sleep(Math.min(MAX_DELAY_MS, Math.max(backoff, failure.retryAfterMs)));
    }
  }
}

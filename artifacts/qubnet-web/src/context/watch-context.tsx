import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { readAuthorities, type AuthoritySnapshot } from "@workspace/api-client-react";
import { compare, parseBaseline, WATCH_KEY, type Baseline, type Change } from "@/lib/watch";

export const RECHECK_MS = 5 * 60 * 1000;

type Watch = {
  baseline: Baseline | null;
  changes: Change[];
  checkedAt: string | null;
  checking: boolean;
  error: string | null;
  check: (rpcUrl?: string) => Promise<void>;
  save: (next: Baseline | null) => void;
};

const Ctx = createContext<Watch | null>(null);

function load(): Baseline | null {
  try {
    const text = localStorage.getItem(WATCH_KEY);
    return text ? parseBaseline(text) : null;
  } catch {
    return null;
  }
}

export function WatchProvider({ children }: { children: ReactNode }) {
  const [baseline, setBaseline] = useState(load);
  const [result, setResult] = useState<{ changes: Change[]; checkedAt: string | null }>({ changes: [], checkedAt: null });
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const current = useRef(baseline);
  const rpc = useRef<string | undefined>(undefined); // memory only, never stored
  const run = useRef(0);

  const check = useCallback(async (rpcUrl?: string) => {
    const base = current.current;
    if (!base) return;
    if (rpcUrl) rpc.current = rpcUrl;
    if (base.network === "custom" && !rpc.current) return;
    const id = ++run.current;
    setChecking(true);
    try {
      const snapshot: AuthoritySnapshot = await readAuthorities({
        network: base.network,
        rpcUrl: base.network === "custom" ? rpc.current : undefined,
        addresses: base.entries.map((e) => e.address),
      });
      if (id !== run.current) return;
      setResult({ changes: compare(base, snapshot), checkedAt: snapshot.observedAt });
      setError(null);
    } catch (e) {
      // Keep earlier alerts: a failed check is not evidence that nothing changed.
      if (id === run.current)
        setError((e as { data?: { error?: string } }).data?.error ?? (e as Error).message);
    } finally {
      if (id === run.current) setChecking(false);
    }
  }, []);

  const adopt = useCallback((next: Baseline | null) => {
    run.current++; // discard any check still in flight for the old baseline
    current.current = next;
    setBaseline(next);
    setResult({ changes: [], checkedAt: null });
    setChecking(false);
    setError(null);
  }, []);

  const save = useCallback((next: Baseline | null) => {
    try {
      if (next) localStorage.setItem(WATCH_KEY, JSON.stringify(next));
      else localStorage.removeItem(WATCH_KEY);
    } catch {
      adopt(next);
      setError("This browser blocked saving. Download the baseline to keep it.");
      return;
    }
    adopt(next);
    if (next) void check();
  }, [adopt, check]);

  useEffect(() => {
    void check();
    const timer = setInterval(() => void check(), RECHECK_MS);
    // Another tab approved or removed the baseline.
    const sync = (e: StorageEvent) => {
      if (e.key !== WATCH_KEY) return;
      adopt(load());
      void check();
    };
    window.addEventListener("storage", sync);
    return () => {
      clearInterval(timer);
      window.removeEventListener("storage", sync);
    };
  }, [adopt, check]);

  return <Ctx.Provider value={{ baseline, ...result, checking, error, check, save }}>{children}</Ctx.Provider>;
}

export const useWatch = () => useContext(Ctx);

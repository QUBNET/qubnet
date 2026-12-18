import { mergeScan } from "@/lib/merge-scan";
import {
  createContext,
  useCallback,
  useContext,
  useState,
  type ReactNode,
} from "react";
import {
  useScanWallet,
  type WalletScanRequest,
  type WalletScanResponse,
} from "@workspace/api-client-react";

type Ctx = {
  report: WalletScanResponse | undefined;
  isLoading: boolean;
  isScanning: boolean;
  error: string | null;
  lastRequest: WalletScanRequest | null;
  runScan: (req: WalletScanRequest, append?: boolean) => void;
  retry: () => void;
};

const ScanCtx = createContext<Ctx | null>(null);

function errMsg(e: unknown) {
  const d = (e as { data?: { error?: string; details?: string } })?.data;
  return d?.error
    ? `${d.error}${d.details ? ` — ${d.details}` : ""}`
    : ((e as Error)?.message ?? "Request failed");
}

export function ScanProvider({ children }: { children: ReactNode }) {
  const scan = useScanWallet();
  const [live, setLive] = useState<WalletScanResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastRequest, setLastRequest] = useState<WalletScanRequest | null>(
    null,
  );

  const runScan = useCallback(
    (req: WalletScanRequest, append = false) => {
      if (scan.isPending) return;
      if (!append) setLive(null);
      setError(null);
      setLastRequest(req);
      scan.mutate(
        { data: req },
        {
          onSuccess: (r) => {
            try {
              setLive(append && live ? mergeScan(live, r) : r);
            } catch (err) {
              setError(errMsg(err));
            }
          },
          onError: (e) => setError(errMsg(e)),
        },
      );
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [scan, live],
  );

  const retry = useCallback(() => {
    if (lastRequest) runScan(lastRequest, Boolean(lastRequest.beforeSignature));
  }, [lastRequest, runScan]);

  return (
    <ScanCtx.Provider
      value={{
        report: live ?? undefined,
        isLoading: false,
        isScanning: scan.isPending,
        error,
        lastRequest,
        runScan,
        retry,
      }}
    >
      {children}
    </ScanCtx.Provider>
  );
}

export function useScan() {
  const c = useContext(ScanCtx);
  if (!c) throw new Error("useScan outside ScanProvider");
  return c;
}

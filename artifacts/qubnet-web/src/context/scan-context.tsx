import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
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
  return d?.error ? `${d.error}${d.details ? ` — ${d.details}` : ""}` : (e as Error)?.message ?? "Request failed";
}

export function ScanProvider({ children }: { children: ReactNode }) {
  const scan = useScanWallet();
  const [live, setLive] = useState<WalletScanResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastRequest, setLastRequest] = useState<WalletScanRequest | null>(null);

  const runScan = useCallback(
    (req: WalletScanRequest, append = false) => {
      setError(null);
      setLastRequest(req);
      scan.mutate(
        { data: req },
        {
          onSuccess: (r) => {
            setLive((prev) =>
              append && prev
                ? {
                    ...r,
                    transactions: [...prev.transactions, ...r.transactions],
                    coverage: {
                      ...r.coverage,
                      signaturesScanned: prev.coverage.signaturesScanned + r.coverage.signaturesScanned,
                      transactionsFetched: prev.coverage.transactionsFetched + r.coverage.transactionsFetched,
                      transactionsFailedToFetch: prev.coverage.transactionsFailedToFetch + r.coverage.transactionsFailedToFetch,
                      newestBlockTime: prev.coverage.newestBlockTime ?? r.coverage.newestBlockTime,
                    },
                  }
                : r,
            );
          },
          onError: (e) => setError(errMsg(e)),
        },
      );
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  const retry = useCallback(() => {
    if (lastRequest) runScan(lastRequest);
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

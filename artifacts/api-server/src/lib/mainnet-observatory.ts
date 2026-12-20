import type { MainnetObservatory } from "@workspace/api-zod";
import { resolveRpcUrl, rpcCall } from "./solana-scanner";

const RPC_URL = resolveRpcUrl("mainnet-beta");
const RPC_HOST = new URL(RPC_URL).host;
const METRIC_METHODS = {
  slot: "getSlot",
  blockHeight: "getBlockHeight",
  epoch: "getEpochInfo",
  throughput: "getRecentPerformanceSamples",
} as const;

function sourceFor(method: string) {
  return `${RPC_HOST} · ${method}`;
}

function observationTime() {
  return new Date().toISOString();
}

function messageOf(error: unknown): string {
  if (!(error instanceof Error)) return "RPC request failed.";
  if (/429|rate.limit|too many requests/i.test(error.message))
    return "Mainnet RPC rate limit reached. Retry shortly.";
  return "Mainnet RPC request unavailable. Retry shortly.";
}

async function capture<T>(request: () => Promise<T>) {
  try {
    const value = await request();
    return { value, observedAt: observationTime(), error: null };
  } catch (error) {
    return { value: null, observedAt: observationTime(), error: messageOf(error) };
  }
}

type EpochRpc = {
  epoch: number;
  slotIndex: number;
  slotsInEpoch: number;
};

type PerformanceRpc = {
  slot: number;
  numTransactions: number;
  numSlots: number;
  samplePeriodSecs: number;
};

function validPerformanceSamples(value: unknown): PerformanceRpc[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (sample): sample is PerformanceRpc =>
      sample != null &&
      Number.isSafeInteger(sample.slot) &&
      Number.isSafeInteger(sample.numTransactions) &&
      sample.numTransactions >= 0 &&
      Number.isSafeInteger(sample.numSlots) &&
      sample.numSlots >= 0 &&
      Number.isSafeInteger(sample.samplePeriodSecs) &&
      sample.samplePeriodSecs > 0,
  );
}

export async function readMainnetObservatory(): Promise<MainnetObservatory> {
  const [slot, blockHeight, epoch, performance] = await Promise.all([
    capture(() =>
      rpcCall<number>(RPC_URL, METRIC_METHODS.slot, [
        { commitment: "finalized" },
      ]),
    ),
    capture(() =>
      rpcCall<number>(RPC_URL, METRIC_METHODS.blockHeight, [
        { commitment: "finalized" },
      ]),
    ),
    capture(() =>
      rpcCall<EpochRpc>(RPC_URL, METRIC_METHODS.epoch, [
        { commitment: "finalized" },
      ]),
    ),
    capture(() =>
      rpcCall<unknown>(RPC_URL, METRIC_METHODS.throughput, [12]),
    ),
  ]);

  const warnings: string[] = [];
  for (const [label, result] of [
    ["Finalized slot", slot],
    ["Block height", blockHeight],
    ["Epoch progress", epoch],
    ["Recent transaction throughput", performance],
  ] as const) {
    if (result.error) warnings.push(`${label}: ${result.error}`);
  }

  const rawSamples = performance.value;
  const samples = validPerformanceSamples(rawSamples);
  if (
    performance.value !== null &&
    (!Array.isArray(rawSamples) || samples.length !== rawSamples.length)
  ) {
    warnings.push(
      "Recent transaction throughput: some RPC samples were invalid and excluded.",
    );
  }
  if (performance.value !== null && samples.length === 0 && !performance.error) {
    warnings.push("Recent transaction throughput: no valid samples returned.");
  }

  const totalTransactions = samples.reduce(
    (total, sample) => total + sample.numTransactions,
    0,
  );
  const measuredSeconds = samples.reduce(
    (total, sample) => total + sample.samplePeriodSecs,
    0,
  );
  const epochValue = epoch.value;
  const validEpoch =
    epochValue &&
    Number.isSafeInteger(epochValue.epoch) &&
    Number.isSafeInteger(epochValue.slotIndex) &&
    Number.isSafeInteger(epochValue.slotsInEpoch) &&
    epochValue.slotsInEpoch > 0 &&
    epochValue.slotIndex >= 0;
  if (slot.value !== null && !Number.isSafeInteger(slot.value) && !slot.error) {
    warnings.push("Finalized slot: RPC returned an invalid value.");
  }
  if (
    blockHeight.value !== null &&
    !Number.isSafeInteger(blockHeight.value) &&
    !blockHeight.error
  ) {
    warnings.push("Block height: RPC returned an invalid value.");
  }
  if (!validEpoch && !epoch.error) {
    warnings.push("Epoch progress: RPC returned invalid epoch information.");
  }

  const result = {
    network: "mainnet-beta" as const,
    observedAt: observationTime(),
    slot: {
      value:
        typeof slot.value === "number" && Number.isSafeInteger(slot.value)
          ? slot.value
          : null,
      source: sourceFor(METRIC_METHODS.slot),
      observedAt: slot.observedAt,
      error:
        slot.error ??
        (typeof slot.value === "number" && Number.isSafeInteger(slot.value)
          ? null
          : "RPC returned an invalid slot value."),
    },
    blockHeight: {
      value:
        typeof blockHeight.value === "number" &&
        Number.isSafeInteger(blockHeight.value)
          ? blockHeight.value
          : null,
      source: sourceFor(METRIC_METHODS.blockHeight),
      observedAt: blockHeight.observedAt,
      error:
        blockHeight.error ??
        (typeof blockHeight.value === "number" &&
        Number.isSafeInteger(blockHeight.value)
          ? null
          : "RPC returned an invalid block height."),
    },
    epoch: {
      epoch: validEpoch ? epochValue.epoch : null,
      progressPercent: validEpoch
        ? Math.min(
            100,
            Math.max(0, (epochValue.slotIndex / epochValue.slotsInEpoch) * 100),
          )
        : null,
      slotsRemaining: validEpoch
        ? Math.max(0, epochValue.slotsInEpoch - epochValue.slotIndex)
        : null,
      source: sourceFor(METRIC_METHODS.epoch),
      observedAt: epoch.observedAt,
      error:
        epoch.error ??
        (validEpoch ? null : "RPC returned invalid epoch information."),
    },
    throughput: {
      transactionsPerSecond:
        measuredSeconds > 0 ? totalTransactions / measuredSeconds : null,
      totalTransactions: samples.length > 0 ? totalTransactions : null,
      measuredSeconds,
      sampleCount: samples.length,
      source: sourceFor(METRIC_METHODS.throughput),
      observedAt: performance.observedAt,
      error:
        performance.error ??
        (samples.length > 0 ? null : "No valid performance samples returned."),
      samples: samples.map((sample) => ({
        slot: sample.slot,
        transactions: sample.numTransactions,
        slots: sample.numSlots,
        samplePeriodSeconds: sample.samplePeriodSecs,
      })),
    },
    warnings,
  };

  return result;
}

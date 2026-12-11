import type {
  ActivityBucket,
  AddressClassifyRequest,
  ExposureClass,
  ProgramInteraction,
  RiskLevel,
  SecurityFinding,
  TokenHolding,
  TouchedAccount,
  TransactionSummary,
  WalletProfile,
  WalletScanRequest,
  WalletScanResponse,
} from "@workspace/api-zod";
import {
  BPF_UPGRADEABLE_LOADER_ID,
  decodeBase58,
  encodeBase58,
  isOnEd25519Curve,
  isValidSolanaAddress,
  KNOWN_PROGRAMS,
  SENTINEL_ADDRESSES,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
} from "./ed25519";
import { buildPqcAssessment } from "./pqc";

const NETWORK_RPC_URLS: Record<string, string> = {
  "mainnet-beta": "https://api.mainnet-beta.solana.com",
  devnet: "https://api.devnet.solana.com",
  testnet: "https://api.testnet.solana.com",
};

const RISKY_TOKEN_2022_EXTENSIONS = new Set([
  "permanentDelegate",
  "transferHook",
  "defaultAccountState",
  "mintCloseAuthority",
  "confidentialTransferMint",
  "nonTransferable",
  "transferFeeConfig",
]);

function sanitizeRpcLabel(network: string, rpcUrl: string): string {
  if (network !== "custom") {
    return `${network} (${rpcUrl})`;
  }
  try {
    const parsed = new URL(rpcUrl);
    return `custom (${parsed.protocol}//${parsed.host})`;
  } catch {
    return "custom RPC";
  }
}

export function resolveRpcUrl(network: string, customRpcUrl?: string): string {
  if (network === "custom") {
    if (!customRpcUrl) {
      throw new Error("A custom RPC URL is required when network is 'custom'");
    }
    let parsed: URL;
    try {
      parsed = new URL(customRpcUrl);
    } catch {
      throw new Error("Custom RPC URL is not a valid URL");
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("Custom RPC URL must use http:// or https://");
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === "localhost" ||
      host === "127.0.0.1" ||
      host === "::1" ||
      host === "0.0.0.0" ||
      host.startsWith("10.") ||
      host.startsWith("192.168.") ||
      host.startsWith("169.254.") ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      throw new Error("Private or loopback RPC endpoints are not permitted");
    }
    return parsed.toString();
  }
  const url = NETWORK_RPC_URLS[network];
  if (!url) {
    throw new Error(`Unsupported Solana network: ${network}`);
  }
  return url;
}

export function classifyAccountLocal(
  address: string,
  lamports: number,
  owner: string | null = null,
  executable = false,
): WalletProfile {
  if (!isValidSolanaAddress(address)) {
    return {
      address,
      onCurve: false,
      exposure: "INVALID",
      owner,
      executable,
      lamports,
      solBalance: Number((lamports / 1e9).toFixed(6)),
      note: "Not a valid 32-byte Base58 Solana address.",
    };
  }

  if (SENTINEL_ADDRESSES[address]) {
    return {
      address,
      onCurve: false,
      exposure: "SYSTEM",
      owner,
      executable,
      lamports,
      solBalance: Number((lamports / 1e9).toFixed(6)),
      note: `${SENTINEL_ADDRESSES[address]} — well-known protocol sentinel address.`,
    };
  }

  const raw = decodeBase58(address);
  const onCurve = isOnEd25519Curve(raw);
  const solBalance = Number((lamports / 1e9).toFixed(6));

  if (!onCurve) {
    return {
      address,
      onCurve: false,
      exposure: "OFF_CURVE_PDA",
      owner,
      executable,
      lamports,
      solBalance,
      note: "Off-curve PDA: no Ed25519 private key exists; controlled by owning program logic.",
    };
  }

  if (owner && owner !== SYSTEM_PROGRAM_ID) {
    const note =
      lamports > 0
        ? `On-curve Ed25519 address owned by program ${owner.slice(0, 8)}...; public key is exposed on-chain, though lamports are governed by the owning program.`
        : `On-curve Ed25519 address owned by program ${owner.slice(0, 8)}... with 0 lamports.`;
    return {
      address,
      onCurve: true,
      exposure: lamports > 0 ? "ON_CURVE_FUNDED" : "ON_CURVE_EMPTY",
      owner,
      executable,
      lamports,
      solBalance,
      note,
    };
  }

  if (lamports > 0) {
    return {
      address,
      onCurve: true,
      exposure: "ON_CURVE_FUNDED",
      owner,
      executable,
      lamports,
      solBalance,
      note: "On-curve Ed25519 wallet: public key is exposed at rest on-chain and directly authorizes SOL transfers.",
    };
  }

  return {
    address,
    onCurve: true,
    exposure: "ON_CURVE_EMPTY",
    owner,
    executable,
    lamports,
    solBalance,
    note: "On-curve Ed25519 key: public key is exposed, with 0 native SOL lamports at stake.",
  };
}

interface RpcResponse<T> {
  result?: T;
  error?: { code: number; message: string };
}

async function rpcCall<T>(
  rpcUrl: string,
  method: string,
  params: unknown[],
  timeoutMs = 12000,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method,
        params,
      }),
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`RPC HTTP ${res.status}: ${res.statusText}`);
    }
    const json = (await res.json()) as RpcResponse<T>;
    if (json.error) {
      throw new Error(`RPC error ${json.error.code}: ${json.error.message}`);
    }
    return json.result as T;
  } finally {
    clearTimeout(timer);
  }
}

export async function classifyAddressWithOptionalLive(
  req: AddressClassifyRequest,
): Promise<WalletProfile> {
  const trimmed = req.address.trim();
  if (!isValidSolanaAddress(trimmed)) {
    return classifyAccountLocal(trimmed, 0, null, false);
  }
  if (!req.fetchLive) {
    return classifyAccountLocal(trimmed, 0, null, false);
  }
  const network = req.network ?? "mainnet-beta";
  const rpcUrl = resolveRpcUrl(network, req.rpcUrl);
  const info = await rpcCall<{
    value: {
      lamports: number;
      owner: string;
      executable: boolean;
    } | null;
  }>(rpcUrl, "getAccountInfo", [trimmed, { encoding: "base64" }]);

  if (!info?.value) {
    return classifyAccountLocal(trimmed, 0, null, false);
  }
  return classifyAccountLocal(
    trimmed,
    info.value.lamports,
    info.value.owner,
    Boolean(info.value.executable),
  );
}

interface ParsedTokenAccountEntry {
  pubkey: string;
  account: {
    data?: {
      parsed?: {
        info?: {
          mint?: string;
          state?: string;
          delegate?: string;
          delegatedAmount?: { amount?: string };
          closeAuthority?: string;
          tokenAmount?: {
            amount?: string;
            decimals?: number;
            uiAmount?: number | null;
          };
          extensions?: Array<{ extension?: string }>;
        };
      };
    };
  };
}

function parseTokenAccounts(
  entries: ParsedTokenAccountEntry[],
  tokenProgram: "spl-token" | "token-2022",
  tokenProgramId: string,
): TokenHolding[] {
  const holdings: TokenHolding[] = [];
  for (const item of entries) {
    const info = item.account?.data?.parsed?.info;
    if (!info || !info.mint) continue;
    const extensions = (info.extensions ?? [])
      .map((e) => e.extension)
      .filter((e): e is string => Boolean(e));

    const riskFlags: string[] = [];
    if (info.delegate) {
      riskFlags.push("Active token delegate approval");
    }
    if (info.closeAuthority) {
      riskFlags.push("Explicit closeAuthority set");
    }
    if (info.state === "frozen") {
      riskFlags.push("Account is frozen");
    }
    for (const ext of extensions) {
      if (RISKY_TOKEN_2022_EXTENSIONS.has(ext)) {
        riskFlags.push(`Token-2022 extension: ${ext}`);
      }
    }

    holdings.push({
      tokenAccount: item.pubkey,
      mint: info.mint,
      tokenProgram,
      tokenProgramId,
      amountRaw: info.tokenAmount?.amount ?? "0",
      decimals: info.tokenAmount?.decimals ?? 0,
      uiAmount: info.tokenAmount?.uiAmount ?? 0,
      state: info.state ?? "initialized",
      delegate: info.delegate ?? null,
      delegatedAmountRaw: info.delegatedAmount?.amount ?? null,
      closeAuthority: info.closeAuthority ?? null,
      extensions,
      riskFlags,
    });
  }
  return holdings;
}

interface RawSignatureInfo {
  signature: string;
  slot: number;
  err: unknown;
  blockTime: number | null;
}

interface RawParsedTx {
  slot: number;
  blockTime: number | null;
  version?: string | number;
  meta: {
    err: unknown;
    fee: number;
    innerInstructions?: Array<{
      index: number;
      instructions: Array<{ programId?: string }>;
    }>;
    loadedAddresses?: {
      writable?: string[];
      readonly?: string[];
    };
  } | null;
  transaction: {
    message: {
      accountKeys: Array<
        | string
        | {
            pubkey: string;
            signer?: boolean;
            writable?: boolean;
          }
      >;
      instructions: Array<{ programId?: string }>;
    };
  };
}

interface ProgramUpgradeability {
  isUpgradeable: boolean | null;
  upgradeAuthority: string | null;
  upgradeAuthorityOnCurve: boolean | null;
  isImmutable: boolean | null;
}

async function inspectProgramUpgradeability(
  rpcUrl: string,
  programIds: string[],
  warnings: string[],
): Promise<Map<string, ProgramUpgradeability>> {
  const result = new Map<string, ProgramUpgradeability>();
  const toCheck: string[] = [];

  for (const pid of programIds) {
    const known = KNOWN_PROGRAMS[pid];
    if (known?.nativeImmutable) {
      result.set(pid, {
        isUpgradeable: false,
        upgradeAuthority: null,
        upgradeAuthorityOnCurve: null,
        isImmutable: true,
      });
    } else if (isValidSolanaAddress(pid)) {
      toCheck.push(pid);
    }
  }

  if (toCheck.length === 0) return result;

  try {
    const batch = toCheck.slice(0, 50);
    const resp = await rpcCall<{
      value: Array<{
        owner: string;
        executable: boolean;
        data: [string, string];
      } | null>;
    }>(rpcUrl, "getMultipleAccounts", [batch, { encoding: "base64" }]);

    const programDataMap = new Map<string, string>(); // programId -> programDataAddress
    const programDataAddrs: string[] = [];

    for (let i = 0; i < batch.length; i++) {
      const pid = batch[i];
      const acct = resp?.value?.[i];
      if (!acct) {
        result.set(pid, {
          isUpgradeable: null,
          upgradeAuthority: null,
          upgradeAuthorityOnCurve: null,
          isImmutable: null,
        });
        continue;
      }
      if (acct.owner !== BPF_UPGRADEABLE_LOADER_ID) {
        result.set(pid, {
          isUpgradeable: false,
          upgradeAuthority: null,
          upgradeAuthorityOnCurve: null,
          isImmutable: true,
        });
        continue;
      }

      const buf = Buffer.from(acct.data[0], "base64");
      // BPF Upgradeable Loader Program account: 4-byte enum tag == 2, followed by 32-byte programdata pubkey
      if (buf.length >= 36 && buf.readUInt32LE(0) === 2) {
        const pdAddr = encodeBase58(new Uint8Array(buf.subarray(4, 36)));
        programDataMap.set(pid, pdAddr);
        programDataAddrs.push(pdAddr);
      } else {
        result.set(pid, {
          isUpgradeable: null,
          upgradeAuthority: null,
          upgradeAuthorityOnCurve: null,
          isImmutable: null,
        });
      }
    }

    if (programDataAddrs.length > 0) {
      const pdResp = await rpcCall<{
        value: Array<{ data: [string, string] } | null>;
      }>(rpcUrl, "getMultipleAccounts", [
        programDataAddrs,
        { encoding: "base64" },
      ]);

      const pdInfoByAddr = new Map<string, ProgramUpgradeability>();
      for (let i = 0; i < programDataAddrs.length; i++) {
        const pdAddr = programDataAddrs[i];
        const pdAcct = pdResp?.value?.[i];
        if (!pdAcct) continue;
        const buf = Buffer.from(pdAcct.data[0], "base64");
        // ProgramData account: [0..4] tag=3, [4..12] slot u64, [12] option tag (0=None/immutable, 1=Some), [13..45] authority pubkey
        if (buf.length >= 13 && buf.readUInt32LE(0) === 3) {
          const hasAuthority = buf[12] === 1;
          if (hasAuthority && buf.length >= 45) {
            const authority = encodeBase58(
              new Uint8Array(buf.subarray(13, 45)),
            );
            const authOnCurve = isOnEd25519Curve(
              new Uint8Array(buf.subarray(13, 45)),
            );
            pdInfoByAddr.set(pdAddr, {
              isUpgradeable: true,
              upgradeAuthority: authority,
              upgradeAuthorityOnCurve: authOnCurve,
              isImmutable: false,
            });
          } else {
            pdInfoByAddr.set(pdAddr, {
              isUpgradeable: false,
              upgradeAuthority: null,
              upgradeAuthorityOnCurve: null,
              isImmutable: true,
            });
          }
        }
      }

      for (const [pid, pdAddr] of programDataMap.entries()) {
        const parsed = pdInfoByAddr.get(pdAddr);
        result.set(
          pid,
          parsed ?? {
            isUpgradeable: null,
            upgradeAuthority: null,
            upgradeAuthorityOnCurve: null,
            isImmutable: null,
          },
        );
      }
    }
  } catch (err) {
    warnings.push(
      `Program upgradeability inspection was partially skipped: ${err instanceof Error ? err.message : "RPC error"}`,
    );
  }

  return result;
}

function buildSecurityAnalysis(
  wallet: WalletProfile,
  holdings: TokenHolding[],
  programs: ProgramInteraction[],
  accounts: TouchedAccount[],
  transactions: TransactionSummary[],
): {
  findings: SecurityFinding[];
  overallRiskLevel: RiskLevel;
  pqcReadinessScore: number;
} {
  const findings: SecurityFinding[] = [];
  let penalty = 0;

  // 1. Wallet Ed25519 exposure at rest
  if (wallet.exposure === "ON_CURVE_FUNDED") {
    penalty += 30;
    findings.push({
      id: "wallet-ed25519-exposed-at-rest",
      scope: "wallet",
      severity: "high",
      title: "Ed25519 public key exposed at rest on funded wallet",
      description:
        "On Solana, a wallet address is its raw Ed25519 public key. Because this account holds native SOL and sits on the Ed25519 curve, its public key is permanently visible on-chain without waiting for a spend.",
      affectedAddress: wallet.address,
      affectedLabel: "Connected Wallet",
      evidence: `On-curve Ed25519 account with ${wallet.solBalance} SOL (${wallet.lamports} lamports).`,
      standardRef: "arXiv:2612.13694 / NIST FIPS 204 (ML-DSA)",
      recommendation:
        "Plan migration toward program-controlled off-curve PDA governance and, once audited and supported by Solana v1 transactions (4,096 B), stateless post-quantum signatures (NIST FIPS 204 ML-DSA) or state-hardened NIST SP 800-208 schemes.",
    });
  } else if (wallet.exposure === "ON_CURVE_EMPTY") {
    penalty += 10;
    findings.push({
      id: "wallet-ed25519-empty",
      scope: "wallet",
      severity: "low",
      title: "On-curve Ed25519 wallet holds 0 native SOL",
      description:
        "This address is a valid Ed25519 public key exposed on-chain, though it currently holds no native SOL. Check token holdings and program authorities controlled by this signer.",
      affectedAddress: wallet.address,
      affectedLabel: "Connected Wallet",
      evidence: `On-curve Ed25519 account with 0 lamports and ${holdings.length} token account(s).`,
      standardRef: "RFC 8032 / NIST FIPS 204",
      recommendation:
        "Avoid reusing this single-signer key for high-value treasury or program upgrade authority roles.",
    });
  } else if (wallet.exposure === "OFF_CURVE_PDA") {
    findings.push({
      id: "wallet-off-curve-pda",
      scope: "wallet",
      severity: "info",
      title: "Inspected address is an off-curve PDA (no private key)",
      description:
        "This address lies off the Ed25519 curve, so no private key exists for Shor's algorithm to recover. Its security depends on the owning program's authorization checks and upgrade authority.",
      affectedAddress: wallet.address,
      affectedLabel: "Off-Curve PDA",
      evidence: `Off-curve PDA owned by ${wallet.owner ?? "unknown program"}.`,
      standardRef: "Solana PDA Specification",
      recommendation:
        "Audit the owning program's signer validation and confirm whether the owning program's upgrade authority is immutable or multisig-controlled.",
    });
  }

  // 2. Token delegate & close authority & Token-2022 extension risks
  for (const h of holdings) {
    if (h.delegate) {
      penalty += 12;
      findings.push({
        id: `token-delegate-${h.tokenAccount.slice(0, 8)}`,
        scope: "token",
        severity: "high",
        title: "Active SPL token delegate can spend from token account",
        description:
          "A third-party delegate authority is set on this token account. Even if your primary wallet key is safe, a compromised or malicious delegate can transfer up to the delegated allowance.",
        affectedAddress: h.tokenAccount,
        affectedLabel: `${h.tokenProgram} (${h.mint.slice(0, 8)}...)`,
        evidence: `Delegate ${h.delegate} authorized for raw amount ${h.delegatedAmountRaw ?? "unknown"} on mint ${h.mint}.`,
        standardRef: "SPL Token Delegation Risk",
        recommendation:
          "Revoke unused token delegates through your wallet or a trusted SPL Token revoke instruction.",
      });
    }

    if (h.closeAuthority && h.closeAuthority !== wallet.address) {
      penalty += 10;
      findings.push({
        id: `token-close-auth-${h.tokenAccount.slice(0, 8)}`,
        scope: "token",
        severity: "medium",
        title: "External close authority set on token account",
        description:
          "An address other than the wallet owner is authorized to close this token account and reclaim its rent lamports once its balance reaches zero.",
        affectedAddress: h.tokenAccount,
        affectedLabel: `${h.tokenProgram} (${h.mint.slice(0, 8)}...)`,
        evidence: `closeAuthority=${h.closeAuthority} (wallet owner=${wallet.address}).`,
        standardRef: "SPL Token Account Authority",
        recommendation:
          "Verify whether the external close authority belongs to an expected protocol program PDA; otherwise migrate tokens to a clean associated token account.",
      });
    }

    const riskyExts = h.extensions.filter((e) =>
      RISKY_TOKEN_2022_EXTENSIONS.has(e),
    );
    if (riskyExts.length > 0) {
      penalty += 8;
      findings.push({
        id: `token2022-ext-${h.tokenAccount.slice(0, 8)}`,
        scope: "token",
        severity: riskyExts.includes("permanentDelegate") ? "high" : "medium",
        title: `Sensitive Token-2022 extension(s) detected: ${riskyExts.join(", ")}`,
        description:
          "This Token-2022 account uses extensions that grant mint-level privileges (such as permanent delegation or custom transfer hooks) beyond standard SPL Token semantics.",
        affectedAddress: h.mint,
        affectedLabel: `Token-2022 Mint (${h.mint.slice(0, 8)}...)`,
        evidence: `Detected extensions on ${h.tokenAccount}: ${riskyExts.join(", ")}.`,
        standardRef: "SPL Token-2022 Extension Policy",
        recommendation:
          "Review the mint's extension authorities and transfer-hook program mutability before holding large balances.",
      });
    }
  }

  // 3. Connected & CPI program vulnerabilities (upgrade authority, on-curve upgrade authority, high failure rate)
  for (const prog of programs) {
    if (prog.isUpgradeable === true) {
      if (prog.upgradeAuthorityOnCurve === true) {
        penalty += 16;
        findings.push({
          id: `prog-upgrade-eoa-${prog.programId.slice(0, 8)}`,
          scope: "program",
          severity: "critical",
          title: `Upgradeable program ${prog.label} controlled by an on-curve Ed25519 key`,
          description:
            "This interacted program is mutable under BPF Upgradeable Loader AND its upgrade authority is an on-curve Ed25519 keypair rather than an off-curve governance/multisig PDA. Both classical key compromise and future quantum recovery of that single key would allow arbitrary program bytecode replacement.",
          affectedAddress: prog.programId,
          affectedLabel: prog.label,
          evidence: `Upgrade authority ${prog.upgradeAuthority} is on-curve Ed25519; invoked ${prog.invocationCount}x (${prog.cpiCount} via CPI).`,
          standardRef: "Solana BPF Upgradeable Loader / arXiv:2612.13694",
          recommendation:
            "Prefer immutable programs or programs whose upgrade authority is an off-curve multisig/governance PDA with timelocks; avoid granting persistent approvals to single-key upgradeable programs.",
        });
      } else {
        penalty += 8;
        findings.push({
          id: `prog-upgrade-pda-${prog.programId.slice(0, 8)}`,
          scope: "program",
          severity: "medium",
          title: `Interacted program ${prog.label} is upgradeable`,
          description:
            "This program can have its on-chain bytecode replaced by its upgrade authority. While its upgrade authority appears off-curve (likely a multisig or governance PDA), mutable code remains a trust boundary for connected wallets.",
          affectedAddress: prog.programId,
          affectedLabel: prog.label,
          evidence: `Upgrade authority ${prog.upgradeAuthority ?? "present"} (off-curve); invoked ${prog.invocationCount}x (${prog.cpiCount} via CPI).`,
          standardRef: "Solana BPF Upgradeable Loader",
          recommendation:
            "Confirm the upgrade authority's multisig threshold, timelock, and PQC migration roadmap before relying on this program for long-term custody.",
        });
      }
    }

    if (prog.failedCount >= 2 && prog.failedCount / Math.max(prog.invocationCount, 1) >= 0.4) {
      penalty += 5;
      findings.push({
        id: `prog-fail-rate-${prog.programId.slice(0, 8)}`,
        scope: "program",
        severity: "low",
        title: `Elevated transaction failure rate with ${prog.label}`,
        description:
          "A high share of scanned interactions involving this program failed on-chain, which can indicate stale slippage/account state, misconfigured instructions, or simulation bypasses.",
        affectedAddress: prog.programId,
        affectedLabel: prog.label,
        evidence: `${prog.failedCount} failed out of ${prog.invocationCount} scanned invocations.`,
        standardRef: "Transaction Execution Hygiene",
        recommendation:
          "Ensure your wallet simulates transactions before signing and verify program account state prior to execution.",
      });
    }
  }

  // 4. PQC standards & Solana transaction-size conformance advisory
  const onCurveCount = accounts.filter((a) => a.onCurve).length;
  findings.push({
    id: "pqc-standards-conformance-note",
    scope: "pqc_standard",
    severity: "info",
    title: "Post-quantum standards conformance and Solana transaction limits",
    description:
      "Solana native transactions currently rely on Ed25519. Under NIST PQC standards, FIPS 204 (ML-DSA-44, 2,420 B signature) fits Solana's 4,096 B v1 transaction format (not the 1,232 B legacy limit), whereas FIPS 205 (SLH-DSA, 7.8–50 KB) exceeds v1 limits and FIPS 203 (ML-KEM) is key establishment rather than signing. NIST SP 800-208 (XMSS/LMS) requires strict anti-reuse state management.",
    affectedAddress: null,
    affectedLabel: `${onCurveCount} on-curve account(s) in scan`,
    evidence:
      "arXiv:2612.13694 models ~21 s networked recovery for secp256k1 on hypothetical fast-clock hardware and expects similar performance for Curve25519/Ed25519 without giving an Ed25519-specific timing.",
    standardRef: "NIST FIPS 204 / FIPS 205 / SP 800-208 / arXiv:2612.13694",
    recommendation:
      "Treat unaudited PQ crates and teaching XMSS prototypes as non-production until independently audited; track Solana v1 transaction support for FIPS 204 ML-DSA.",
  });

  const severityOrder: Record<string, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
  };
  findings.sort(
    (a, b) => severityOrder[a.severity] - severityOrder[b.severity],
  );

  const pqcReadinessScore = Math.max(10, Math.min(100, 100 - penalty));
  let overallRiskLevel: RiskLevel = "low";
  if (findings.some((f) => f.severity === "critical")) {
    overallRiskLevel = "critical";
  } else if (findings.some((f) => f.severity === "high")) {
    overallRiskLevel = "high";
  } else if (findings.some((f) => f.severity === "medium")) {
    overallRiskLevel = "medium";
  }

  return { findings, overallRiskLevel, pqcReadinessScore };
}

function buildSummary(
  findings: SecurityFinding[],
  overallRiskLevel: RiskLevel,
  pqcReadinessScore: number,
  accounts: TouchedAccount[],
  programs: ProgramInteraction[],
  holdings: TokenHolding[],
  transactions: TransactionSummary[],
) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    counts[f.severity]++;
  }
  return {
    overallRiskLevel,
    pqcReadinessScore,
    totalFindings: findings.length,
    findingsBySeverity: counts,
    uniqueAccountsTouched: accounts.length,
    onCurveAccountsTouched: accounts.filter((a) => a.onCurve).length,
    offCurvePdasTouched: accounts.filter((a) => a.exposure === "OFF_CURVE_PDA")
      .length,
    uniqueProgramsInteracted: programs.length,
    cpiProgramsCount: programs.filter((p) => p.cpiCount > 0).length,
    upgradeableProgramsCount: programs.filter((p) => p.isUpgradeable === true)
      .length,
    tokenAccountsCount: holdings.length,
    delegatedTokenAccountsCount: holdings.filter((h) => Boolean(h.delegate))
      .length,
    failedTransactionsCount: transactions.filter((t) => t.status === "failed")
      .length,
  };
}

function buildActivitySeries(
  transactions: TransactionSummary[],
): ActivityBucket[] {
  const byDay = new Map<string, ActivityBucket>();
  for (const tx of transactions) {
    const day = tx.blockTime
      ? new Date(tx.blockTime * 1000).toISOString().slice(0, 10)
      : "Unknown";
    let bucket = byDay.get(day);
    if (!bucket) {
      bucket = { date: day, total: 0, success: 0, failed: 0, cpiInvocations: 0 };
      byDay.set(day, bucket);
    }
    bucket.total++;
    if (tx.status === "success") bucket.success++;
    else bucket.failed++;
    bucket.cpiInvocations += tx.cpiProgramIds.length;
  }
  return Array.from(byDay.values()).sort((a, b) =>
    a.date.localeCompare(b.date),
  );
}

export async function scanWalletLive(
  req: WalletScanRequest,
): Promise<WalletScanResponse> {
  const address = req.address.trim();
  if (!isValidSolanaAddress(address)) {
    throw new Error("Invalid Solana Base58 address (expected 32 decoded bytes)");
  }

  const rpcUrl = resolveRpcUrl(req.network, req.rpcUrl);
  const maxTransactions = Math.min(Math.max(req.maxTransactions ?? 30, 1), 200);
  const warnings: string[] = [
    "History coverage reflects transactions returned by the configured RPC endpoint, not guaranteed full genesis history.",
  ];

  // 1. Fetch account info, SPL Token accounts, Token-2022 accounts, and signature list in parallel
  const sigParams: Record<string, unknown> = { limit: maxTransactions + 1 };
  if (req.beforeSignature) {
    sigParams.before = req.beforeSignature;
  }

  const [acctInfo, splTokensRes, token2022Res, sigsRes] = await Promise.all([
    rpcCall<{
      value: { lamports: number; owner: string; executable: boolean } | null;
    }>(rpcUrl, "getAccountInfo", [address, { encoding: "base64" }]),
    rpcCall<{ value: ParsedTokenAccountEntry[] }>(
      rpcUrl,
      "getParsedTokenAccountsByOwner",
      [address, { programId: SPL_TOKEN_PROGRAM_ID }, { encoding: "jsonParsed" }],
    ).catch((err) => {
      warnings.push(
        `SPL Token lookup failed: ${err instanceof Error ? err.message : "RPC error"}`,
      );
      return { value: [] as ParsedTokenAccountEntry[] };
    }),
    rpcCall<{ value: ParsedTokenAccountEntry[] }>(
      rpcUrl,
      "getParsedTokenAccountsByOwner",
      [
        address,
        { programId: TOKEN_2022_PROGRAM_ID },
        { encoding: "jsonParsed" },
      ],
    ).catch((err) => {
      warnings.push(
        `Token-2022 lookup failed: ${err instanceof Error ? err.message : "RPC error"}`,
      );
      return { value: [] as ParsedTokenAccountEntry[] };
    }),
    rpcCall<RawSignatureInfo[]>(rpcUrl, "getSignaturesForAddress", [
      address,
      sigParams,
    ]),
  ]);

  const wallet = acctInfo?.value
    ? classifyAccountLocal(
        address,
        acctInfo.value.lamports,
        acctInfo.value.owner,
        Boolean(acctInfo.value.executable),
      )
    : classifyAccountLocal(address, 0, null, false);

  const holdings: TokenHolding[] = [
    ...parseTokenAccounts(
      splTokensRes?.value ?? [],
      "spl-token",
      SPL_TOKEN_PROGRAM_ID,
    ),
    ...parseTokenAccounts(
      token2022Res?.value ?? [],
      "token-2022",
      TOKEN_2022_PROGRAM_ID,
    ),
  ];

  const allSigs = Array.isArray(sigsRes) ? sigsRes : [];
  const hasMoreHistory = allSigs.length > maxTransactions;
  const pageSigs = allSigs.slice(0, maxTransactions);
  const nextBeforeSignature =
    hasMoreHistory && pageSigs.length > 0
      ? pageSigs[pageSigs.length - 1].signature
      : null;

  // 2. Fetch transaction details in small polite batches
  const transactions: TransactionSummary[] = [];
  let transactionsFailedToFetch = 0;

  const accountStats = new Map<
    string,
    { touchCount: number; signerCount: number; writableCount: number }
  >();
  const programStats = new Map<
    string,
    { directCount: number; cpiCount: number; failedCount: number }
  >();

  const BATCH_SIZE = 4;
  for (let i = 0; i < pageSigs.length; i += BATCH_SIZE) {
    const chunk = pageSigs.slice(i, i + BATCH_SIZE);
    const results = await Promise.all(
      chunk.map((sigInfo) =>
        rpcCall<RawParsedTx | null>(rpcUrl, "getTransaction", [
          sigInfo.signature,
          { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 },
        ])
          .then((tx) => ({ sigInfo, tx, err: null as string | null }))
          .catch((e) => ({
            sigInfo,
            tx: null as RawParsedTx | null,
            err: e instanceof Error ? e.message : "RPC fetch failed",
          })),
      ),
    );

    let rateLimited = false;
    for (const { sigInfo, tx, err } of results) {
      if (err || !tx) {
        transactionsFailedToFetch++;
        if (err && err.includes("429")) {
          rateLimited = true;
        }
        continue;
      }

      const isFailed = Boolean(tx.meta?.err);
      const directSet = new Set<string>();
      const cpiSet = new Set<string>();

      for (const ix of tx.transaction?.message?.instructions ?? []) {
        if (ix.programId) {
          directSet.add(ix.programId);
        }
      }
      for (const inner of tx.meta?.innerInstructions ?? []) {
        for (const ix of inner.instructions ?? []) {
          if (ix.programId) {
            cpiSet.add(ix.programId);
          }
        }
      }

      for (const pid of directSet) {
        const cur = programStats.get(pid) ?? {
          directCount: 0,
          cpiCount: 0,
          failedCount: 0,
        };
        cur.directCount++;
        if (isFailed) cur.failedCount++;
        programStats.set(pid, cur);
      }
      for (const pid of cpiSet) {
        const cur = programStats.get(pid) ?? {
          directCount: 0,
          cpiCount: 0,
          failedCount: 0,
        };
        cur.cpiCount++;
        if (isFailed && !directSet.has(pid)) cur.failedCount++;
        programStats.set(pid, cur);
      }

      const staticKeys = tx.transaction?.message?.accountKeys ?? [];
      for (const k of staticKeys) {
        const pubkey = typeof k === "string" ? k : k.pubkey;
        if (!pubkey) continue;
        const cur = accountStats.get(pubkey) ?? {
          touchCount: 0,
          signerCount: 0,
          writableCount: 0,
        };
        cur.touchCount++;
        if (typeof k !== "string" && k.signer) cur.signerCount++;
        if (typeof k !== "string" && k.writable) cur.writableCount++;
        accountStats.set(pubkey, cur);
      }

      const loadedW = tx.meta?.loadedAddresses?.writable ?? [];
      const loadedR = tx.meta?.loadedAddresses?.readonly ?? [];
      for (const pubkey of loadedW) {
        const cur = accountStats.get(pubkey) ?? {
          touchCount: 0,
          signerCount: 0,
          writableCount: 0,
        };
        cur.touchCount++;
        cur.writableCount++;
        accountStats.set(pubkey, cur);
      }
      for (const pubkey of loadedR) {
        const cur = accountStats.get(pubkey) ?? {
          touchCount: 0,
          signerCount: 0,
          writableCount: 0,
        };
        cur.touchCount++;
        accountStats.set(pubkey, cur);
      }

      transactions.push({
        signature: sigInfo.signature,
        slot: tx.slot ?? sigInfo.slot,
        blockTime: tx.blockTime ?? sigInfo.blockTime ?? null,
        status: isFailed ? "failed" : "success",
        feeLamports: tx.meta?.fee ?? 0,
        version: tx.version !== undefined ? String(tx.version) : "legacy",
        accountKeysCount: staticKeys.length,
        loadedAddressesCount: loadedW.length + loadedR.length,
        directProgramIds: Array.from(directSet),
        cpiProgramIds: Array.from(cpiSet),
        errorMessage: isFailed ? JSON.stringify(tx.meta?.err) : null,
      });
    }

    if (rateLimited) {
      warnings.push(
        "The configured RPC rate-limited transaction detail lookups (HTTP 429). Partial transaction coverage is shown; retry or use a dedicated RPC URL for deeper scans.",
      );
      break;
    }
  }

  // 3. Inspect upgradeability of interacted programs
  const programIds = Array.from(programStats.keys());
  const upgradeMap = await inspectProgramUpgradeability(
    rpcUrl,
    programIds,
    warnings,
  );

  const programs: ProgramInteraction[] = programIds
    .map((pid) => {
      const st = programStats.get(pid)!;
      const known = KNOWN_PROGRAMS[pid];
      const upg = upgradeMap.get(pid) ?? {
        isUpgradeable: null,
        upgradeAuthority: null,
        upgradeAuthorityOnCurve: null,
        isImmutable: null,
      };
      const riskReasons: string[] = [];
      let riskLevel: RiskLevel = "low";

      if (upg.isUpgradeable && upg.upgradeAuthorityOnCurve) {
        riskLevel = "critical";
        riskReasons.push(
          "Upgradeable program controlled by a single on-curve Ed25519 key",
        );
      } else if (upg.isUpgradeable) {
        riskLevel = "medium";
        riskReasons.push(
          "Program bytecode is mutable via BPF Upgradeable Loader",
        );
      } else if (upg.isImmutable) {
        riskReasons.push("Program is immutable / native");
      }

      if (!known) {
        riskReasons.push("Unrecognized custom program ID");
        if (riskLevel === "low") riskLevel = "medium";
      }
      if (st.cpiCount > 0) {
        riskReasons.push(`Invoked ${st.cpiCount}x via CPI`);
      }

      return {
        programId: pid,
        label: known?.label ?? `Program ${pid.slice(0, 6)}...${pid.slice(-4)}`,
        category: known?.category ?? "unknown",
        invocationCount: st.directCount + st.cpiCount,
        directCount: st.directCount,
        cpiCount: st.cpiCount,
        failedCount: st.failedCount,
        isUpgradeable: upg.isUpgradeable,
        upgradeAuthority: upg.upgradeAuthority,
        upgradeAuthorityOnCurve: upg.upgradeAuthorityOnCurve,
        isImmutable: upg.isImmutable,
        riskLevel,
        riskReasons,
      };
    })
    .sort((a, b) => b.invocationCount - a.invocationCount);

  // 4. Classify touched accounts (offline curve check for all; wallet lamports known)
  const accounts: TouchedAccount[] = Array.from(accountStats.entries())
    .map(([addr, st]) => {
      const isWallet = addr === address;
      const cls = isWallet
        ? wallet
        : classifyAccountLocal(addr, 0, null, false);
      const exposure: ExposureClass = isWallet
        ? wallet.exposure
        : cls.exposure === "ON_CURVE_EMPTY"
          ? "ON_CURVE_EMPTY"
          : cls.exposure;
      return {
        address: addr,
        onCurve: cls.onCurve,
        exposure,
        owner: isWallet ? wallet.owner : null,
        lamports: isWallet ? wallet.lamports : null,
        touchCount: st.touchCount,
        signerCount: st.signerCount,
        writableCount: st.writableCount,
        note: cls.note,
      };
    })
    .sort((a, b) => b.touchCount - a.touchCount)
    .slice(0, 120);

  const blockTimes = pageSigs
    .map((s) => s.blockTime)
    .filter((t): t is number => typeof t === "number");

  const { findings, overallRiskLevel, pqcReadinessScore } =
    buildSecurityAnalysis(wallet, holdings, programs, accounts, transactions);

  const summary = buildSummary(
    findings,
    overallRiskLevel,
    pqcReadinessScore,
    accounts,
    programs,
    holdings,
    transactions,
  );

  return {
    mode: "live",
    scannedAt: new Date().toISOString(),
    network: req.network,
    rpcEndpoint: sanitizeRpcLabel(req.network, rpcUrl),
    wallet,
    holdings,
    coverage: {
      signaturesScanned: pageSigs.length,
      transactionsFetched: transactions.length,
      transactionsFailedToFetch,
      hasMoreHistory,
      nextBeforeSignature,
      oldestBlockTime: blockTimes.length > 0 ? Math.min(...blockTimes) : null,
      newestBlockTime: blockTimes.length > 0 ? Math.max(...blockTimes) : null,
      warnings,
    },
    summary,
    findings,
    programs,
    accounts,
    transactions,
    activitySeries: buildActivitySeries(transactions),
    pqcAssessment: buildPqcAssessment(),
  };
}

/**
 * Deterministic offline sample scan built from Qubnet's samples/accounts.json
 * and real Solana program IDs using exact RFC 8032 Ed25519 curve checks.
 */
export function buildSampleScan(): WalletScanResponse {
  const walletAddr = "GDDMwNyyx8uB6zrqwBFHjLLG3TBYk2F8Az4yrQC5RzMp";
  const wallet = classifyAccountLocal(
    walletAddr,
    500_000_000,
    SYSTEM_PROGRAM_ID,
    false,
  );

  const holdings: TokenHolding[] = [
    {
      tokenAccount: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
      mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
      tokenProgram: "spl-token",
      tokenProgramId: SPL_TOKEN_PROGRAM_ID,
      amountRaw: "1250000000",
      decimals: 6,
      uiAmount: 1250,
      state: "initialized",
      delegate: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
      delegatedAmountRaw: "500000000",
      closeAuthority: null,
      extensions: [],
      riskFlags: ["Active token delegate approval"],
    },
    {
      tokenAccount: "So11111111111111111111111111111111111111112",
      mint: "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",
      tokenProgram: "token-2022",
      tokenProgramId: TOKEN_2022_PROGRAM_ID,
      amountRaw: "420000000",
      decimals: 6,
      uiAmount: 420,
      state: "initialized",
      delegate: null,
      delegatedAmountRaw: null,
      closeAuthority: "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf",
      extensions: ["permanentDelegate", "transferHook"],
      riskFlags: [
        "Explicit closeAuthority set",
        "Token-2022 extension: permanentDelegate",
        "Token-2022 extension: transferHook",
      ],
    },
    {
      tokenAccount: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
      mint: "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So",
      tokenProgram: "spl-token",
      tokenProgramId: SPL_TOKEN_PROGRAM_ID,
      amountRaw: "3450000000",
      decimals: 9,
      uiAmount: 3.45,
      state: "initialized",
      delegate: null,
      delegatedAmountRaw: null,
      closeAuthority: null,
      extensions: [],
      riskFlags: [],
    },
  ];

  // Use real curve checks for upgrade authorities
  const sampleEoaAuthority = "GDDMwNyyx8uB6zrqwBFHjLLG3TBYk2F8Az4yrQC5RzMp";
  const samplePdaAuthority = "5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1";

  const programs: ProgramInteraction[] = [
    {
      programId: "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
      label: "Jupiter Aggregator v6",
      category: "defi",
      invocationCount: 9,
      directCount: 9,
      cpiCount: 0,
      failedCount: 1,
      isUpgradeable: true,
      upgradeAuthority: samplePdaAuthority,
      upgradeAuthorityOnCurve: isOnEd25519Curve(
        decodeBase58(samplePdaAuthority),
      ),
      isImmutable: false,
      riskLevel: "medium",
      riskReasons: ["Program bytecode is mutable via BPF Upgradeable Loader"],
    },
    {
      programId: SPL_TOKEN_PROGRAM_ID,
      label: "SPL Token Program",
      category: "token",
      invocationCount: 14,
      directCount: 5,
      cpiCount: 9,
      failedCount: 0,
      isUpgradeable: false,
      upgradeAuthority: null,
      upgradeAuthorityOnCurve: null,
      isImmutable: true,
      riskLevel: "low",
      riskReasons: ["Program is immutable / native", "Invoked 9x via CPI"],
    },
    {
      programId: TOKEN_2022_PROGRAM_ID,
      label: "SPL Token-2022 Program",
      category: "token",
      invocationCount: 6,
      directCount: 2,
      cpiCount: 4,
      failedCount: 0,
      isUpgradeable: false,
      upgradeAuthority: null,
      upgradeAuthorityOnCurve: null,
      isImmutable: true,
      riskLevel: "low",
      riskReasons: ["Program is immutable / native", "Invoked 4x via CPI"],
    },
    {
      programId: "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
      label: "Orca Whirlpools",
      category: "defi",
      invocationCount: 5,
      directCount: 1,
      cpiCount: 4,
      failedCount: 2,
      isUpgradeable: true,
      upgradeAuthority: sampleEoaAuthority,
      upgradeAuthorityOnCurve: isOnEd25519Curve(
        decodeBase58(sampleEoaAuthority),
      ),
      isImmutable: false,
      riskLevel: "critical",
      riskReasons: [
        "Upgradeable program controlled by a single on-curve Ed25519 key",
        "Invoked 4x via CPI",
      ],
    },
    {
      programId: "ComputeBudget111111111111111111111111111111",
      label: "Compute Budget Program",
      category: "compute",
      invocationCount: 12,
      directCount: 12,
      cpiCount: 0,
      failedCount: 0,
      isUpgradeable: false,
      upgradeAuthority: null,
      upgradeAuthorityOnCurve: null,
      isImmutable: true,
      riskLevel: "low",
      riskReasons: ["Program is immutable / native"],
    },
    {
      programId: SYSTEM_PROGRAM_ID,
      label: "System Program",
      category: "system",
      invocationCount: 8,
      directCount: 3,
      cpiCount: 5,
      failedCount: 0,
      isUpgradeable: false,
      upgradeAuthority: null,
      upgradeAuthorityOnCurve: null,
      isImmutable: true,
      riskLevel: "low",
      riskReasons: ["Program is immutable / native", "Invoked 5x via CPI"],
    },
  ];

  const sampleAccountInputs = [
    {
      address: walletAddr,
      lamports: 500_000_000,
      owner: SYSTEM_PROGRAM_ID,
      touchCount: 16,
      signerCount: 16,
      writableCount: 16,
    },
    {
      address: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
      lamports: 2_039_280,
      owner: SPL_TOKEN_PROGRAM_ID,
      touchCount: 11,
      signerCount: 0,
      writableCount: 9,
    },
    {
      address: "So11111111111111111111111111111111111111112",
      lamports: 1_000_000,
      owner: SPL_TOKEN_PROGRAM_ID,
      touchCount: 8,
      signerCount: 0,
      writableCount: 2,
    },
    {
      address: "5Q544fKrFoe6tsEbD7S8EmxGTJYAKtTVhAW5Q5pge4j1",
      lamports: 15_400_000,
      owner: "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8",
      touchCount: 6,
      signerCount: 0,
      writableCount: 4,
    },
    {
      address: "Vote111111111111111111111111111111111111111",
      lamports: 27_074_400,
      owner: "NativeLoader1111111111111111111111111111111",
      touchCount: 3,
      signerCount: 0,
      writableCount: 0,
    },
    {
      address: SYSTEM_PROGRAM_ID,
      lamports: 1,
      owner: "NativeLoader1111111111111111111111111111111",
      touchCount: 8,
      signerCount: 0,
      writableCount: 0,
    },
  ];

  const accounts: TouchedAccount[] = sampleAccountInputs.map((a) => {
    const cls = classifyAccountLocal(a.address, a.lamports, a.owner, false);
    return {
      address: a.address,
      onCurve: cls.onCurve,
      exposure: cls.exposure,
      owner: cls.owner,
      lamports: cls.lamports,
      touchCount: a.touchCount,
      signerCount: a.signerCount,
      writableCount: a.writableCount,
      note: cls.note,
    };
  });

  const baseTime = 1796600000;
  const transactions: TransactionSummary[] = [
    {
      signature: "5xQubnetSampleTx01SwapJupiterOrcaCpiMainnetDemo111111111111",
      slot: 318450201,
      blockTime: baseTime,
      status: "success",
      feeLamports: 15000,
      version: "0",
      accountKeysCount: 14,
      loadedAddressesCount: 6,
      directProgramIds: [
        "ComputeBudget111111111111111111111111111111",
        "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",
      ],
      cpiProgramIds: [
        "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
        SPL_TOKEN_PROGRAM_ID,
      ],
      errorMessage: null,
    },
    {
      signature: "4kQubnetSampleTx02Token2022TransferHookDemo222222222222222",
      slot: 318412890,
      blockTime: baseTime - 86400,
      status: "success",
      feeLamports: 10000,
      version: "0",
      accountKeysCount: 9,
      loadedAddressesCount: 2,
      directProgramIds: [
        "ComputeBudget111111111111111111111111111111",
        TOKEN_2022_PROGRAM_ID,
      ],
      cpiProgramIds: [SYSTEM_PROGRAM_ID],
      errorMessage: null,
    },
    {
      signature: "3mQubnetSampleTx03SlippageFailOrcaCpiDemo33333333333333333",
      slot: 318389100,
      blockTime: baseTime - 86400 * 2,
      status: "failed",
      feeLamports: 12000,
      version: "0",
      accountKeysCount: 12,
      loadedAddressesCount: 4,
      directProgramIds: ["JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"],
      cpiProgramIds: [
        "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
        SPL_TOKEN_PROGRAM_ID,
      ],
      errorMessage: '{"InstructionError":[1,{"Custom":6001}]}',
    },
    {
      signature: "2pQubnetSampleTx04SplDelegateApproveDemo444444444444444444",
      slot: 318301450,
      blockTime: baseTime - 86400 * 3,
      status: "success",
      feeLamports: 5000,
      version: "legacy",
      accountKeysCount: 5,
      loadedAddressesCount: 0,
      directProgramIds: [SPL_TOKEN_PROGRAM_ID],
      cpiProgramIds: [],
      errorMessage: null,
    },
    {
      signature: "1nQubnetSampleTx05SwapJupiterMultiHopDemo55555555555555555",
      slot: 318244910,
      blockTime: baseTime - 86400 * 4,
      status: "failed",
      feeLamports: 11000,
      version: "0",
      accountKeysCount: 15,
      loadedAddressesCount: 5,
      directProgramIds: [
        "ComputeBudget111111111111111111111111111111",
        "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc",
      ],
      cpiProgramIds: [SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID],
      errorMessage: '{"InstructionError":[0,{"Custom":6024}]}',
    },
  ];

  const { findings, overallRiskLevel, pqcReadinessScore } =
    buildSecurityAnalysis(wallet, holdings, programs, accounts, transactions);

  const summary = buildSummary(
    findings,
    overallRiskLevel,
    pqcReadinessScore,
    accounts,
    programs,
    holdings,
    transactions,
  );

  return {
    mode: "sample",
    scannedAt: new Date().toISOString(),
    network: "mainnet-beta",
    rpcEndpoint: "Offline Sample Dataset (samples/accounts.json)",
    wallet,
    holdings,
    coverage: {
      signaturesScanned: transactions.length,
      transactionsFetched: transactions.length,
      transactionsFailedToFetch: 0,
      hasMoreHistory: false,
      nextBeforeSignature: null,
      oldestBlockTime: baseTime - 86400 * 4,
      newestBlockTime: baseTime,
      warnings: [
        "Showing Qubnet's offline sample dataset. Connect a Solana wallet or enter any public address above to run a live read-only RPC scan.",
      ],
    },
    summary,
    findings,
    programs,
    accounts,
    transactions,
    activitySeries: buildActivitySeries(transactions),
    pqcAssessment: buildPqcAssessment(),
  };
}

import { SQUADS, readPolicy, vaultAddress } from './squads';
import type { SquadsInput } from '@workspace/api-zod';
import type {
  ActivityBucket,
  AddressClassifyRequest,
  ExposureClass,
  ProgramInspectRequest,
  ProgramInspectResponse,
  ProgramInteraction,
  ProgramSecurityProfile,
  RiskLevel,
  SecurityFinding,
  TokenHolding,
  TouchedAccount,
  TransactionAnalyzeRequest,
  TransactionAnalyzeResponse,
  TransactionSummary,
  TxAccountEntry,
  TxInstructionEntry,
  TxTokenDelta,
  WalletProfile,
  WalletScanRequest,
  WalletScanResponse,
} from "@workspace/api-zod";
import {
  BPF_UPGRADEABLE_LOADER_ID,
  decodeBase58,
  ED25519_PRECOMPILE_ID,
  encodeBase58,
  inspectEd25519Point,
  isOnEd25519Curve,
  isValidSolanaAddress,
  KNOWN_PROGRAMS,
  SECP256K1_PRECOMPILE_ID,
  SENTINEL_ADDRESSES,
  SPL_TOKEN_PROGRAM_ID,
  STAKE_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  VECTOR_PROGRAM_ID,
  VOTE_PROGRAM_ID,
} from "./ed25519";
import { buildPqcAssessment } from "./pqc";
import { mainnetRpcUrl, rpcCall } from "./rpc";
import { groupTokenFindings } from "./group-findings";
import { readControlledAccounts } from "./controlled-accounts";

export { rpcCall };

interface VectorAccountHeader {
  schemeByte: number;
  schemeName: string;
  isPostQuantum: boolean;
  isStateful: boolean;
  bump: number;
  nextLeaf: number | null;
}

const VECTOR_SCHEMES: Record<
  number,
  { name: string; isPostQuantum: boolean; isStateful: boolean }
> = {
  1: { name: "Ed25519", isPostQuantum: false, isStateful: false },
  2: { name: "EIP-191 (Ethereum secp256k1)", isPostQuantum: false, isStateful: false },
  3: { name: "Secp256k1 (ECDSA)", isPostQuantum: false, isStateful: false },
  4: { name: "Falcon-512 (FN-DSA)", isPostQuantum: true, isStateful: false },
  5: { name: "ML-DSA-44 (FIPS 204)", isPostQuantum: true, isStateful: false },
  6: { name: "Winternitz (DKKW25 Keccak-256)", isPostQuantum: true, isStateful: true },
  7: { name: "XMSS (DKKW25 Height-8)", isPostQuantum: true, isStateful: true },
};

/**
 * Decodes Blueshift Vector's on-chain account header:
 *   nonce[32] || seed[32] || scheme[1] || bump[1] ...
 * For XMSS (scheme=7), reads next_leaf u32 LE if present (at offset 107).
 */
function decodeVectorAccountHeader(
  base64Data: string | undefined,
): VectorAccountHeader | null {
  if (!base64Data) return null;
  try {
    const buf = Buffer.from(base64Data, "base64");
    if (buf.length < 66) return null;
    const schemeByte = buf[64];
    const bump = buf[65];
    const meta = VECTOR_SCHEMES[schemeByte];
    if (!meta) return null;
    let nextLeaf: number | null = null;
    if (schemeByte === 7 && buf.length >= 111) {
      nextLeaf = buf.readUInt32LE(107);
    }
    return {
      schemeByte,
      schemeName: meta.name,
      isPostQuantum: meta.isPostQuantum,
      isStateful: meta.isStateful,
      bump,
      nextLeaf,
    };
  } catch {
    return null;
  }
}

function inspectAddressCurveStatus(
  address: string,
): TxAccountEntry["curveStatus"] {
  try {
    const raw = decodeBase58(address);
    if (raw.length !== 32) return "invalid";
    return inspectEd25519Point(raw).status;
  } catch {
    return "invalid";
  }
}

const NETWORK_RPC_URLS: Record<string, string> = {
  devnet: "https://api.devnet.solana.com",
  testnet: "https://api.testnet.solana.com",
  edgenet: "https://edgenet.solana.com",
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
    // Origin only: a dedicated RPC keeps its API key in the path or query.
    return `${network} (${new URL(rpcUrl).origin})`;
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
      host.startsWith("[") || // any IPv6 literal, including loopback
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
  const url = network === "mainnet-beta" ? mainnetRpcUrl() : NETWORK_RPC_URLS[network];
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
      solBalance: lamports / 1e9,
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
      solBalance: lamports / 1e9,
      note: `${SENTINEL_ADDRESSES[address]} — well-known protocol sentinel address.`,
    };
  }

  const raw = decodeBase58(address);
  const onCurve = isOnEd25519Curve(raw);
  const solBalance = lamports / 1e9;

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
    owner?: string;
    data?: {
      parsed?: {
        info?: {
          owner?: string;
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
  address: string,
  warnings: string[],
): TokenHolding[] {
  const holdings: TokenHolding[] = [];
  if (!Array.isArray(entries)) {
    warnings.push(`${tokenProgram} lookup failed: malformed account list.`);
    return holdings;
  }
  for (const item of entries) {
    const info = item.account?.data?.parsed?.info;
    if (
      !info?.mint ||
      !info.tokenAmount?.amount ||
      info.tokenAmount.decimals == null
    ) {
      warnings.push(
        `${tokenProgram} balance unavailable for ${item.pubkey}: incomplete RPC data.`,
      );
      continue;
    }
    const extensions = (Array.isArray(info.extensions) ? info.extensions : [])
      .map((e) => e.extension)
      .filter((e): e is string => Boolean(e));

    const riskFlags: string[] = [];
    if (
      (item.account.owner && item.account.owner !== tokenProgramId) ||
      (info.owner && info.owner !== address)
    ) {
      riskFlags.push("Token ownership mismatch");
      warnings.push(
        `Check ${item.pubkey}: token owner ${info.owner ?? "unknown"}, program ${item.account.owner ?? "unknown"} differ from requested ownership.`,
      );
    }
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
      uiAmount:
        info.tokenAmount.uiAmount ??
        Number(info.tokenAmount.amount) / 10 ** info.tokenAmount.decimals,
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

// Transfer hooks and permanent delegates live on the mint, not the holder account.
async function enrichMints(
  url: string,
  holdings: TokenHolding[],
  warnings: string[],
) {
  const mints = [
    ...new Set(
      holdings
        .filter((h) => h.tokenProgram === "token-2022")
        .map((h) => h.mint),
    ),
  ];
  const extensions = new Map<string, string[]>();
  for (let i = 0; i < mints.length; i += 100) {
    const batch = mints.slice(i, i + 100);
    try {
      const { value } = await rpcCall<{
        value: (ParsedTokenAccountEntry["account"] | null)[];
      }>(url, "getMultipleAccounts", [batch, { encoding: "jsonParsed" }]);
      batch.forEach((mint, j) => {
        const account = value[j],
          info = account?.data?.parsed?.info;
        if (account?.owner !== TOKEN_2022_PROGRAM_ID || !info) return;
        extensions.set(
          mint,
          (info.extensions ?? []).flatMap((e) =>
            e.extension ? [e.extension] : [],
          ),
        );
      });
    } catch {
      break;
    }
  }
  if (extensions.size < mints.length)
    warnings.push(
      `Token-2022 mint metadata unavailable for ${mints.length - extensions.size} mint(s); extension checks incomplete.`,
    );
  for (const h of holdings) {
    if (h.tokenProgram !== "token-2022") continue;
    for (const ext of extensions.get(h.mint) ?? []) {
      if (h.extensions.includes(ext)) continue;
      h.extensions.push(ext);
      if (RISKY_TOKEN_2022_EXTENSIONS.has(ext))
        h.riskFlags.push(`Token-2022 extension: ${ext}`);
    }
  }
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
            source?: string;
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
    if (
      known?.nativeImmutable &&
      (known.category === "system" || known.category === "compute")
    ) {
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

  for (let start = 0; start < toCheck.length; start += 50) {
    try {
      const batch = toCheck.slice(start, start + 50);
      const resp = await rpcCall<{
        value: Array<{
          owner: string;
          executable: boolean;
          data: [string, string];
        } | null>;
      }>(rpcUrl, "getMultipleAccounts", [
        batch,
        { encoding: "base64", dataSlice: { offset: 0, length: 36 } },
      ]);

      const programDataMap = new Map<string, string>(); // programId -> programDataAddress
      const programDataAddrs: string[] = [];

      for (let i = 0; i < batch.length; i++) {
        const pid = batch[i];
        const acct = resp?.value?.[i];
        if (!acct?.executable) {
          result.set(pid, {
            isUpgradeable: null,
            upgradeAuthority: null,
            upgradeAuthorityOnCurve: null,
            isImmutable: null,
          });
          continue;
        }
        if (acct.owner !== BPF_UPGRADEABLE_LOADER_ID) {
          if (
            ![
              "NativeLoader1111111111111111111111111111111",
              "BPFLoader2111111111111111111111111111111111",
              "BPFLoader1111111111111111111111111111111111",
            ].includes(acct.owner)
          )
            continue;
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
          value: Array<{ owner: string; data: [string, string] } | null>;
        }>(rpcUrl, "getMultipleAccounts", [
          programDataAddrs,
          { encoding: "base64", dataSlice: { offset: 0, length: 45 } },
        ]);

        const pdInfoByAddr = new Map<string, ProgramUpgradeability>();
        for (let i = 0; i < programDataAddrs.length; i++) {
          const pdAddr = programDataAddrs[i];
          const pdAcct = pdResp?.value?.[i];
          if (pdAcct?.owner !== BPF_UPGRADEABLE_LOADER_ID) continue;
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
            } else if (buf[12] === 0) {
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
  }
  const unknown = toCheck.filter(
    (id) => result.get(id)?.isImmutable == null,
  ).length;
  if (unknown)
    warnings.push(
      `Upgrade status unavailable for ${unknown} program(s). Unknown does not mean immutable.`,
    );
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
  scoreBreakdown: { label: string; pointsEach: number; count: number }[];
} {
  const findings: SecurityFinding[] = [];
  let penalty = 0;
  const deductions = new Map<string, { label: string; pointsEach: number; count: number }>();
  const deduct = (label: string, points: number) => {
    penalty += points;
    const row = deductions.get(label) ?? { label, pointsEach: points, count: 0 };
    row.count++;
    deductions.set(label, row);
  };

  // 1. Wallet Ed25519 exposure at rest
  if (wallet.exposure === "ON_CURVE_FUNDED") {
    deduct("Funded wallet with a public Ed25519 key", 30);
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
    deduct("Empty wallet with a public Ed25519 key", 10);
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

  if (
    wallet.owner &&
    wallet.owner !== SYSTEM_PROGRAM_ID &&
    wallet.onCurve &&
    !wallet.executable
  ) {
    findings.push({
      id: "wallet-owner",
      scope: "wallet",
      severity: "info",
      title: "Program-owned address, not a standard system wallet",
      description:
        "An on-curve address alone does not establish control of program-owned funds.",
      affectedAddress: wallet.address,
      affectedLabel: "Account owner",
      evidence: `Program owner: ${wallet.owner}`,
      standardRef: "Solana account ownership",
      recommendation:
        "Confirm the expected owner and review its authorization policy.",
    });
  }
  // 2. Token delegate & close authority & Token-2022 extension risks
  for (const h of holdings) {
    if (h.riskFlags.includes("Token ownership mismatch")) {
      deduct("Unexpected token account ownership", 10);
      findings.push({
        id: `owner-${h.tokenAccount}`,
        scope: "token",
        severity: "high",
        title: "Unexpected token account ownership",
        description:
          "The RPC response does not match the requested wallet or token program. Do not rely on this balance until confirmed.",
        affectedAddress: h.tokenAccount,
        affectedLabel: h.tokenProgram,
        evidence: `Expected token owner ${wallet.address} and program ${h.tokenProgramId}. See coverage for observed values.`,
        standardRef: "SPL Token ownership",
        recommendation:
          "Confirm account ownership with a trusted RPC and compare the mint and program with your own records.",
      });
    }
    if (h.delegate) {
      deduct("Active token delegate", 12);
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
      deduct("Outside close authority on a token account", 10);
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
      deduct("Sensitive Token-2022 extensions", 8);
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
    if (prog.cpiCount >= 3 || prog.invocationCount >= 10) {
      findings.push({
        id: `dependency-${prog.programId}`,
        scope: "program",
        severity: "info",
        title: `Frequent program dependency: ${prog.label}`,
        description:
          "Repeated program use is a dependency, not evidence of compromise.",
        affectedAddress: prog.programId,
        affectedLabel: prog.label,
        evidence: `${prog.directCount} direct and ${prog.cpiCount} CPI transaction appearances.`,
        standardRef: "Solana CPI",
        recommendation:
          "Check that this dependency is expected and review its change controls before granting ongoing approvals.",
      });
    }
    if (prog.isUpgradeable === true) {
      if (prog.upgradeAuthorityOnCurve === true) {
        deduct("Upgradeable program controlled by a single key", 16);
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
        deduct("Other upgradeable program", 8);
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

    if (
      prog.failedCount >= 2 &&
      prog.failedCount / Math.max(prog.invocationCount, 1) >= 0.4
    ) {
      deduct("Program with a high failure rate", 5);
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

    if (
      prog.programId === ED25519_PRECOMPILE_ID ||
      prog.programId === SECP256K1_PRECOMPILE_ID
    ) {
      deduct("Program using elliptic-curve verification", 6);
      findings.push({
        id: `prog-ecc-precompile-${prog.programId.slice(0, 8)}`,
        scope: "program",
        severity: "medium",
        title: `Custom on-chain elliptic-curve verification (${prog.label})`,
        description:
          "Scanned transactions invoked a native elliptic-curve signature verification precompile. Per Anza's PQ guidance, programs that verify signatures themselves (such as bridges, custom auth, or off-chain relayers) are NOT automatically protected by Solana's base-layer PQ switch and require their own migration path.",
        affectedAddress: prog.programId,
        affectedLabel: prog.label,
        evidence: `Invoked ${prog.invocationCount}x (${prog.directCount} direct, ${prog.cpiCount} CPI).`,
        standardRef: "Anza PQ Guidance / SIMD-0376",
        recommendation:
          "Audit the dApp or bridge using this precompile for post-quantum verifier support (e.g., Falcon-512 / ML-DSA or SIMD-0579 Keccak-p1600).",
      });
    }

    if (
      prog.programId === VOTE_PROGRAM_ID ||
      prog.programId === STAKE_PROGRAM_ID
    ) {
      findings.push({
        id: `prog-consensus-${prog.programId.slice(0, 8)}`,
        scope: "pqc_standard",
        severity: "info",
        title: `Consensus-layer ${prog.label} interaction detected`,
        description:
          "Stake and Vote accounts carry consensus-relevant validator identity and delegation state. Under Solana's Phase 2 Quantumglow roadmap (target: end of 2027), consensus migrates from BLS12-381 to the hash-based Ax scheme alongside PQ identity migration.",
        affectedAddress: prog.programId,
        affectedLabel: prog.label,
        evidence: `${prog.label} invoked ${prog.invocationCount}x in scanned history.`,
        standardRef: "Solana Phase 2 — Quantumglow (End of 2027)",
        recommendation:
          "Track Anza's Quantumglow validator/staking migration instructions and prepare PQ Key Registry backup commitments for stake authorities.",
      });
    }
  }

  // 3b. Check if inspected address itself is a Stake/Vote account or has a SIMD-0376 curve anomaly
  if (wallet.owner === VOTE_PROGRAM_ID || wallet.owner === STAKE_PROGRAM_ID) {
    findings.push({
      id: "wallet-consensus-account",
      scope: "pqc_standard",
      severity: "info",
      title: `Inspected address is a ${wallet.owner === VOTE_PROGRAM_ID ? "Vote" : "Stake"} account (Quantumglow scope)`,
      description:
        "This account is owned by Solana's native consensus/staking layer. Its authority keys and validator vote path fall under Solana's Phase 2 Quantumglow migration (BLS12-381 to hash-based Ax, targeted end of 2027).",
      affectedAddress: wallet.address,
      affectedLabel:
        wallet.owner === VOTE_PROGRAM_ID ? "Vote Account" : "Stake Account",
      evidence: `Account owner is ${wallet.owner}.`,
      standardRef: "Solana Quantumglow Roadmap",
      recommendation:
        "List the stake, withdraw and authorized-voter keys now. Do not register anything yet: the PQ key registry is an unaudited demo with no official program address.",
    });
  }

  const walletCurveStatus = inspectAddressCurveStatus(wallet.address);
  if (
    !SENTINEL_ADDRESSES[wallet.address] &&
    (walletCurveStatus === "small_order_torsion" ||
      walletCurveStatus === "non_canonical_encoding")
  ) {
    deduct("Non-standard Ed25519 address", 15);
    findings.push({
      id: "wallet-simd0376-anomaly",
      scope: "wallet",
      severity: "high",
      title:
        walletCurveStatus === "small_order_torsion"
          ? "Address is an Ed25519 small-order torsion point (SIMD-0376 rejected)"
          : "Address uses a non-canonical Ed25519 y-encoding (SIMD-0376 rejected)",
      description:
        "SIMD-0376 (agave#10289) and Blueshift Vector explicitly reject small-order torsion points and non-canonical y >= P encodings across TPU, replay, and precompile signature verification.",
      affectedAddress: wallet.address,
      affectedLabel: walletCurveStatus,
      evidence: `inspectEd25519Point(${wallet.address}) => ${walletCurveStatus}.`,
      standardRef: "SIMD-0376 / RFC 8032",
      recommendation:
        "Do not fund or rely on addresses with small-order or non-canonical Ed25519 encodings.",
    });
  }

  // 4. PQC standards & Solana transaction-size conformance advisory
  const onCurveCount = accounts.filter((a) => a.onCurve).length;
  findings.push({
    id: "pqc-standards-conformance-note",
    scope: "pqc_standard",
    severity: "info",
    title: "Post-quantum standards conformance and Solana 2027 PQ roadmap",
    description:
      "Solana native transactions currently rely on Ed25519, with Phase 1 asset protection (PQ Key Registry + SIMD-0579 Keccak-p1600 + larger tx cap) targeted for February 2027, alongside post-quantum consensus safety, and Quantumglow (BLS12-381 -> Ax) targeted for end of 2027. Inside today's 4,096 B v1 format (which does not support ALTs), Falcon-512 (666 B), Vector Winternitz/XMSS (849/1,037 B), and ML-DSA-44 (2,420 B) fit, whereas FIPS 205 SLH-DSA-128s (7,856 B) exceeds 4,096 B.",
    affectedAddress: null,
    affectedLabel: `${onCurveCount} on-curve account(s) in scan`,
    evidence:
      "arXiv:2612.13694 models ~21 s for secp256k1 only on hypothetical fast-clock fault-tolerant hardware. Curve25519/Ed25519: qualitative comparison with cofactor-8 handling, no separate timing.",
    standardRef: "NIST FIPS 203 / 204 / 205 / SP 800-208",
    recommendation:
      "Review audited ML-DSA signing (FIPS 204). SLH-DSA (FIPS 205) exceeds v1. XMSS/LMS (SP 800-208) require rollback-safe state and no leaf reuse. ML-KEM (FIPS 203) is key establishment, not signing. Unaudited implementations are not production-ready.",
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

  return { findings, overallRiskLevel, pqcReadinessScore, scoreBreakdown: [...deductions.values()] };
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
      bucket = {
        date: day,
        total: 0,
        success: 0,
        failed: 0,
        cpiInvocations: 0,
      };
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

type PolicyAccount = Parameters<typeof readPolicy>[1];
function loadPolicy(url: string, address: string, account: PolicyAccount) {
  return readPolicy(
    address,
    account,
    async (keys) =>
      (
        await rpcCall<{ value: PolicyAccount[] }>(url, "getMultipleAccounts", [
          keys,
          { encoding: "base64", dataSlice: { offset: 0, length: 111 } },
        ])
      ).value,
    decodeVectorAccountHeader,
  );
}

export async function linkedPolicy(input: SquadsInput) {
  if (vaultAddress(input.address, input.index) !== input.authority)
    throw Error(
      "Invalid link: the derived vault does not match this upgrade authority.",
    );
  const url = resolveRpcUrl(input.network, input.rpcUrl);
  const { value } = await rpcCall<{ value: PolicyAccount }>(
    url,
    "getAccountInfo",
    [input.address, { encoding: "base64" }],
  );
  const policy = await loadPolicy(url, input.address, value);
  if (!policy)
    throw Error("Invalid Squads v4 multisig account on this network.");
  return policy;
}

export async function scanWalletLive(
  req: WalletScanRequest,
): Promise<WalletScanResponse> {
  const address = req.address.trim();
  if (!isValidSolanaAddress(address)) {
    throw new Error(
      "Invalid Solana Base58 address (expected 32 decoded bytes)",
    );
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

  const [acctInfo, splTokensRes, token2022Res, sigsRes, genesisHash] = await Promise.all([
    rpcCall<{
      value: {
        lamports: number;
        owner: string;
        executable: boolean;
        data?: [string, string];
      } | null;
    }>(rpcUrl, "getAccountInfo", [address, { encoding: "base64" }]),
    rpcCall<{ value: ParsedTokenAccountEntry[] }>(
      rpcUrl,
      "getTokenAccountsByOwner",
      [
        address,
        { programId: SPL_TOKEN_PROGRAM_ID },
        { encoding: "jsonParsed" },
      ],
    ).catch((err) => {
      warnings.push(
        `SPL Token lookup failed: ${err instanceof Error ? err.message : "RPC error"}`,
      );
      return { value: [] as ParsedTokenAccountEntry[] };
    }),
    rpcCall<{ value: ParsedTokenAccountEntry[] }>(
      rpcUrl,
      "getTokenAccountsByOwner",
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
    ]).catch((err) => {
      if (req.beforeSignature)
        throw Error("RPC could not load older signatures. Retry this page.");
      warnings.push(
        `Transaction history unavailable${String(err).includes("429") ? " (rate limited, HTTP 429)" : ""}. Retry this scan.`,
      );
      return [] as RawSignatureInfo[];
    }),
    rpcCall<unknown>(rpcUrl, "getGenesisHash", [], 5000)
      .then((hash) =>
        typeof hash === "string" &&
        /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(hash) &&
        isValidSolanaAddress(hash)
          ? hash
          : undefined,
      )
      .catch(() => undefined),
  ]);

  if (!genesisHash)
    warnings.push("Genesis hash unavailable. Network identity could not be verified.");

  if (!acctInfo || acctInfo.value === undefined)
    throw Error("Wallet account lookup unavailable.");
  if (!acctInfo.value)
    warnings.push(
      "No current account returned for this address. Check the selected network.",
    );
  const wallet = acctInfo?.value
    ? classifyAccountLocal(
        address,
        acctInfo.value.lamports,
        acctInfo.value.owner,
        Boolean(acctInfo.value.executable),
      )
    : classifyAccountLocal(address, 0, null, false);

  if (!splTokensRes?.value || !token2022Res?.value)
    warnings.push("Token lookup failed: incomplete RPC response.");
  const holdings: TokenHolding[] = [
    ...parseTokenAccounts(
      splTokensRes?.value ?? [],
      "spl-token",
      SPL_TOKEN_PROGRAM_ID,
      address,
      warnings,
    ),
    ...parseTokenAccounts(
      token2022Res?.value ?? [],
      "token-2022",
      TOKEN_2022_PROGRAM_ID,
      address,
      warnings,
    ),
  ];

  await enrichMints(rpcUrl, holdings, warnings);
  if (!Array.isArray(sigsRes))
    throw Error("RPC returned invalid signature history");
  const allSigs = sigsRes;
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

  // Fetch every detail first, then give failures a second pass. Stop early only
  // when the endpoint keeps failing or the scan runs out of time.
  const BATCH_SIZE = 4;
  const deadline = Date.now() + 90_000;
  const details: (RawParsedTx | null)[] = pageSigs.map(() => null);
  let rateLimited = false;
  let pending = pageSigs.map((_, i) => i);
  for (let pass = 0; pass < 2 && pending.length; pass++) {
    const failed: number[] = [];
    let deadBatches = 0;
    for (let i = 0; i < pending.length; i += BATCH_SIZE) {
      if (deadBatches >= 2 || Date.now() > deadline) {
        failed.push(...pending.slice(i));
        break;
      }
      const chunk = pending.slice(i, i + BATCH_SIZE);
      let errors = 0;
      await Promise.all(
        chunk.map(async (index) => {
          try {
            details[index] = await rpcCall<RawParsedTx | null>(rpcUrl, "getTransaction", [
              pageSigs[index].signature,
              { encoding: "jsonParsed", maxSupportedTransactionVersion: 2 },
            ]);
          } catch (e) {
            errors++;
            if (e instanceof Error && e.message.includes("429")) rateLimited = true;
          }
          if (!details[index]) failed.push(index);
        }),
      );
      deadBatches = errors === chunk.length && chunk.length === BATCH_SIZE ? deadBatches + 1 : 0;
    }
    pending = failed;
  }

  {
    const results = pageSigs.map((sigInfo, i) => ({ sigInfo, tx: details[i] }));
    for (const { sigInfo, tx } of results) {
      if (!tx) {
        transactionsFailedToFetch++;
        continue;
      }

      if (!tx.meta || !tx.transaction?.message?.accountKeys) {
        transactionsFailedToFetch++;
        continue;
      }
      if (
        tx.meta.innerInstructions == null &&
        !warnings.includes("CPI details unavailable for some transactions.")
      )
        warnings.push("CPI details unavailable for some transactions.");
      const isFailed = Boolean(tx.meta.err ?? sigInfo.err);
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
      const loaded = new Set<string>([
        ...(tx.meta.loadedAddresses?.writable ?? []),
        ...(tx.meta.loadedAddresses?.readonly ?? []),
      ]);
      const touched = new Set<string>();
      for (const k of staticKeys) {
        const pubkey = typeof k === "string" ? k : k.pubkey;
        if (typeof k !== "string" && k.source === "lookupTable")
          loaded.add(pubkey);
        if (!pubkey || touched.has(pubkey)) continue;
        touched.add(pubkey);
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
        if (touched.has(pubkey)) continue;
        touched.add(pubkey);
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
        if (touched.has(pubkey)) continue;
        touched.add(pubkey);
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
        accountKeysCount: touched.size,
        loadedAddressesCount: loaded.size,
        directProgramIds: Array.from(directSet),
        cpiProgramIds: Array.from(cpiSet),
        errorMessage: isFailed ? JSON.stringify(tx.meta?.err) : null,
      });
    }

  }
  if (rateLimited && transactionsFailedToFetch)
    warnings.push(
      "The RPC rate-limited transaction detail lookups (HTTP 429) after retries. Partial transaction coverage is shown; retry the scan.",
    );
  if (transactionsFailedToFetch)
    warnings.push(
      `${transactionsFailedToFetch} transaction details missing or skipped. Activity and findings cover fetched details only.`,
    );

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

  // 4. Fetch current touched-account metadata without downloading account payloads.
  const metadata = new Map<string, { owner: string; lamports: number }>();
  const keys = [...accountStats.keys()].filter((k) => k !== address);
  for (let i = 0; i < keys.length; i += 100) {
    const batch = keys.slice(i, i + 100);
    try {
      const { value } = await rpcCall<{
        value: ({ owner: string; lamports: number } | null)[];
      }>(rpcUrl, "getMultipleAccounts", [
        batch,
        { encoding: "base64", dataSlice: { offset: 0, length: 0 } },
      ]);
      batch.forEach((k, j) => {
        const row = value[j];
        if (row) metadata.set(k, row);
      });
    } catch {
      break;
    }
  }
  if (metadata.size < keys.length)
    warnings.push(
      `Current owner and balance unavailable for ${keys.length - metadata.size} touched account(s), including closed accounts.`,
    );
  const accounts: TouchedAccount[] = Array.from(accountStats.entries())
    .map(([addr, st]) => {
      const isWallet = addr === address;
      const data = metadata.get(addr);
      const cls = isWallet
        ? wallet
        : classifyAccountLocal(
            addr,
            data?.lamports ?? 0,
            data?.owner ?? null,
            false,
          );
      const exposure: ExposureClass = isWallet
        ? wallet.exposure
        : cls.exposure === "ON_CURVE_EMPTY"
          ? "ON_CURVE_EMPTY"
          : cls.exposure;
      return {
        address: addr,
        onCurve: cls.onCurve,
        exposure,
        owner: isWallet ? wallet.owner : (data?.owner ?? null),
        lamports: isWallet ? wallet.lamports : (data?.lamports ?? null),
        touchCount: st.touchCount,
        signerCount: st.signerCount,
        writableCount: st.writableCount,
        note:
          !isWallet && !data
            ? "Current account state unavailable; curve classification only."
            : cls.note,
      };
    })
    .sort((a, b) => b.touchCount - a.touchCount);

  const blockTimes = pageSigs
    .map((s) => s.blockTime)
    .filter((t): t is number => typeof t === "number");

  const analysis = buildSecurityAnalysis(wallet, holdings, programs, accounts, transactions);
  const { overallRiskLevel, pqcReadinessScore } = analysis;
  const findings = groupTokenFindings(analysis.findings);

  const squads =
    acctInfo?.value?.owner === SQUADS
      ? await loadPolicy(rpcUrl, address, acctInfo.value)
      : null;
  if (acctInfo?.value?.owner === SQUADS && !squads)
    warnings.push(
      "Squads-owned account is not a recognized v4 multisig. Voting policy unavailable.",
    );
  // If the scanned address is a Blueshift Vector account, decode its active scheme header
  if (wallet.owner === VECTOR_PROGRAM_ID && acctInfo?.value?.data?.[0]) {
    const vec = decodeVectorAccountHeader(acctInfo.value.data[0]);
    if (vec) {
      findings.unshift({
        id: `wallet-vector-scheme-${vec.schemeByte}`,
        scope: "pqc_standard",
        severity: vec.isPostQuantum ? "info" : "medium",
        title: vec.isPostQuantum
          ? `Blueshift Vector post-quantum account active (${vec.schemeName})`
          : `Blueshift Vector account uses classical scheme (${vec.schemeName})`,
        description: vec.isPostQuantum
          ? `This account is owned by Blueshift Vector (${VECTOR_PROGRAM_ID}) and configured with ${vec.schemeName}${vec.nextLeaf !== null ? ` (XMSS next leaf #${vec.nextLeaf})` : ""}.${vec.isStateful ? " Stateful scheme: any broadcast signature burns its key/leaf even if the transaction fails or expires." : ""}`
          : `This Blueshift Vector account currently uses ${vec.schemeName}, which remains vulnerable to Shor's algorithm.`,
        affectedAddress: wallet.address,
        affectedLabel: `Vector scheme #${vec.schemeByte}`,
        evidence: `owner=${VECTOR_PROGRAM_ID}, scheme=${vec.schemeByte} (${vec.schemeName}), bump=${vec.bump}${vec.nextLeaf !== null ? `, nextLeaf=${vec.nextLeaf}` : ""}.`,
        standardRef: "Blueshift Vector Multi-Scheme PQC",
        recommendation: vec.isStateful
          ? "Persist the next Winternitz key or XMSS leaf counter before releasing any signature, and never re-sign a different digest with the same leaf."
          : "Remember that Solana fee payers still use Ed25519 today; keep fee-payer balances minimal until Solana's base-layer PQ migration lands.",
      });
    }
  }

  const controlledAccounts = await readControlledAccounts(rpcUrl, req.network, address, warnings);
  const withdrawable = controlledAccounts.stake.filter((s) => s.isWithdrawer);
  const sol = (list: { lamports: number }[]) =>
    (list.reduce((n, a) => n + a.lamports, 0) / 1e9).toLocaleString("en-US", { maximumFractionDigits: 4 });
  const addFinding = (
    id: string,
    severity: "medium" | "low",
    title: string,
    description: string,
    evidence: string,
    recommendation: string,
  ) =>
    findings.push({ id, scope: "wallet", severity, title, description, evidence, recommendation, affectedAddress: address, affectedLabel: "Scanned address", standardRef: "Solana account authorities" });
  if (controlledAccounts.stake.length)
    addFinding(
      "wallet-stake-authority",
      withdrawable.length ? "medium" : "low",
      withdrawable.length
        ? `Withdraw authority over ${withdrawable.length} stake account(s)`
        : `Staker authority over ${controlledAccounts.stake.length} stake account(s)`,
      "Stake authorities are separate from the wallet balance. Whoever holds the withdraw authority can take the stake once it is deactivated.",
      `${controlledAccounts.stakeTotal} stake account(s) name this address; ${sol(withdrawable)} SOL in listed accounts where it can withdraw.`,
      "Include these in a migration plan. Changing the stake and withdraw authority moves control without moving the stake.",
    );
  if (controlledAccounts.nonce.length)
    addFinding(
      "wallet-nonce-authority",
      "low",
      `Authority over ${controlledAccounts.nonceTotal} durable-nonce account(s)`,
      "The nonce authority can advance, withdraw or reassign the nonce account. Solana has proposed removing durable nonces.",
      `${controlledAccounts.nonceTotal} nonce account(s), ${sol(controlledAccounts.nonce)} SOL in listed accounts.`,
      "Include these in a migration plan, and close nonce accounts you no longer use.",
    );
  const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity]);

  const summary = { ...buildSummary(
    findings,
    overallRiskLevel === "low" && findings.some((f) => f.severity === "medium")
      ? "medium"
      : overallRiskLevel,
    pqcReadinessScore,
    accounts,
    programs,
    holdings,
    transactions,
  ), scoreBreakdown: analysis.scoreBreakdown };

  return {
    mode: "live",
    scannedAt: new Date().toISOString(),
    network: req.network,
    rpcEndpoint: sanitizeRpcLabel(req.network, rpcUrl),
    ...(genesisHash ? { genesisHash } : {}),
    wallet,
    controlledAccounts,
    ...(squads ? { squads } : {}),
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
 * Live on-chain inspection of one or more Solana program IDs via getMultipleAccounts.
 * Reads BPF Upgradeable Loader ProgramData accounts to determine mutability,
 * last deploy slot, and whether the upgrade authority is an on-curve Ed25519 key.
 */
export async function inspectProgramsLive(
  req: ProgramInspectRequest,
): Promise<ProgramInspectResponse> {
  const uniqueIds = Array.from(
    new Set(req.programIds.map((id) => id.trim()).filter(Boolean)),
  );
  if (uniqueIds.length === 0) {
    throw new Error("At least one Solana program address is required");
  }
  for (const pid of uniqueIds) {
    if (!isValidSolanaAddress(pid)) {
      throw new Error(`Invalid Solana program address: ${pid}`);
    }
  }

  const rpcUrl = resolveRpcUrl(req.network, req.rpcUrl);
  const resp = await rpcCall<{
    value: Array<{
      owner: string;
      executable: boolean;
      lamports: number;
      data: [string, string];
    } | null>;
  }>(rpcUrl, "getMultipleAccounts", [uniqueIds, { encoding: "base64" }]);

  const programDataByPid = new Map<string, string>();
  const programDataAddrs: string[] = [];

  for (let i = 0; i < uniqueIds.length; i++) {
    const pid = uniqueIds[i];
    const acct = resp?.value?.[i];
    if (acct && acct.owner === BPF_UPGRADEABLE_LOADER_ID) {
      const buf = Buffer.from(acct.data[0], "base64");
      if (buf.length >= 36 && buf.readUInt32LE(0) === 2) {
        const pdAddr = encodeBase58(new Uint8Array(buf.subarray(4, 36)));
        programDataByPid.set(pid, pdAddr);
        programDataAddrs.push(pdAddr);
      }
    }
  }

  const pdDetails = new Map<
    string,
    {
      lastDeploySlot: number | null;
      isUpgradeable: boolean;
      isImmutable: boolean;
      upgradeAuthority: string | null;
      upgradeAuthorityOnCurve: boolean | null;
    }
  >();

  if (programDataAddrs.length > 0) {
    const pdResp = await rpcCall<{
      value: Array<{ data: [string, string] } | null>;
    }>(rpcUrl, "getMultipleAccounts", [
      programDataAddrs,
      { encoding: "base64" },
    ]);

    for (let i = 0; i < programDataAddrs.length; i++) {
      const pdAddr = programDataAddrs[i];
      const pdAcct = pdResp?.value?.[i];
      if (!pdAcct) continue;
      const buf = Buffer.from(pdAcct.data[0], "base64");
      if (buf.length >= 13 && buf.readUInt32LE(0) === 3) {
        const slotBig = buf.readBigUInt64LE(4);
        const lastDeploySlot =
          slotBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(slotBig) : null;
        const hasAuthority = buf[12] === 1;
        if (hasAuthority && buf.length >= 45) {
          const authBytes = new Uint8Array(buf.subarray(13, 45));
          const authority = encodeBase58(authBytes);
          const authOnCurve = isOnEd25519Curve(authBytes);
          pdDetails.set(pdAddr, {
            lastDeploySlot,
            isUpgradeable: true,
            isImmutable: false,
            upgradeAuthority: authority,
            upgradeAuthorityOnCurve: authOnCurve,
          });
        } else {
          pdDetails.set(pdAddr, {
            lastDeploySlot,
            isUpgradeable: false,
            isImmutable: true,
            upgradeAuthority: null,
            upgradeAuthorityOnCurve: null,
          });
        }
      }
    }
  }

  const programs: ProgramSecurityProfile[] = uniqueIds.map((pid, idx) => {
    const acct = resp?.value?.[idx] ?? null;
    const known = KNOWN_PROGRAMS[pid];
    const label =
      known?.label ?? `Program ${pid.slice(0, 6)}...${pid.slice(-4)}`;
    const category = known?.category ?? "unknown";

    if (!acct) {
      return {
        programId: pid,
        label,
        category,
        exists: false,
        executable: false,
        owner: null,
        lamports: 0,
        programDataAddress: null,
        lastDeploySlot: null,
        isUpgradeable: null,
        isImmutable: null,
        upgradeAuthority: null,
        upgradeAuthorityOnCurve: null,
        riskLevel: "medium",
        riskReasons: ["Account not found on the selected Solana network"],
        pqcNote:
          "No on-chain account exists at this address on the selected network.",
      };
    }

    if (!acct.executable) {
      return {
        programId: pid,
        label,
        category,
        exists: true,
        executable: false,
        owner: acct.owner,
        lamports: acct.lamports,
        programDataAddress: null,
        lastDeploySlot: null,
        isUpgradeable: false,
        isImmutable: null,
        upgradeAuthority: null,
        upgradeAuthorityOnCurve: null,
        riskLevel: "medium",
        riskReasons: ["Account exists on-chain but is NOT marked executable"],
        pqcNote:
          "This address is a non-executable account rather than a deployed Solana program.",
      };
    }

    const pdAddr = programDataByPid.get(pid) ?? null;
    const pd = pdAddr ? (pdDetails.get(pdAddr) ?? null) : null;

    let isUpgradeable: boolean | null = pd ? pd.isUpgradeable : false;
    let isImmutable: boolean | null = pd ? pd.isImmutable : true;
    let upgradeAuthority: string | null = pd ? pd.upgradeAuthority : null;
    let upgradeAuthorityOnCurve: boolean | null = pd
      ? pd.upgradeAuthorityOnCurve
      : null;
    const lastDeploySlot: number | null = pd ? pd.lastDeploySlot : null;

    if (acct.owner === BPF_UPGRADEABLE_LOADER_ID && !pd) {
      isUpgradeable = null;
      isImmutable = null;
    }

    const riskReasons: string[] = [];
    let riskLevel: RiskLevel = "low";
    let pqcNote = "";

    if (isUpgradeable && upgradeAuthorityOnCurve === true) {
      riskLevel = "critical";
      riskReasons.push(
        "Upgradeable program controlled by a single on-curve Ed25519 keypair",
      );
      pqcNote =
        "Critical PQC governance risk: the upgrade authority is an on-curve Ed25519 public key exposed on-chain. Compromising or recovering that single key allows arbitrary bytecode replacement. Migrate upgrade authority to an off-curve multisig/governance PDA or freeze the program.";
    } else if (isUpgradeable && upgradeAuthorityOnCurve === false) {
      riskLevel = "medium";
      riskReasons.push(
        "Program is upgradeable via BPF Upgradeable Loader (authority is an off-curve PDA)",
      );
      pqcNote =
        "The upgrade authority is an off-curve PDA (no private key of its own), which is stronger than a single EOA, but bytecode remains mutable. Audit the governing multisig signers and timelock, and track NIST FIPS 204 (ML-DSA) migration readiness for those signers.";
    } else if (isImmutable) {
      riskLevel = "low";
      riskReasons.push(
        "Program is immutable (upgrade authority revoked or native/non-upgradeable loader)",
      );
      pqcNote =
        "Program bytecode cannot be modified on-chain, eliminating upgrade-authority key compromise. Residual quantum risk is limited to user/admin Ed25519 signers enforced inside program instructions.";
    } else {
      riskLevel = "medium";
      riskReasons.push(
        "Upgradeable loader detected, but ProgramData authority could not be resolved",
      );
      pqcNote =
        "Verify the BPF ProgramData account directly on an archival or dedicated RPC endpoint.";
    }

    if (!known) {
      riskReasons.push("Custom / unverified program ID not in Qubnet registry");
      if (riskLevel === "low") riskLevel = "medium";
    }

    return {
      programId: pid,
      label,
      category,
      exists: true,
      executable: true,
      owner: acct.owner,
      lamports: acct.lamports,
      programDataAddress: pdAddr,
      lastDeploySlot,
      isUpgradeable,
      isImmutable,
      upgradeAuthority,
      upgradeAuthorityOnCurve,
      riskLevel,
      riskReasons,
      pqcNote,
    };
  });

  return {
    scannedAt: new Date().toISOString(),
    network: req.network,
    rpcEndpoint: sanitizeRpcLabel(req.network, rpcUrl),
    programs,
  };
}

interface RawParsedFullTx {
  slot: number;
  blockTime: number | null;
  version?: string | number;
  meta: {
    err: unknown;
    fee: number;
    computeUnitsConsumed?: number;
    preBalances?: number[];
    postBalances?: number[];
    preTokenBalances?: Array<{
      accountIndex: number;
      mint: string;
      owner?: string;
      programId?: string;
      uiTokenAmount: {
        decimals: number;
        uiAmount: number | null;
        uiAmountString?: string;
      };
    }>;
    postTokenBalances?: Array<{
      accountIndex: number;
      mint: string;
      owner?: string;
      programId?: string;
      uiTokenAmount: {
        decimals: number;
        uiAmount: number | null;
        uiAmountString?: string;
      };
    }>;
    innerInstructions?: Array<{
      index: number;
      instructions: Array<{
        programId?: string;
        parsed?: { type?: string } | string;
        data?: string;
        stackHeight?: number | null;
      }>;
    }>;
    loadedAddresses?: {
      writable?: string[];
      readonly?: string[];
    };
    logMessages?: string[];
  } | null;
  transaction: {
    signatures?: string[];
    message: {
      accountKeys: Array<
        | string
        | {
            pubkey: string;
            signer?: boolean;
            writable?: boolean;
          }
      >;
      instructions: Array<{
        programId?: string;
        parsed?: { type?: string } | string;
        data?: string;
      }>;
    };
  };
}

const HIGH_RISK_INSTRUCTIONS: Record<string, string> = {
  approve: "Grants an SPL token delegate permission to transfer tokens",
  approveChecked: "Grants an SPL token delegate permission to transfer tokens",
  setAuthority: "Changes account, mint, or freeze authority",
  setAuthorityChecked: "Changes account, mint, or freeze authority",
  closeAccount: "Closes account and drains remaining rent lamports",
  assign: "Reassigns account ownership to another program",
  assignWithSeed: "Reassigns account ownership to another program",
  upgrade: "Replaces BPF Upgradeable Loader program bytecode",
};

function extractInstructionType(
  parsed: { type?: string } | string | undefined,
): string {
  if (!parsed) return "raw";
  if (typeof parsed === "string") return parsed;
  return parsed.type ?? "parsed";
}

export async function analyzeTransactionLive(
  req: TransactionAnalyzeRequest,
): Promise<TransactionAnalyzeResponse> {
  const signature = req.signature.trim();
  let decodedSig: Uint8Array;
  try {
    // v2 transaction IDs on Edgenet are 32-byte hashes written as hex.
    decodedSig = /^[0-9a-f]{64}$/.test(signature) ? new Uint8Array(64) : decodeBase58(signature);
  } catch {
    throw new Error("Invalid Base58 transaction signature");
  }
  if (decodedSig.length !== 64) {
    throw new Error(
      `Invalid Solana transaction signature length (expected 64 bytes, got ${decodedSig.length})`,
    );
  }

  const rpcUrl = resolveRpcUrl(req.network, req.rpcUrl);

  const [parsedTx, rawWireTx] = await Promise.all([
    rpcCall<RawParsedFullTx | null>(rpcUrl, "getTransaction", [
      signature,
      { encoding: "jsonParsed", maxSupportedTransactionVersion: 2 },
    ]),
    rpcCall<{ transaction?: [string, string] } | null>(
      rpcUrl,
      "getTransaction",
      [signature, { encoding: "base64", maxSupportedTransactionVersion: 2 }],
    ).catch(() => null),
  ]);

  if (!parsedTx) {
    const err = new Error(
      "Transaction not found on the selected RPC endpoint. Older transactions may require an archival RPC such as Helius.",
    );
    (err as Error & { statusCode?: number }).statusCode = 404;
    throw err;
  }

  const version =
    parsedTx.version !== undefined ? String(parsedTx.version) : "legacy";
  const isFailed = Boolean(parsedTx.meta?.err);
  const signaturesCount = parsedTx.transaction.signatures?.length ?? 1;

  // Exact wire byte length from base64 encoding, or conservative estimate if base64 call failed
  let wireBytes = 0;
  if (rawWireTx?.transaction?.[0]) {
    wireBytes = Buffer.from(rawWireTx.transaction[0], "base64").length;
  } else {
    const keyCount =
      (parsedTx.transaction.message.accountKeys?.length ?? 0) +
      (parsedTx.meta?.loadedAddresses?.writable?.length ?? 0) +
      (parsedTx.meta?.loadedAddresses?.readonly?.length ?? 0);
    wireBytes = signaturesCount * 64 + keyCount * 32 + 64;
  }

  const txLimitBytes =
    version === "1" || version === "2" ? (req.network === "edgenet" ? 8192 : 4096) : 1232;
  // v2 (SIMD-0759) lists each signature with its scheme, and ML-DSA entries also carry the key.
  const signatureLengths =
    version === "2"
      ? (parsedTx.transaction.signatures ?? []).map((s) => decodeBase58(s).length)
      : Array<number>(signaturesCount).fill(64);
  const signatureSchemes = signatureLengths.map((n) =>
    n === 3734 ? "ML-DSA-44" : n === 64 || n === 65 ? "Ed25519" : "unknown",
  );
  const signatureBytes = signatureLengths.reduce((a, b) => a + b, 0);
  const remainingBytes = Math.max(0, txLimitBytes - wireBytes);
  const supportsAlt = version === "0";
  // Replacing each 64-byte Ed25519 signature with a PQC signature against the 4,096 B v1 limit
  const basePayloadWithoutSigs = Math.max(0, wireBytes - signatureBytes);
  const falcon512Total = basePayloadWithoutSigs + signaturesCount * 666;
  const vectorWinternitzTotal = basePayloadWithoutSigs + signaturesCount * 849;
  const vectorXmssTotal = basePayloadWithoutSigs + signaturesCount * 1037;
  const mlDsa44Total = basePayloadWithoutSigs + signaturesCount * 2420;
  const xmssTotal = basePayloadWithoutSigs + signaturesCount * 2500;
  const slhDsaTotal = basePayloadWithoutSigs + signaturesCount * 7856;
  const falcon512Fits = falcon512Total <= 4096;
  const vectorWinternitzFits = vectorWinternitzTotal <= 4096;
  const vectorXmssFits = vectorXmssTotal <= 4096;
  const mlDsa44Fits = mlDsa44Total <= 4096;
  const xmssFits = xmssTotal <= 4096;
  const slhDsaFits = slhDsaTotal <= 4096;
  // The totals above assume each public key is already stored on-chain. A format
  // that carries it (draft SIMD-0759) needs these extra bytes per signer. Vector
  // schemes keep their key commitment on-chain by design.
  const falcon512WithKey = falcon512Total + signaturesCount * 897;
  const mlDsa44WithKey = mlDsa44Total + signaturesCount * 1312;
  const xmssWithKey = xmssTotal + signaturesCount * 68;
  const slhDsaWithKey = slhDsaTotal + signaturesCount * 32;
  const falcon512FitsWithKey = falcon512WithKey <= 4096;
  const mlDsa44FitsWithKey = mlDsa44WithKey <= 4096;
  const xmssFitsWithKey = xmssWithKey <= 4096;
  const slhDsaFitsWithKey = slhDsaWithKey <= 4096;
  const keyNote = ` These sizes assume each public key is already stored on-chain. Carried in the transaction, Falcon-512 is ~${falcon512WithKey.toLocaleString()} B (${falcon512FitsWithKey ? "fits" : "over"}) and ML-DSA-44 ~${mlDsa44WithKey.toLocaleString()} B (${mlDsa44FitsWithKey ? "fits" : "over"}).`;

  const scheme = (name: string, signature: number, publicKey: number | null) => ({
    name,
    bytes: basePayloadWithoutSigs + signaturesCount * signature,
    bytesWithKey: publicKey === null ? null : basePayloadWithoutSigs + signaturesCount * (signature + publicKey),
  });
  const schemes = [
    scheme("Falcon-512 (666 B)", 666, 897),
    scheme("Winternitz, stateful (849 B)", 849, null),
    scheme("Vector XMSS, stateful (1,037 B)", 1037, null),
    scheme("ML-DSA-44 (2,420 B)", 2420, 1312),
    scheme("ML-DSA-65 (3,309 B)", 3309, 1952),
    scheme("RFC 8391 XMSS, stateful (~2,500 B)", 2500, 68),
    scheme("SLH-DSA-128s (7,856 B)", 7856, 32),
  ];
  const sizeTargets = [
    { bytes: 4096, label: "4,096 B", status: "live on Mainnet" },
    { bytes: 8192, label: "8,192 B", status: "targeted Jan 2027" },
    { bytes: 12288, label: "12,288 B", status: "targeted Feb 2027" },
  ];
  const inner = parsedTx.meta?.innerInstructions;
  const instructionTraceCount = Array.isArray(inner)
    ? (parsedTx.transaction.message.instructions?.length ?? 0) +
      inner.reduce((n, group) => n + (group.instructions?.length ?? 0), 0)
    : null;

  const v1HeaderLimitsNote =
    version === "2"
      ? "Transaction v2 (SIMD-0759) gives each signature a scheme, including ML-DSA-44. It runs on Edgenet, not on Mainnet, and does not support Address Lookup Tables."
      : version === "1"
      ? "Solana v1 (SIMD-0385) embeds compute units, loaded account data, heap, and priority fee directly in the message header (not as Compute Budget instructions) and does NOT support Address Lookup Tables (ALTs)."
      : version === "0"
        ? "Solana v0 supports Address Lookup Tables (ALTs) but is capped at 1,232 bytes. Migrating to v1 raises the cap to 4,096 bytes, though v1 does not support ALTs."
        : "Legacy transactions cap at 1,232 bytes and do not support ALTs. Migrating to v1 (SIMD-0385) raises the cap to 4,096 bytes (without ALTs).";

  const fitSummaryParts: string[] = [];
  if (falcon512Fits) fitSummaryParts.push(`Falcon-512 (~${falcon512Total.toLocaleString()} B)`);
  if (vectorWinternitzFits) fitSummaryParts.push(`Vector Winternitz (~${vectorWinternitzTotal.toLocaleString()} B)`);
  if (vectorXmssFits) fitSummaryParts.push(`Vector XMSS (~${vectorXmssTotal.toLocaleString()} B)`);
  if (mlDsa44Fits) fitSummaryParts.push(`ML-DSA-44 (~${mlDsa44Total.toLocaleString()} B)`);
  if (xmssFits) fitSummaryParts.push(`RFC 8391 XMSS (~${xmssTotal.toLocaleString()} B)`);

  const sizeNote = mlDsa44Fits
    ? `At ${wireBytes.toLocaleString()} wire bytes (${signaturesCount} signature${signaturesCount === 1 ? "" : "s"}), ${fitSummaryParts.join(", ")} fit within Solana's 4,096 B v1 cap. FIPS 205 SLH-DSA-128s (~${slhDsaTotal.toLocaleString()} B) exceeds 4,096 B and awaits Solana's planned 2027 size increases.`
    : falcon512Fits
      ? `At ${wireBytes.toLocaleString()} wire bytes (${signaturesCount} signature${signaturesCount === 1 ? "" : "s"}), compact PQ schemes fit inside Solana's 4,096 B v1 cap (${fitSummaryParts.join(", ")}), while FIPS 204 ML-DSA-44 (~${mlDsa44Total.toLocaleString()} B) and SLH-DSA-128s (~${slhDsaTotal.toLocaleString()} B) exceed 4,096 B. Note: v1 transactions do not support ALTs, so fitting ML-DSA-44 requires reducing static accounts, splitting instructions, or waiting for Solana's planned 2027 size increases.`
      : `At ${wireBytes.toLocaleString()} wire bytes (${signaturesCount} signature${signaturesCount === 1 ? "" : "s"}), even Falcon-512 (~${falcon512Total.toLocaleString()} B) exceeds Solana's current 4,096 B v1 limit without reducing static accounts or splitting instructions (v1 does not support ALTs).`;
  const pqcFitNote = signatureSchemes.includes("ML-DSA-44")
    ? `This ${wireBytes.toLocaleString()} B v2 transaction already carries ${signatureSchemes.join(" + ")} signatures. The table shows what its size would be with each scheme instead. v2 is not live on Mainnet.`
    : sizeNote + keyNote;

  // Build accounts list with pre/post lamports and RFC 8032 + SIMD-0376 curve classification
  const preBalances = parsedTx.meta?.preBalances ?? [];
  const postBalances = parsedTx.meta?.postBalances ?? [];
  const accounts: TxAccountEntry[] = [];
  const signers: WalletProfile[] = [];

  const staticKeys = parsedTx.transaction.message.accountKeys ?? [];
  for (let i = 0; i < staticKeys.length; i++) {
    const k = staticKeys[i];
    const addr = typeof k === "string" ? k : k.pubkey;
    const isSigner = typeof k !== "string" && Boolean(k.signer);
    const isWritable = typeof k !== "string" && Boolean(k.writable);
    const pre = preBalances[i] ?? null;
    const post = postBalances[i] ?? null;
    const delta = pre !== null && post !== null ? post - pre : null;
    const cls = classifyAccountLocal(addr, post ?? pre ?? 0, null, false);
    const curveStatus = inspectAddressCurveStatus(addr);

    accounts.push({
      address: addr,
      signer: isSigner,
      isFeePayer: i === 0,
      writable: isWritable,
      source: "static",
      onCurve: cls.onCurve,
      curveStatus,
      exposure: cls.exposure,
      preLamports: pre,
      postLamports: post,
      lamportDelta: delta,
      note: cls.note,
    });
    if (isSigner) {
      signers.push(cls);
    }
  }

  signatureSchemes.forEach((s, i) => {
    if (s !== "ML-DSA-44" || !accounts[i]) return;
    const note = "ML-DSA-44 typed signer (SIMD-0759): an off-curve address derived from a post-quantum public key.";
    accounts[i].note = note;
    const signer = signers.find((w) => w.address === accounts[i].address);
    if (signer) signer.note = note;
  });

  let idx = staticKeys.length;
  for (const addr of parsedTx.meta?.loadedAddresses?.writable ?? []) {
    const pre = preBalances[idx] ?? null;
    const post = postBalances[idx] ?? null;
    const delta = pre !== null && post !== null ? post - pre : null;
    const cls = classifyAccountLocal(addr, post ?? pre ?? 0, null, false);
    accounts.push({
      address: addr,
      signer: false,
      isFeePayer: false,
      writable: true,
      source: "loaded_writable",
      onCurve: cls.onCurve,
      curveStatus: inspectAddressCurveStatus(addr),
      exposure: cls.exposure,
      preLamports: pre,
      postLamports: post,
      lamportDelta: delta,
      note: cls.note,
    });
    idx++;
  }
  for (const addr of parsedTx.meta?.loadedAddresses?.readonly ?? []) {
    const pre = preBalances[idx] ?? null;
    const post = postBalances[idx] ?? null;
    const delta = pre !== null && post !== null ? post - pre : null;
    const cls = classifyAccountLocal(addr, post ?? pre ?? 0, null, false);
    accounts.push({
      address: addr,
      signer: false,
      isFeePayer: false,
      writable: false,
      source: "loaded_readonly",
      onCurve: cls.onCurve,
      curveStatus: inspectAddressCurveStatus(addr),
      exposure: cls.exposure,
      preLamports: pre,
      postLamports: post,
      lamportDelta: delta,
      note: cls.note,
    });
    idx++;
  }

  // Token balance deltas
  const tokenMap = new Map<
    string,
    {
      accountIndex: number;
      mint: string;
      owner: string | null;
      tokenProgram: string | null;
      preUiAmount: number;
      postUiAmount: number;
      decimals: number;
    }
  >();

  for (const tb of parsedTx.meta?.preTokenBalances ?? []) {
    const key = `${tb.accountIndex}:${tb.mint}`;
    tokenMap.set(key, {
      accountIndex: tb.accountIndex,
      mint: tb.mint,
      owner: tb.owner ?? null,
      tokenProgram: tb.programId ?? null,
      preUiAmount: tb.uiTokenAmount?.uiAmount ?? 0,
      postUiAmount: 0,
      decimals: tb.uiTokenAmount?.decimals ?? 0,
    });
  }
  for (const tb of parsedTx.meta?.postTokenBalances ?? []) {
    const key = `${tb.accountIndex}:${tb.mint}`;
    const existing = tokenMap.get(key);
    if (existing) {
      existing.postUiAmount = tb.uiTokenAmount?.uiAmount ?? 0;
      if (!existing.owner && tb.owner) existing.owner = tb.owner;
      if (!existing.tokenProgram && tb.programId)
        existing.tokenProgram = tb.programId;
    } else {
      tokenMap.set(key, {
        accountIndex: tb.accountIndex,
        mint: tb.mint,
        owner: tb.owner ?? null,
        tokenProgram: tb.programId ?? null,
        preUiAmount: 0,
        postUiAmount: tb.uiTokenAmount?.uiAmount ?? 0,
        decimals: tb.uiTokenAmount?.decimals ?? 0,
      });
    }
  }

  const tokenDeltas: TxTokenDelta[] = Array.from(tokenMap.values()).map((t) => ({
    ...t,
    deltaUiAmount: Number((t.postUiAmount - t.preUiAmount).toFixed(t.decimals)),
  }));

  // Instructions & CPI trace + SPL Memo v1/v2 UTF-8 extraction
  const MEMO_PROGRAMS = new Set([
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
    "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
  ]);
  const memos: string[] = [];
  const tryCaptureMemo = (
    pid: string,
    parsed: { type?: string } | string | undefined,
    data: string | undefined,
  ) => {
    if (!MEMO_PROGRAMS.has(pid)) return;
    if (typeof parsed === "string" && parsed.length > 0) {
      memos.push(parsed);
      return;
    }
    if (typeof data === "string" && data.length > 0) {
      try {
        const text = Buffer.from(decodeBase58(data)).toString("utf8");
        if (text.length > 0) memos.push(text);
      } catch {
        // ignore non-base58 data
      }
    }
  };

  const instructions: TxInstructionEntry[] = [];
  const touchedProgramIds = new Set<string>();
  const innerByParent = new Map<
    number,
    Array<{
      programId?: string;
      parsed?: { type?: string } | string;
      data?: string;
      stackHeight?: number | null;
    }>
  >();
  for (const grp of parsedTx.meta?.innerInstructions ?? []) {
    innerByParent.set(grp.index, grp.instructions ?? []);
  }

  const topIxs = parsedTx.transaction.message.instructions ?? [];
  for (let i = 0; i < topIxs.length; i++) {
    const ix = topIxs[i];
    const pid = ix.programId ?? "unknown";
    if (isValidSolanaAddress(pid)) touchedProgramIds.add(pid);
    tryCaptureMemo(pid, ix.parsed, ix.data);
    const ixType = extractInstructionType(ix.parsed);
    const riskNote = HIGH_RISK_INSTRUCTIONS[ixType] ?? null;
    instructions.push({
      index: i + 1,
      depth: 0,
      programId: pid,
      programLabel:
        KNOWN_PROGRAMS[pid]?.label ?? `Program ${pid.slice(0, 6)}...${pid.slice(-4)}`,
      instructionType: ixType,
      isCpi: false,
      isHighRisk: Boolean(riskNote),
      riskNote,
    });

    for (const cpi of innerByParent.get(i) ?? []) {
      const cpiPid = cpi.programId ?? "unknown";
      if (isValidSolanaAddress(cpiPid)) touchedProgramIds.add(cpiPid);
      tryCaptureMemo(cpiPid, cpi.parsed, cpi.data);
      const cpiType = extractInstructionType(cpi.parsed);
      const cpiRisk = HIGH_RISK_INSTRUCTIONS[cpiType] ?? null;
      instructions.push({
        index: i + 1,
        depth: Math.max(1, (cpi.stackHeight ?? 2) - 1),
        programId: cpiPid,
        programLabel:
          KNOWN_PROGRAMS[cpiPid]?.label ??
          `Program ${cpiPid.slice(0, 6)}...${cpiPid.slice(-4)}`,
        instructionType: cpiType,
        isCpi: true,
        isHighRisk: Boolean(cpiRisk),
        riskNote: cpiRisk,
      });
    }
  }

  // Live BPF Upgradeable Loader inspection of every touched program
  let programs: ProgramSecurityProfile[] = [];
  const progIdList = Array.from(touchedProgramIds).slice(0, 25);
  if (progIdList.length > 0) {
    try {
      const inspected = await inspectProgramsLive({
        programIds: progIdList,
        ...(req.network === "edgenet"
          ? { network: "custom" as const, rpcUrl }
          : { network: req.network, rpcUrl: req.rpcUrl }),
      });
      programs = inspected.programs;
    } catch {
      programs = [];
    }
  }

  // Build transaction-specific security & PQC findings
  const findings: SecurityFinding[] = [];

  if (isFailed) {
    findings.push({
      id: "tx-execution-failed",
      scope: "wallet",
      severity: "low",
      title: "Transaction failed on-chain",
      description:
        "This transaction reverted on-chain after consuming compute units and paying the transaction fee.",
      affectedAddress: signers[0]?.address ?? null,
      affectedLabel: `Slot ${parsedTx.slot}`,
      evidence: `Error: ${JSON.stringify(parsedTx.meta?.err)}; Fee: ${parsedTx.meta?.fee ?? 0} lamports; CU: ${parsedTx.meta?.computeUnitsConsumed ?? "unknown"}.`,
      standardRef: "Solana Runtime Execution",
      recommendation:
        "Inspect the instruction error and program logs below before retrying.",
    });
  }

  for (const s of signers) {
    if (s.onCurve) {
      findings.push({
        id: `tx-signer-ed25519-${s.address.slice(0, 8)}`,
        scope: "wallet",
        severity: "high",
        title: "Transaction authorized by an on-curve Ed25519 signer",
        description:
          "This transaction relied on a classical Ed25519 signature. On Solana, the signer's public key is permanently exposed on-chain at rest.",
        affectedAddress: s.address,
        affectedLabel: "Transaction Signer",
        evidence: `Signer ${s.address} (on-curve Ed25519); version=${version}, wireBytes=${wireBytes}.`,
        standardRef: "arXiv:2612.13694 / NIST FIPS 204",
        recommendation:
          "Plan migration to off-curve PDA governance and audited NIST FIPS 204 (ML-DSA) authorization once supported by Solana v1 transactions.",
      });
    }
  }

  for (const ix of instructions) {
    if (ix.isHighRisk && ix.riskNote) {
      findings.push({
        id: `tx-high-risk-ix-${ix.index}-${ix.instructionType}`,
        scope: "token",
        severity: "high",
        title: `Sensitive instruction executed: ${ix.instructionType} (${ix.programLabel})`,
        description: ix.riskNote,
        affectedAddress: ix.programId,
        affectedLabel: ix.programLabel,
        evidence: `Instruction #${ix.index} (${ix.isCpi ? "CPI" : "top-level"}) invoked ${ix.instructionType} on ${ix.programId}.`,
        standardRef: "Solana Account & Authority Hygiene",
        recommendation:
          "Verify that this authority/delegate change was intentional and revoke any unnecessary permissions.",
      });
    }
  }

  for (const p of programs) {
    if (p.isUpgradeable && p.upgradeAuthorityOnCurve === true) {
      findings.push({
        id: `tx-prog-eoa-${p.programId.slice(0, 8)}`,
        scope: "program",
        severity: "critical",
        title: `Touched program ${p.label} is upgradeable by a single on-curve Ed25519 key`,
        description: p.pqcNote,
        affectedAddress: p.programId,
        affectedLabel: p.label,
        evidence: `Upgrade authority ${p.upgradeAuthority} is on-curve Ed25519; last deploy slot ${p.lastDeploySlot ?? "unknown"}.`,
        standardRef: "Solana BPF Upgradeable Loader / arXiv:2612.13694",
        recommendation:
          "Prefer immutable programs or programs controlled by an off-curve multisig/governance PDA.",
      });
    } else if (p.isUpgradeable) {
      findings.push({
        id: `tx-prog-upg-${p.programId.slice(0, 8)}`,
        scope: "program",
        severity: "medium",
        title: `Touched program ${p.label} is upgradeable`,
        description: p.pqcNote,
        affectedAddress: p.programId,
        affectedLabel: p.label,
        evidence: `Upgrade authority ${p.upgradeAuthority ?? "present"} (off-curve PDA); last deploy slot ${p.lastDeploySlot ?? "unknown"}.`,
        standardRef: "Solana BPF Upgradeable Loader",
        recommendation:
          "Verify the governing multisig threshold and timelock for this program.",
      });
    }
  }

  // If Blueshift Vector is invoked, inspect touched static accounts for Vector PQ headers
  const touchesVector = touchedProgramIds.has(VECTOR_PROGRAM_ID);
  if (touchesVector) {
    try {
      const staticAddrs = accounts
        .filter((a) => a.source === "static")
        .map((a) => a.address)
        .slice(0, 20);
      if (staticAddrs.length > 0) {
        const multi = await rpcCall<{
          value: Array<{ owner: string; data?: [string, string] } | null>;
        }>(rpcUrl, "getMultipleAccounts", [staticAddrs, { encoding: "base64" }]);
        for (let i = 0; i < staticAddrs.length; i++) {
          const acc = multi?.value?.[i];
          if (acc && acc.owner === VECTOR_PROGRAM_ID && acc.data?.[0]) {
            const vec = decodeVectorAccountHeader(acc.data[0]);
            if (vec) {
              findings.push({
                id: `tx-vector-account-${staticAddrs[i].slice(0, 8)}`,
                scope: "pqc_standard",
                severity: vec.isPostQuantum ? "info" : "medium",
                title: `Blueshift Vector account (${vec.schemeName}) detected`,
                description: vec.isPostQuantum
                  ? `This transaction interacts with a Blueshift Vector post-quantum account configured for ${vec.schemeName}${vec.nextLeaf !== null ? ` (next XMSS leaf #${vec.nextLeaf})` : ""}. Note: Solana's fee payer (account #0) still relies on Ed25519 until base-layer PQ migration lands.`
                  : `This transaction interacts with a Blueshift Vector account using classical ${vec.schemeName}.`,
                affectedAddress: staticAddrs[i],
                affectedLabel: `Vector · ${vec.schemeName}`,
                evidence: `scheme=${vec.schemeByte} (${vec.schemeName}), bump=${vec.bump}, feePayer=${accounts[0]?.address ?? "unknown"}.`,
                standardRef: "Blueshift Vector / Anza Fee-Payer Exposure",
                recommendation:
                  "Keep the Ed25519 fee-payer balance minimal when relaying post-quantum Vector transactions.",
              });

              if (isFailed && vec.isStateful) {
                findings.push({
                  id: `tx-vector-leaf-burn-${staticAddrs[i].slice(0, 8)}`,
                  scope: "pqc_standard",
                  severity: "high",
                  title: `Stateful ${vec.schemeName} signature burned on failed transaction`,
                  description:
                    "A broadcast Winternitz or XMSS signature exposes its one-time key/leaf even when the transaction fails or expires on-chain. Re-signing a different digest with the same key or leaf reduces target-sum forgery to ~2^45 Keccak-256 hashes (within GPU-farm reach).",
                  affectedAddress: staticAddrs[i],
                  affectedLabel: `Vector · ${vec.schemeName}`,
                  evidence: `Transaction failed on-chain (slot ${parsedTx.slot}) while touching stateful Vector account ${staticAddrs[i]}.`,
                  standardRef: "Blueshift Vector Stateful Hash-Based Security",
                  recommendation:
                    "Never sign a different digest with the same Winternitz key or XMSS leaf. Only rebroadcast the exact original bytes or advance to a fresh persisted key/leaf.",
                });
              }
            }
          }
        }
      }
    } catch {
      // Best-effort live inspection; never fail transaction analysis
    }
  }

  // Flag SIMD-0376 small-order torsion or non-canonical encoding anomalies on any non-sentinel account (or any signer)
  for (const acc of accounts) {
    if (
      (!SENTINEL_ADDRESSES[acc.address] || acc.signer) &&
      (acc.curveStatus === "small_order_torsion" ||
        acc.curveStatus === "non_canonical_encoding")
    ) {
      findings.push({
        id: `tx-simd0376-${acc.address.slice(0, 8)}`,
        scope: "account",
        severity: acc.signer ? "critical" : "high",
        title:
          acc.curveStatus === "small_order_torsion"
            ? "Account is an Ed25519 small-order torsion point (SIMD-0376 rejected)"
            : "Account uses a non-canonical Ed25519 encoding (SIMD-0376 rejected)",
        description:
          "SIMD-0376 (agave#10289) explicitly rejects small-order torsion points and non-canonical y >= P encodings in Ed25519 signature verification.",
        affectedAddress: acc.address,
        affectedLabel: acc.signer ? "Transaction Signer" : "Touched Account",
        evidence: `curveStatus=${acc.curveStatus}, signer=${acc.signer}.`,
        standardRef: "SIMD-0376 / RFC 8032",
        recommendation:
          "Reject non-canonical or small-order Ed25519 public keys in off-chain and on-chain verification logic.",
      });
    }
  }

  // Flag custom ECC precompile verification (bridges / custom auth)
  for (const pid of touchedProgramIds) {
    if (pid === ED25519_PRECOMPILE_ID || pid === SECP256K1_PRECOMPILE_ID) {
      findings.push({
        id: `tx-ecc-precompile-${pid.slice(0, 8)}`,
        scope: "program",
        severity: "medium",
        title: `Custom on-chain ECC verification via ${KNOWN_PROGRAMS[pid]?.label ?? pid}`,
        description:
          "This transaction invokes a native elliptic-curve signature verification precompile. Per Anza's PQ guidance, programs verifying signatures directly (such as bridges or custom relayers) are NOT automatically upgraded when Solana's base account model switches to post-quantum signing.",
        affectedAddress: pid,
        affectedLabel: KNOWN_PROGRAMS[pid]?.label ?? pid,
        evidence: `Precompile ${pid} invoked in transaction ${signature.slice(0, 12)}...`,
        standardRef: "Anza PQ Guidance / SIMD-0376",
        recommendation:
          "Verify whether the calling protocol has a post-quantum verifier upgrade plan (Falcon-512, ML-DSA, or SIMD-0579 Keccak-p1600).",
      });
    }
    if (pid === VOTE_PROGRAM_ID || pid === STAKE_PROGRAM_ID) {
      findings.push({
        id: `tx-consensus-prog-${pid.slice(0, 8)}`,
        scope: "pqc_standard",
        severity: "info",
        title: `Consensus-layer ${KNOWN_PROGRAMS[pid]?.label ?? pid} invoked (Quantumglow scope)`,
        description:
          "Stake and Vote transactions touch Solana's consensus-relevant identity layer, targeted for Phase 2 Quantumglow migration (BLS12-381 to hash-based Ax) by the end of 2027.",
        affectedAddress: pid,
        affectedLabel: KNOWN_PROGRAMS[pid]?.label ?? pid,
        evidence: `Program ${pid} invoked in slot ${parsedTx.slot}.`,
        standardRef: "Solana Quantumglow (End of 2027)",
        recommendation:
          "List your stake and vote authorities ahead of Quantumglow. Do not register anything yet: the PQ key registry is an unaudited demo.",
      });
    }
  }

  findings.push({
    id: "tx-pqc-sizing",
    scope: "pqc_standard",
    severity: mlDsa44FitsWithKey ? "info" : falcon512Fits ? "low" : "medium",
    title: mlDsa44Fits && !mlDsa44FitsWithKey
      ? "ML-DSA-44 fits v1 only if its public key is already stored on-chain"
      : mlDsa44Fits
      ? "Transaction fits Falcon-512, Vector XMSS, and ML-DSA-44 under v1 (4,096 B)"
      : falcon512Fits
        ? "Transaction fits Falcon-512 & Vector XMSS under v1, but exceeds 4,096 B for ML-DSA-44"
        : "Transaction payload exceeds 4,096 B v1 budget even for Falcon-512",
    description: pqcFitNote,
    affectedAddress: null,
    affectedLabel: `v${version} · ${wireBytes} B wire size`,
    evidence: `wireBytes=${wireBytes}, signatures=${signaturesCount}, Falcon-512=${falcon512Total} B, Vector XMSS=${vectorXmssTotal} B, ML-DSA-44=${mlDsa44Total} B, SLH-DSA-128s=${slhDsaTotal} B, supportsAlt=${supportsAlt}.`,
    standardRef: "NIST FIPS 204 / 205 / 206 / SIMD-0385 (4,096 B v1)",
    recommendation: mlDsa44Fits
      ? "This payload fits compact and ML-DSA-44 post-quantum signatures inside Solana's 4,096 B v1 format."
      : "Note that Solana v1 does NOT support Address Lookup Tables (ALTs). Reduce static accounts, split account-heavy instructions, use Falcon-512 (666 B), or plan for Solana's 2027 transaction size increases.",
  });

  if (signatureSchemes.includes("ML-DSA-44")) {
    // The sizing text above is about replacing Ed25519 signatures; this one already did.
    const sizing = findings.find((f) => f.id === "tx-pqc-sizing")!;
    Object.assign(sizing, {
      severity: "info",
      title: "Signed with ML-DSA-44 in a v2 transaction",
      description: pqcFitNote,
      evidence: `wireBytes=${wireBytes}, signatureSchemes=${signatureSchemes.join(",")}.`,
      standardRef: "NIST FIPS 204 / SIMD-0759",
      recommendation: "Use this to inspect the format. A test-cluster transaction says nothing about Mainnet protection.",
    });
  }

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

  return {
    scannedAt: new Date().toISOString(),
    network: req.network,
    rpcEndpoint: sanitizeRpcLabel(req.network, rpcUrl),
    signature,
    slot: parsedTx.slot,
    blockTime: parsedTx.blockTime ?? null,
    version,
    status: isFailed ? "failed" : "success",
    errorMessage: isFailed ? JSON.stringify(parsedTx.meta?.err) : null,
    feeLamports: parsedTx.meta?.fee ?? 0,
    computeUnitsConsumed: parsedTx.meta?.computeUnitsConsumed ?? null,
    signaturesCount,
    signatureSchemes,
    pqcFit: {
      schemes,
      sizeTargets,
      accountCount: accounts.length,
      accountLimit: 64,
      instructionTraceCount,
      instructionTraceLimit: 64,
      wireBytes,
      wireEstimated: !rawWireTx?.transaction?.[0],
      txLimitBytes,
      remainingBytes,
      supportsAlt,
      falcon512Fits,
      vectorWinternitzFits,
      vectorXmssFits,
      mlDsa44Fits,
      xmssFits,
      slhDsaFits,
      falcon512FitsWithKey,
      mlDsa44FitsWithKey,
      xmssFitsWithKey,
      slhDsaFitsWithKey,
      v1HeaderLimitsNote,
      note: pqcFitNote,
    },
    signers,
    accounts,
    tokenDeltas,
    programs,
    instructions,
    findings,
    logs: parsedTx.meta?.logMessages ?? [],
    memos,
  };
}

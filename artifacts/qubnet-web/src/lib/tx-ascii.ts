import { mixedFit } from "./mixed-fit";
import type { TransactionAnalyzeResponse } from "@workspace/api-client-react";
import { fmtNum, short } from "@/lib/format";

export type AsciiMode = "fingerprint" | "packet" | "flow" | "memo";
export type AsciiCharset = "blueprint" | "blocks" | "minimal";

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map<string, number>();
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP.set(BASE58_ALPHABET[i], i);
}

function decodeBase58Bytes(input: string): Uint8Array {
  let leadingZeros = 0;
  while (leadingZeros < input.length && input[leadingZeros] === "1") {
    leadingZeros++;
  }
  let value = 0n;
  for (let i = 0; i < input.length; i++) {
    const digit = BASE58_MAP.get(input[i]);
    if (digit === undefined) return new Uint8Array(64);
    value = value * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  bytes.reverse();
  const out = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[leadingZeros + i] = bytes[i];
  return out;
}

const CHARSETS: Record<AsciiCharset, string[]> = {
  blueprint: [" ", ".", "o", "+", "=", "*", "B", "O", "X", "@", "%", "&", "#", "/", "^"],
  blocks: [" ", "·", "░", "░", "▒", "▒", "▓", "▓", "█", "█", "▓", "▒", "░", "┼", "╬"],
  minimal: [" ", ".", ":", "-", "=", "+", "*", "#", "%", "@", "W", "M", "8", "&", "$"],
};

function padCenter(text: string, width: number, fill = "-"): string {
  const label = ` ${text} `;
  if (label.length >= width) return label.slice(0, width);
  const left = Math.floor((width - label.length) / 2);
  const right = width - label.length - left;
  return fill.repeat(left) + label + fill.repeat(right);
}

function padRight(text: string, width: number): string {
  if (text.length >= width) return text.slice(0, width);
  return text + " ".repeat(width - text.length);
}

/**
 * Mode 1: Deterministic Drunken Bishop (OpenSSH RandomArt) seeded directly
 * from the transaction's 64-byte Base58-decoded signature + slot bytes.
 */
export function renderFingerprintAscii(
  tx: TransactionAnalyzeResponse,
  charset: AsciiCharset,
): string {
  const W = 49;
  const H = 19;
  const grid: number[][] = Array.from({ length: H }, () => Array(W).fill(0));
  const sigBytes = decodeBase58Bytes(tx.signature);

  // Mix slot into seed stream so identical fallback bytes never collide
  const stream = new Uint8Array(sigBytes.length + 8);
  stream.set(sigBytes, 0);
  let slotNum = BigInt(tx.slot);
  for (let i = 0; i < 8; i++) {
    stream[sigBytes.length + i] = Number(slotNum & 0xffn);
    slotNum >>= 8n;
  }

  let x = Math.floor(W / 2);
  let y = Math.floor(H / 2);
  const startX = x;
  const startY = y;

  for (let i = 0; i < stream.length; i++) {
    let b = stream[i];
    for (let step = 0; step < 4; step++) {
      const dir = b & 0x03;
      b >>= 2;
      const dx = dir & 1 ? 1 : -1;
      const dy = dir & 2 ? 1 : -1;
      x = Math.max(0, Math.min(W - 1, x + dx));
      y = Math.max(0, Math.min(H - 1, y + dy));
      grid[y][x] = Math.min(14, grid[y][x] + 1);
    }
  }
  const endX = x;
  const endY = y;

  const palette = CHARSETS[charset];
  const innerW = W;
  const header = `+${padCenter(`QUBNET TX FINGERPRINT | v${tx.version}`, innerW)}+`;
  const lines: string[] = [header];

  for (let row = 0; row < H; row++) {
    let line = "";
    for (let col = 0; col < W; col++) {
      if (row === startY && col === startX) {
        line += "S";
      } else if (row === endY && col === endX) {
        line += "E";
      } else {
        line += palette[Math.min(grid[row][col], palette.length - 1)];
      }
    }
    lines.push(`|${line}|`);
  }

  const onCurve = tx.accounts.filter((a) => a.onCurve).length;
  const pda = tx.accounts.filter((a) => a.exposure === "OFF_CURVE_PDA").length;
  const statusTag = tx.status.toUpperCase();
  const f1 = `SIG  ${short(tx.signature, 10)}   SLOT ${tx.slot.toLocaleString()}`;
  const f2 = `SIZE ${tx.pqcFit.wireBytes} B / ${tx.pqcFit.txLimitBytes} B   STATUS ${statusTag}`;
  const f3 = `KEYS ${onCurve} ON-CURVE | ${pda} PDA | ${tx.programs.length} PROG`;
  const f4 = `PQC  FALCON:${tx.pqcFit.falcon512Fits ? "OK" : "NO"}  XMSS:${tx.pqcFit.vectorXmssFits ? "OK" : "NO"}  ML-DSA:${tx.pqcFit.mlDsa44FitsWithKey ? "OK" : tx.pqcFit.mlDsa44Fits ? "KEY-ON-CHAIN" : "NO"}`;

  lines.push(`+${"-".repeat(innerW)}+`);
  lines.push(`| ${padRight(f1, innerW - 2)} |`);
  lines.push(`| ${padRight(f2, innerW - 2)} |`);
  lines.push(`| ${padRight(f3, innerW - 2)} |`);
  lines.push(`| ${padRight(f4, innerW - 2)} |`);
  lines.push(`+${padCenter("READ-ONLY | LIVE SOLANA RPC", innerW)}+`);

  return lines.join("\n");
}

/**
 * Mode 2: Exact Wire-Packet Byte Map & Post-Quantum Signature Budget Grid.
 * Each cell represents 16 bytes of Solana's transaction packet budget.
 */
export function renderPacketMapAscii(
  tx: TransactionAnalyzeResponse,
  charset: AsciiCharset,
): string {
  const limit = tx.pqcFit.txLimitBytes; // 1232 or 4096
  const bytesPerCell = limit === 4096 ? 16 : 8;
  const totalCells = Math.ceil(limit / bytesPerCell);
  const cols = 32;
  const rows = Math.ceil(totalCells / cols);

  const sigBytes = tx.signaturesCount * 64;
  const staticCount = tx.accounts.filter((a) => a.source === "static").length;
  const acctBytes = Math.min(
    Math.max(0, tx.pqcFit.wireBytes - sigBytes),
    staticCount * 32,
  );
  const ixBytes = Math.max(0, tx.pqcFit.wireBytes - sigBytes - acctBytes);

  const sigCells = Math.max(1, Math.round(sigBytes / bytesPerCell));
  const acctCells = Math.round(acctBytes / bytesPerCell);
  const ixCells = Math.max(
    ixBytes > 0 ? 1 : 0,
    Math.round(tx.pqcFit.wireBytes / bytesPerCell) - sigCells - acctCells,
  );

  const sym =
    charset === "blocks"
      ? { sig: "█", acct: "▓", ix: "▒", free: "·" }
      : charset === "minimal"
        ? { sig: "#", acct: "=", ix: "+", free: "." }
        : { sig: "S", acct: "A", ix: "I", free: "." };

  const innerW = cols + 18;
  const lines: string[] = [
    `+${padCenter(`WIRE-PACKET BYTE MAP | ${tx.pqcFit.wireBytes} B / ${limit} B`, innerW)}+`,
    `| ${padRight(`1 cell = ${bytesPerCell} B  [${sym.sig}] Sig (${sigBytes} B) [${sym.acct}] Keys (${acctBytes} B) [${sym.ix}] Ix (${ixBytes} B)`, innerW - 2)} |`,
    `+${"-".repeat(innerW)}+`,
  ];

  let cellIdx = 0;
  for (let r = 0; r < rows; r++) {
    const offset = String(r * cols * bytesPerCell).padStart(4, "0");
    let rowStr = "";
    for (let c = 0; c < cols; c++) {
      if (cellIdx >= totalCells) {
        rowStr += " ";
      } else if (cellIdx < sigCells) {
        rowStr += sym.sig;
      } else if (cellIdx < sigCells + acctCells) {
        rowStr += sym.acct;
      } else if (cellIdx < sigCells + acctCells + ixCells) {
        rowStr += sym.ix;
      } else {
        rowStr += sym.free;
      }
      cellIdx++;
    }
    const pct = Math.min(
      100,
      Math.round(((r + 1) * cols * bytesPerCell * 100) / limit),
    );
    lines.push(
      `| 0x${offset}  ${rowStr}  ${String(pct).padStart(3, " ")}% |`,
    );
  }

  // PQC Signature Fit Bars against 4,096 B v1 cap
  const baseNoSigs = Math.max(0, tx.pqcFit.wireBytes - sigBytes);
  const mix=mixedFit(tx.pqcFit.wireBytes);
  const schemes = [
    { name: "Ed25519    ", total: tx.pqcFit.wireBytes, fits: true },
    { name: "Falcon-512 ", total: baseNoSigs + tx.signaturesCount * 666, fits: tx.pqcFit.falcon512Fits },
    { name: "Winternitz ", total: baseNoSigs + tx.signaturesCount * 849, fits: tx.pqcFit.vectorWinternitzFits },
    { name: "Vector XMSS", total: baseNoSigs + tx.signaturesCount * 1037, fits: tx.pqcFit.vectorXmssFits },
    { name: "ML-DSA-44  ", total: baseNoSigs + tx.signaturesCount * 2420, fits: tx.pqcFit.mlDsa44Fits },
    { name: "Falcon+ML44", ...mix },
    { name: "SLH-DSA128s", total: baseNoSigs + tx.signaturesCount * 7856, fits: tx.pqcFit.slhDsaFits },
  ];

  lines.push(`+${padCenter("PQC SIGNATURE FIT vs 4,096 B v1 CAP", innerW)}+`);
  const barW = 18;
  for (const s of schemes) {
    const filled = Math.min(barW, Math.max(1, Math.round((s.total / 4096) * barW)));
    const bar =
      (s.fits ? "#" : "!").repeat(filled) + "-".repeat(barW - filled);
    const badge = s.fits ? "FITS" : "OVER";
    const row = `${s.name} [${bar}] ${String(s.total).padStart(5, " ")} B ${badge}`;
    lines.push(`| ${padRight(row, innerW - 2)} |`);
  }
  lines.push(
    `| ${padRight(`Mix: ${tx.pqcFit.wireEstimated?'est. ':''}wire + 3086 B; ${Math.abs(mix.remaining)} B ${mix.fits?'left':'over'}`,innerW-2)} |`,
    `| ${padRight('Native sigs kept; excludes verifier overhead',innerW-2)} |`,
    `| ${padRight('Bars assume public keys are stored on-chain', innerW - 2)} |`,
    `| ${padRight(`Carrying keys: ML-DSA-44 ${baseNoSigs + tx.signaturesCount * 3732} B ${tx.pqcFit.mlDsa44FitsWithKey ? "FITS" : "OVER"}`, innerW - 2)} |`,
    `+${padCenter(tx.pqcFit.supportsAlt ? "v0 | ALTs SUPPORTED" : "v1 / LEGACY | NO ALTs", innerW)}+`,
  );

  return lines.join("\n");
}

/**
 * Mode 3: ASCII Box-Drawing CPI Call Tree & SOL/Token Balance Flow Diagram.
 */
export function renderFlowTreeAscii(tx: TransactionAnalyzeResponse): string {
  const innerW = 64;
  const lines: string[] = [
    `+${padCenter(`TX FLOW & CPI TREE | SLOT ${tx.slot.toLocaleString()}`, innerW)}+`,
    `| ${padRight(`SIG: ${tx.signature.slice(0, 44)}...`, innerW - 2)} |`,
    `| ${padRight(`VER: v${tx.version}   STATUS: ${tx.status.toUpperCase()}   FEE: ${tx.feeLamports.toLocaleString()} lamports   CU: ${tx.computeUnitsConsumed?.toLocaleString() ?? "n/a"}`, innerW - 2)} |`,
    `+${padCenter("SOL & TOKEN BALANCE FLOW", innerW)}+`,
  ];

  const outflows = tx.accounts.filter((a) => (a.lamportDelta ?? 0) < 0).slice(0, 6);
  const inflows = tx.accounts.filter((a) => (a.lamportDelta ?? 0) > 0).slice(0, 6);

  if (outflows.length === 0 && inflows.length === 0) {
    lines.push(`| ${padRight("No net SOL lamport deltas recorded.", innerW - 2)} |`);
  } else {
    for (const o of outflows) {
      const tag = o.isFeePayer ? "[FEE PAYER]" : o.signer ? "[SIGNER]   " : "[ACCT]     ";
      const sol = fmtNum((o.lamportDelta ?? 0) / 1e9, 6);
      lines.push(
        `| ${padRight(`(-) ${tag} ${short(o.address, 6)}  -->  ${sol} SOL`, innerW - 2)} |`,
      );
    }
    lines.push(
      `| ${padRight(`    [NETWORK]   Fee Burn/Validator  -->  +${fmtNum(tx.feeLamports / 1e9, 6)} SOL`, innerW - 2)} |`,
    );
    for (const inf of inflows) {
      const curve = inf.onCurve ? "on-curve" : "PDA";
      const sol = fmtNum((inf.lamportDelta ?? 0) / 1e9, 6);
      lines.push(
        `| ${padRight(`(+) [RECV]      ${short(inf.address, 6)} (${curve})  <--  +${sol} SOL`, innerW - 2)} |`,
      );
    }
  }

  if (tx.tokenDeltas.length > 0) {
    lines.push(`+${padCenter(`TOKEN DELTAS (${tx.tokenDeltas.length})`, innerW)}+`);
    for (const td of tx.tokenDeltas.slice(0, 6)) {
      const sign = td.deltaUiAmount > 0 ? "+" : "";
      const row = `MINT ${short(td.mint, 5)}  OWNER ${short(td.owner ?? "unknown", 5)}  ${sign}${fmtNum(td.deltaUiAmount, td.decimals)}`;
      lines.push(`| ${padRight(row, innerW - 2)} |`);
    }
  }

  lines.push(`+${padCenter(`INSTRUCTION & CPI CALL TREE (${tx.instructions.length})`, innerW)}+`);
  const progRisk = new Map(tx.programs.map((p) => [p.programId, p]));
  const shown = tx.instructions.slice(0, 18);
  for (let i = 0; i < shown.length; i++) {
    const ix = shown[i];
    const isLast = i === shown.length - 1;
    const indent = ix.depth > 0 ? "|  ".repeat(Math.min(ix.depth - 1, 4)) + (isLast ? "`--> " : "|--> ") : `[${ix.index}] `;
    const p = progRisk.get(ix.programId);
    const mut = p?.isImmutable ? "IMMUT" : p?.isUpgradeable ? (p.upgradeAuthorityOnCurve ? "UPG-EOA!" : "UPG-PDA") : "";
    const flag = ix.isHighRisk ? " [SENSITIVE]" : "";
    const row = `${indent}${ix.programLabel} :: ${ix.instructionType}${mut ? ` (${mut})` : ""}${flag}`;
    lines.push(`| ${padRight(row, innerW - 2)} |`);
  }
  if (tx.instructions.length > shown.length) {
    lines.push(
      `| ${padRight(`... +${tx.instructions.length - shown.length} more instruction(s)`, innerW - 2)} |`,
    );
  }

  lines.push(`+${padCenter("QUBNET | STRICTLY READ-ONLY", innerW)}+`);
  return lines.join("\n");
}

/**
 * Mode 4: On-Chain SPL Memo v1/v2 UTF-8 & Embedded ASCII Art Decoder.
 * Renders multi-line SPL Memo payloads verbatim inside a crisp pure-ASCII frame.
 */
export function renderMemoAscii(tx: TransactionAnalyzeResponse): string {
  const memos = tx.memos ?? [];
  const maxMemoLine = memos.reduce((max, m) => {
    for (const line of m.replace(/\r\n/g, "\n").split("\n")) {
      if (line.length > max) max = line.length;
    }
    return max;
  }, 0);
  const innerW = Math.min(96, Math.max(64, maxMemoLine + 4));

  const lines: string[] = [
    `+${padCenter(`ON-CHAIN SPL MEMO / EMBEDDED ASCII | SLOT ${tx.slot.toLocaleString()}`, innerW)}+`,
    `| ${padRight(`SIG: ${tx.signature.slice(0, Math.min(48, innerW - 10))}...`, innerW - 2)} |`,
    `| ${padRight(`VER: v${tx.version}   MEMOS FOUND: ${memos.length}   STATUS: ${tx.status.toUpperCase()}`, innerW - 2)} |`,
  ];

  if (memos.length === 0) {
    lines.push(`+${"-".repeat(innerW)}+`);
    lines.push(`| ${padRight("No SPL Memo v1/v2 UTF-8 payload found in this transaction.", innerW - 2)} |`);
    lines.push(`| ${padRight("", innerW - 2)} |`);
    lines.push(`| ${padRight("To embed ASCII art (e.g., an ASCII cat) on-chain on Solana,", innerW - 2)} |`);
    lines.push(`| ${padRight("invoke SPL Memo v2 (MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr)", innerW - 2)} |`);
    lines.push(`| ${padRight("with UTF-8 instruction data (~566 B legacy / ~3,500+ B in v1).", innerW - 2)} |`);
  } else {
    for (let idx = 0; idx < memos.length; idx++) {
      const m = memos[idx].replace(/\r\n/g, "\n");
      const byteLen = new TextEncoder().encode(m).length;
      lines.push(
        `+${padCenter(`MEMO #${idx + 1} (${byteLen} UTF-8 BYTES)`, innerW)}+`,
      );
      for (const rawLine of m.split("\n")) {
        // Strip non-printable control chars (keep spaces & printable UTF-8)
        const clean = rawLine.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "");
        if (clean.length <= innerW - 2) {
          lines.push(`| ${padRight(clean, innerW - 2)} |`);
        } else {
          for (let pos = 0; pos < clean.length; pos += innerW - 2) {
            lines.push(`| ${padRight(clean.slice(pos, pos + innerW - 2), innerW - 2)} |`);
          }
        }
      }
    }
  }

  lines.push(`+${padCenter("QUBNET | READ-ONLY SPL MEMO DECODER", innerW)}+`);
  return lines.join("\n");
}

export function renderTxAscii(
  tx: TransactionAnalyzeResponse,
  mode: AsciiMode,
  charset: AsciiCharset,
): string {
  if (mode === "packet") return renderPacketMapAscii(tx, charset);
  if (mode === "flow") return renderFlowTreeAscii(tx);
  if (mode === "memo") return renderMemoAscii(tx);
  return renderFingerprintAscii(tx, charset);
}

/**
 * Renders the monospace ASCII block onto an HTML5 Canvas and triggers a PNG download.
 */
export function downloadAsciiPng(ascii: string, filename: string): void {
  const lines = ascii.split("\n");
  const maxCols = Math.max(...lines.map((l) => l.length), 40);
  const fontSize = 15;
  const lineHeight = 20;
  const charWidth = 9.2;
  const padX = 28;
  const padY = 26;

  const canvas = document.createElement("canvas");
  canvas.width = Math.ceil(maxCols * charWidth + padX * 2);
  canvas.height = Math.ceil(lines.length * lineHeight + padY * 2);

  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  // Obsidian blueprint card background
  ctx.fillStyle = "#0e1116";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  // Subtle accent border
  ctx.strokeStyle = "#263040";
  ctx.lineWidth = 2;
  ctx.strokeRect(4, 4, canvas.width - 8, canvas.height - 8);

  ctx.font = `${fontSize}px "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace`;
  ctx.textBaseline = "top";

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("+")) {
      ctx.fillStyle = "#ff5b2e";
    } else if (line.includes("OVER") || line.includes("UPG-EOA!") || line.includes("FAILED")) {
      ctx.fillStyle = "#ff6b6b";
    } else if (line.includes("FITS") || line.includes("IMMUT") || line.includes("SUCCESS")) {
      ctx.fillStyle = "#3dd9a4";
    } else {
      ctx.fillStyle = "#e6edf3";
    }
    ctx.fillText(line, padX, padY + i * lineHeight);
  }

  const link = document.createElement("a");
  link.download = filename;
  link.href = canvas.toDataURL("image/png");
  link.click();
}

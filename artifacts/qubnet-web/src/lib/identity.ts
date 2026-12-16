import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  concatBytes,
  bytesToHex,
  utf8ToBytes as text,
} from "@noble/hashes/utils.js";
import { base58, base64 } from "@scure/base";
import { z } from "zod";
import type { MainnetEvidence } from "@workspace/api-client-react";
const version = "Qubnet identity v1";
const address = z
  .string()
  .min(32)
  .max(44)
  .refine((s) => base58.decode(s).length === 32);
const schema = z
  .object({
    version: z.literal(version),
    network: z.literal("solana:mainnet"),
    algorithm: z.literal("ML-DSA-44"),
    wallet: address.nullable(),
    publicKey: z.string().max(1800),
    nonce: z.string().regex(/^[a-f0-9]{32}$/),
    message: z.string().max(500),
    walletSignature: z.string().max(100).nullable(),
    signature: z.string().max(3300),
    program: address.nullable(),
    authority: address.nullable(),
  })
  .strict();
export type Proof = z.infer<typeof schema>;
export const newKey = () => ml_dsa44.keygen();
export const digest = (b: Uint8Array) => bytesToHex(sha256(b));
export function draft(
  key: Uint8Array,
  wallet: string | null,
  message: string,
  program: string,
  authority: string,
): Proof {
  if (Boolean(program) !== Boolean(authority))
    throw Error("Enter both public addresses or leave both blank.");
  return schema.parse({
    version,
    network: "solana:mainnet",
    algorithm: "ML-DSA-44",
    wallet,
    publicKey: base64.encode(key),
    nonce: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
    message,
    walletSignature: null,
    signature: "",
    program: program || null,
    authority: authority || null,
  });
}
export function challenge(p: Proof) {
  return text(
    [
      version,
      "Solana Mainnet · proof of association only. No transfer or account permissions.",
      `Wallet: ${p.wallet ?? "none"}`,
      `ML-DSA-44 SHA-256: ${digest(base64.decode(p.publicKey))}`,
      `Nonce: ${p.nonce}`,
      `Program: ${p.program ?? "none"}`,
      `Authority: ${p.authority ?? "none"}`,
      `Note: ${JSON.stringify(p.message)}`,
    ].join("\n"),
  );
}
const intent = (p: Proof) =>
  sha256(concatBytes(challenge(p), text(p.walletSignature ?? "")));
function payload(p: Proof) {
  return p.program && p.authority
    ? concatBytes(
        text("qubnet-solana-v1-mldsa44-auth-v1"),
        base58.decode(p.program),
        base58.decode(p.authority),
        new Uint8Array(8),
        Uint8Array.of(32, 0, 0, 0),
        intent(p),
      )
    : concatBytes(text("qubnet-local-identity-v1"), intent(p));
}
export function signProof(p: Proof, secret: Uint8Array) {
  return verifyProof({
    ...p,
    signature: base64.encode(ml_dsa44.sign(payload(p), secret)),
  });
}
export function verifyProof(raw: unknown) {
  const p = schema.parse(raw),
    pk = base64.decode(p.publicKey),
    sig = base64.decode(p.signature);
  if (
    Boolean(p.program) !== Boolean(p.authority) ||
    Boolean(p.wallet) !== Boolean(p.walletSignature) ||
    p.walletSignature === "" ||
    pk.length !== 1312 ||
    sig.length !== 2420 ||
    !ml_dsa44.verify(sig, payload(p), pk)
  )
    throw Error("Invalid ML-DSA-44 record.");
  if (
    p.wallet &&
    p.walletSignature &&
    !ed25519.verify(
      base58.decode(p.walletSignature),
      challenge(p),
      base58.decode(p.wallet),
      { zip215: false },
    )
  )
    throw Error("Invalid wallet signature.");
  return p;
}
export const memo = (p: Proof) =>
  "qubnet:identity:v1:" + digest(text(JSON.stringify(verifyProof(p))));
const memoProgram = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
// Fixed legacy message: only a single Memo instruction, no transfers or writable accounts beyond the payer.
export function memoTx(p: Proof, blockhash: string) {
  if (!p.wallet) throw Error("A wallet proof is required.");
  const data = text(memo(p)),
    hash = base58.decode(blockhash);
  if (hash.length !== 32 || data.length >= 128)
    throw Error("Invalid memo parameters.");
  return concatBytes(
    Uint8Array.of(1),
    new Uint8Array(64),
    Uint8Array.of(1, 0, 1, 2),
    base58.decode(p.wallet),
    base58.decode(memoProgram),
    hash,
    Uint8Array.of(1, 1, 0, data.length),
    data,
  );
}
export function bundle(p: Proof) {
  verifyProof(p);
  if (!p.program || !p.authority) throw Error("Missing verifier addresses.");
  return {
    program: p.program,
    authority: p.authority,
    counter: 0,
    register: base64.encode(
      concatBytes(
        Uint8Array.of(4),
        base64.decode(p.publicKey),
        Uint8Array.of(0),
      ),
    ),
    authorize: base64.encode(
      concatBytes(
        Uint8Array.of(5),
        new Uint8Array(8),
        base64.decode(p.signature),
        Uint8Array.of(32, 0),
        intent(p),
      ),
    ),
  };
}
export function matchReceipt(p: Proof, r: MainnetEvidence) {
  const hash = memo(p);
  if (
    p.wallet &&
    r.payer === p.wallet &&
    r.instructions.some(
      (i) => i.program === memoProgram && i.data === base64.encode(text(hash)),
    )
  )
    return "Memo finalized · record hash only. ML-DSA verified locally, not by the memo program.";
  if (p.program && p.authority && r.owner === p.program && r.state) {
    const state = base64.decode(r.state),
      ix = bundle(p);
    if (
      state.length === 1324 &&
      state[0] === 1 &&
      new DataView(state.buffer, state.byteOffset).getBigUint64(4, true) > 0n &&
      base64.encode(state.slice(12)) === p.publicKey &&
      r.instructions.some(
        (i) =>
          i.program === p.program &&
          i.accounts[0] === p.authority &&
          i.data === ix.authorize,
      )
    )
      return "Finalized authorization matched · instruction, key and counter confirmed. User-supplied program code not independently authenticated.";
  }
  throw Error("This finalized transaction does not match the signed record.");
}

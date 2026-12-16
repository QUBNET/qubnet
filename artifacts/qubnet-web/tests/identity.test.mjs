// Run from qubnet-web with node --test tests/identity.test.mjs (Node 24+).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58, base64 } from "@scure/base";
import {
  newKey,
  signProof,
  verifyProof,
  draft,
  challenge,
  memo,
  memoTx,
  bundle,
  matchReceipt,
} from "../src/lib/identity.ts";
const key = newKey(),
  wallet = ed25519.keygen(),
  address = base58.encode(wallet.publicKey);
const program = base58.encode(crypto.getRandomValues(new Uint8Array(32))),
  authority = base58.encode(crypto.getRandomValues(new Uint8Array(32)));
function proof(bound = false) {
  const p = draft(
    key.publicKey,
    address,
    "Identity test",
    bound ? program : "",
    bound ? authority : "",
  );
  p.walletSignature = base58.encode(
    ed25519.sign(challenge(p), wallet.secretKey),
  );
  return signProof(p, key.secretKey);
}
test("local record roundtrip and tamper rejection", () => {
  const local = signProof(
    draft(key.publicKey, null, "test", "", ""),
    key.secretKey,
  );
  assert.deepEqual(verifyProof(JSON.parse(JSON.stringify(local))), local);
  assert.throws(() => verifyProof({ ...local, message: "changed" }));
  assert.throws(() => memoTx(local, program));
  const p = proof();
  assert.throws(() =>
    signProof(
      { ...p, walletSignature: base58.encode(new Uint8Array(64)) },
      key.secretKey,
    ),
  );
});
test("fixed single memo with matching wallet and hash", () => {
  const p = proof(),
    data = new TextEncoder().encode(memo(p)),
    tx = memoTx(p, program);
  assert.deepEqual([...tx.slice(165, 169)], [1, 1, 0, data.length]);
  assert.deepEqual(tx.slice(169), data);
  const receipt = {
    payer: address,
    instructions: [
      {
        program: base58.encode(tx.slice(101, 133)),
        data: base64.encode(data),
        accounts: [],
      },
    ],
  };
  assert.match(matchReceipt(p, receipt), /Memo finalized/);
  assert.throws(() => matchReceipt(proof(), receipt));
  assert.throws(() => matchReceipt(p, { ...receipt, payer: authority }));
});
test("Python SDK accepts browser-generated verifier instruction; counter and program must match", () => {
  const p = proof(true),
    ix = bundle(p);
  const result = spawnSync(
    "python",
    [
      "-c",
      `import sys,json,base64,base58
from qubnet_pqc import verify_authorize_ix
ix=json.load(sys.stdin)
assert verify_authorize_ix(base64.b64decode(ix['authorize']),base64.b64decode(ix['register'])[1:-1],base58.b58decode(ix['program']),base58.b58decode(ix['authority']),0)`,
    ],
    {
      input: JSON.stringify(ix),
      encoding: "utf8",
      env: { ...process.env, PYTHONPATH: "../../sdk/python" },
    },
  );
  assert.equal(result.status, 0, result.stderr);
  const state = new Uint8Array(1324);
  state[0] = 1;
  state.set(key.publicKey, 12);
  const receipt = {
    owner: program,
    instructions: [{ program, accounts: [authority], data: ix.authorize }],
    state: base64.encode(state),
  };
  assert.throws(() => matchReceipt(p, receipt));
  state[4] = 1;
  receipt.state = base64.encode(state);
  assert.match(matchReceipt(p, receipt), /authorization matched/);
  assert.throws(() => matchReceipt(p, { ...receipt, owner: authority }));
});

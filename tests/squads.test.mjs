// Bundle with the API workspace's esbuild (platform=node) and run with node --test.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  decodePolicy,
  readPolicy,
  SQUADS,
  vaultAddress,
} from "../artifacts/api-server/src/lib/squads";
import {
  decodeBase58,
  VECTOR_PROGRAM_ID,
} from "../artifacts/api-server/src/lib/ed25519";
import { votingPolicy } from "../artifacts/qubnet-web/src/lib/quorum";
import { mixedFit } from "../artifacts/qubnet-web/src/lib/mixed-fit";
import { renderPacketMapAscii } from "../artifacts/qubnet-web/src/lib/tx-ascii";
const address = "11111111111111111111111111111111";
function fixture(rent = false) {
  const start = rent ? 132 : 100;
  const b = Buffer.alloc(132 + 4 * 33);
  createHash("sha256").update("account:Multisig").digest().copy(b, 0, 0, 8);
  b[94] = Number(rent);
  b[72] = 2;
  b.writeUInt32LE(3600, 74);
  b[start - 4] = 4;
  const base = Buffer.from("58" + "66".repeat(31), "hex");
  const other = Buffer.from(base);
  other[31] |= 128;
  [
    base,
    ...[0, 1].map((i) => decodeBase58(vaultAddress(address, i))),
    other,
  ].forEach((k, i) => {
    b.set(k, start + i * 33);
    b[start + i * 33 + 32] = i === 3 ? 5 : 7;
  });
  return { owner: SQUADS, data: [b.toString("base64"), "base64"] };
}
test("rent collector options, vote-only count, unknowns and timelock", () => {
  for (const rent of [true, false]) {
    const p = decodePolicy(address, fixture(rent));
    assert.equal(p.timeLock, 3600);
    const q = votingPolicy(p);
    assert.equal(q.voters, 3);
    assert.equal(q.classical, 1);
    assert.equal(q.unknown, 2);
    assert.equal(q.label, "Quorum unresolved");
    p.members[3].permissions = 7;
    assert.equal(votingPolicy(p).label, "Classical quorum possible");
  }
});
test("rejects invalid records and vault indices", () => {
  assert.equal(decodePolicy(address, { ...fixture(), owner: address }), null);
  assert.equal(
    decodePolicy(address, { owner: SQUADS, data: ["", "base64"] }),
    null,
  );
  assert.throws(() => vaultAddress(address, 256));
  assert.notEqual(vaultAddress(address, 1), vaultAddress(address, 0));
});
test("mixed families, non-voter exclusion and incomplete lookups", async () => {
  const p = await readPolicy(
    address,
    fixture(),
    async (keys) =>
      keys.map((_, i) => ({
        owner: VECTOR_PROGRAM_ID,
        data: [String(i), "base64"],
      })),
    (i) => ({ schemeName: "test", isPostQuantum: true, isStateful: i === "1" }),
  );
  const q = votingPolicy(p);
  assert.equal(q.minimum, 1);
  assert.equal(q.hash, 1);
  assert.equal(q.lattice, 1);
  const missing = await readPolicy(address, fixture(), async () => {
    throw Error("offline");
  });
  assert.equal(missing.partial, true);
  assert.equal(votingPolicy(missing).minimum, 0);
});
test("mixed packet estimate retains native signatures and shows exact limit in ASCII", () => {
  for (const wireBytes of [1010, 1011]) {
    const mix = mixedFit(wireBytes);
    assert.equal(mix.fits, wireBytes === 1010);
    assert.equal(mix.total, 3086 + wireBytes);
    const text = renderPacketMapAscii(
      {
        accounts: [],
        signaturesCount: 1,
        pqcFit: { wireBytes, txLimitBytes: 4096 },
      },
      "minimal",
    );
    assert.match(
      text,
      wireBytes === 1010
        ? /Falcon\+ML44.*4096 B FITS/
        : /Falcon\+ML44.*4097 B OVER/,
    );
  }
});

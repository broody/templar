/** Ephemeral synthetic account, no RPC or external keys. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadOutis } from "./session.mjs";

const { sdk, core, session060 } = await loadOutis(process.argv[2]);
const fixture = JSON.parse(readFileSync(0, "utf8"));
const key = sdk.SessionKey.generate();
const pool = BigInt(fixture.pool);
const agent = BigInt(fixture.agent);
const { id, register, payment } = session060({
  pool, agent, chainId: BigInt(fixture.chain), keyGuid: key.guid,
  expiresAt: 1789977600n + 86400n, feeLimit: 100n,
});
const empty = { maxAmount: 0n, maxPricePerUnit: 0n };
const args = {
  key, calldata: fixture.args.map(BigInt), nonce: 0n,
  bounds: { l1Gas: empty, l2Gas: { maxAmount: 7n, maxPricePerUnit: 1n }, l1DataGas: empty },
  // The fast test substitutes bytes. The native run carries the verified payment proof.
  proof: { data: fixture.proof ?? "AA==", facts: fixture.facts.map(BigInt) },
};
const { hash, invoke } = payment(args);
assert.equal(invoke.proof, args.proof.data);
assert.deepEqual(invoke.proof_facts.map(BigInt), args.proof.facts);
assert.deepEqual(invoke.calldata.map(BigInt), [1n, pool, core.selector("agent_pay"), 36n, ...args.calldata]);
const changed = [...args.proof.facts];
changed[8] ^= 1n;
assert.notEqual(hash, payment({ ...args, proof: { ...args.proof, facts: changed } }).hash);
assert.throws(() => payment({ ...args, key: sdk.SessionKey.generate() }));
const words = [id, ...register.calldata, hash, ...invoke.calldata.map(BigInt),
  BigInt(invoke.signature.length), ...invoke.signature.map(BigInt)];
process.stdout.write(words.join("\n") + "\n");

/** Check actual proof bytes against the exact facts used by Foundry and the session SDK. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const { verify_prove_result } = createRequire(import.meta.url)(
  resolve(process.argv[2], "js/node/os_wasm_probe.js"));
const proof = readFileSync(process.argv[3], "base64");
const { facts, swapped } = JSON.parse(readFileSync(0, "utf8"));
function verify(proof_facts) {
  verify_prove_result(JSON.stringify({ proof, proof_facts }));
}
assert.equal(facts.length, 9);
verify(facts);
const changedBlock = "0x" + (BigInt(facts[5]) ^ 1n).toString(16);
assert.throws(() => verify(facts.with(5, changedBlock)));
assert.throws(() => verify(facts.with(8, swapped)));

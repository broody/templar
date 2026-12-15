/** Two synthetic Sierra 1.10 accounts in one empty 0.14.4 block. No network fallback. */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [sdk, prover, artifacts] = process.argv.slice(2);
const { hash } = createRequire(resolve(sdk, "packages/agent/package.json"))("starknet");
const { TxSession } = createRequire(import.meta.url)(resolve(prover, "js/node/os_wasm_probe.js"));
const { buildOsInput } = await import(pathToFileURL(resolve(prover, "js/tx-driver.mjs")));
const hex = (x) => "0x" + BigInt(x).toString(16);
const tag = (s) => "0x" + Buffer.from(s, "ascii").toString("hex");
const { computePedersenHash: pedersen, computePoseidonHash: poseidon,
  computePoseidonHashOnElements: many } = hash;
const prime = (1n << 251n) + 17n * (1n << 192n) + 1n;
const read = (file) => JSON.parse(readFileSync(file, "utf8"));

function statement(name) {
  const base = resolve(artifacts, "templar_b2s_pool_" + name.toUpperCase() + "Statement");
  const sierra = read(base + ".contract_class.json");
  const casm = read(base + ".compiled_contract_class.json");
  assert.deepEqual(sierra.sierra_program.slice(0, 3), ["0x1", "0xa", "0x0"]);
  const cls = hex(hash.computeSierraContractClassHash(sierra));
  const compiled = hex(hash.computeCompiledClassHashBlake(casm));
  const address = hex(hash.calculateContractAddressFromHash(tag("TEMPLAR_F2_TEST"), cls, [], 0n));
  return { sierra, casm, identity: { cls, compiled, address } };
}

// The two keys share a prefix, a single binary fork and two suffixes. Zero-length
// edges disappear. Each membership path contains only the requested branch.
function trie(entries, hash2) {
  const [[a, x], [b, y]] = entries.map(([k, v]) => [BigInt(k), v])
    .sort(([l], [r]) => l < r ? -1 : 1);
  assert(0n < a && a < b && b < 1n << 251n);
  const suffix = (a ^ b).toString(2).length - 1;
  const mask = (1n << BigInt(suffix)) - 1n;
  function edge(child, bits, length) {
    if (!length) return [];
    assert(0n <= bits && bits < 1n << BigInt(length));
    const node_hash = hex((BigInt(hash2(child, bits)) + BigInt(length)) % prime);
    return [{ node_hash, node: { child, path: hex(bits), length } }];
  }
  const low = edge(x, a & mask, suffix);
  const high = edge(y, b & mask, suffix);
  const left = low[0]?.node_hash ?? x;
  const right = high[0]?.node_hash ?? y;
  const fork = { node_hash: hex(hash2(left, right)), node: { left, right } };
  const top = [...edge(fork.node_hash, a >> BigInt(suffix + 1), 250 - suffix), fork];
  return { root: top[0].node_hash, proof(key) {
    assert(BigInt(key) === a || BigInt(key) === b);
    return [...top, ...(BigInt(key) === a ? low : high)];
  } };
}

const accounts = { f1: statement("f1"), f2: statement("f2") };
const pair = Object.values(accounts).map((a) => a.identity);
const classes = trie(pair.map(({ cls, compiled }) =>
  [cls, poseidon(tag("CONTRACT_CLASS_LEAF_V0"), compiled)]), poseidon);
const contracts = trie(pair.map(({ address, cls }) =>
  [address, pedersen(pedersen(pedersen(cls, 0), 0), 0)]), pedersen);

const gas = { price_in_fri: "0x1", price_in_wei: "0x1" };
const block = {
  status: "ACCEPTED_ON_L2", block_number: 100, parent_hash: tag("SYNTHETIC_PARENT"),
  sequencer_address: "0x321", timestamp: 1789977600, starknet_version: "0.14.4",
  new_root: many([tag("STARKNET_STATE_V0"), contracts.root, classes.root]),
  l1_da_mode: "CALLDATA", l1_gas_price: gas, l2_gas_price: gas, l1_data_gas_price: gas,
  state_diff_commitment: many([tag("STARKNET_STATE_DIFF0"), 0, 0, 0, 1, 0, 0, 0]),
  transaction_commitment: "0x0", event_commitment: "0x0", receipt_commitment: "0x0",
  transaction_count: 0, event_count: 0, state_diff_length: 0, transactions: [],
};
block.block_hash = many([tag("STARKNET_BLOCK_HASH1"), block.block_number, block.new_root,
  block.sequencer_address, block.timestamp, 0, block.state_diff_commitment,
  block.transaction_commitment, block.event_commitment, block.receipt_commitment,
  many([tag("STARKNET_GAS_PRICES0"), 1, 1, 1, 1, 1, 1]), tag(block.starknet_version),
  0, block.parent_hash]);

const global_roots = { block_hash: block.block_hash, contracts_tree_root: contracts.root,
  classes_tree_root: classes.root };
const anchor = { f1: pair[0], f2: pair[1], global_roots, block: block.block_number, root: block.new_root };
const { artifacts: _artifacts, ...pinned } = read(new URL("./shared-pins.json", import.meta.url));
assert.deepEqual(anchor, pinned);

function rpcFor({ sierra, casm, identity: { address, cls } }) {
  return async (method, p) => {
    if (method !== "starknet_getCompiledCasm") {
      assert.deepEqual(p.block_id, { block_number: block.block_number });
    }
    switch (method) {
      case "starknet_getBlockWithTxHashes":
        return block;
      case "starknet_getClass":
      case "starknet_getCompiledCasm":
        assert.equal(hex(p.class_hash), cls);
        return method === "starknet_getClass" ? sierra : casm;
      case "starknet_getNonce":
      case "starknet_getClassHashAt":
        assert.equal(hex(p.contract_address), address);
        return method === "starknet_getNonce" ? "0x0" : cls;
      case "starknet_getStorageProof":
        assert.deepEqual(p.class_hashes.map(hex), [cls]);
        assert.deepEqual(p.contract_addresses.map(hex), [address]);
        assert.deepEqual(p.contracts_storage_keys.map((q) =>
          [hex(q.contract_address), q.storage_keys]), [[address, []]]);
        return { global_roots, classes_proof: classes.proof(cls), contracts_proof: {
          nodes: contracts.proof(address),
          contract_leaves_data: [{ class_hash: cls, nonce: "0x0", storage_root: "0x0" }],
        }, contracts_storage_proofs: [[]] };
      default:
        throw new Error("unexpected local read " + method + JSON.stringify(p));
    }
  };
}

const zero = { max_amount: "0x0", max_price_per_unit: "0x0" };
for (const { key, words, output } of read(0)) {
  const account = accounts[key];
  const transaction = {
    type: "INVOKE", version: "0x3", sender_address: account.identity.address,
    calldata: [hex(words.length), ...words], signature: [], nonce: "0x0",
    resource_bounds: { l1_gas: zero, l2_gas: { ...zero, max_amount: hex(450000000) }, l1_data_gas: zero },
    tip: "0x0", paymaster_data: [], account_deployment_data: [],
    nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
  };
  const { session, osInputJson } = await buildOsInput({
    TxSession, rpc: rpcFor(account), chainId: "SN_SEPOLIA", transaction,
    blockNumber: block.block_number, simulate: false, placeholders: false,
  });
  assert(osInputJson);
  writeFileSync(output, osInputJson, { flag: "wx" });
  session.free();
}

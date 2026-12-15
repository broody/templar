/**
 * Offline Outis 0.6.0 adapter for the F2 sandbox. Only public calldata and proof facts
 * cross the wallet boundary. Never pass the private Cairo witness into this module.
 */
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

export async function loadOutis(checkout) {
  const pkg = (name) => pathToFileURL(resolve(checkout, "packages", name)).href;
  await import(pkg("typed-data/node/load.ts"));
  const { typedDataHash } = await import(pkg("typed-data/src/index.ts"));
  const sdk = await import(pkg("agent/dist/index.js"));
  const core = await import(pkg("agent/dist/core/index.js"));

  function session060({ agent, pool, chainId, keyGuid, expiresAt, feeLimit }) {
    const method = { contract: pool, selector: core.selector("agent_pay") };
    const session = {
      expiresAt, allowedMethods: [method], allowedMessages: [], spendingLimits: [],
      feeLimit: { amount: feeLimit, period: 0n }, metadata: "Templar F2", sessionKey: keyGuid,
    };
    // The adjacent SDK targets a different account ABI. 0.6.0 includes Pool in both
    // the typed hash and Serde. Set it to zero for ordinary session invokes.
    const typed = sdk.sessionTypedData(session, chainId);
    if (typed.types.Session.some(({ name }) => name === "Pool")) {
      throw new Error("Recheck native 0.6.0 support in this SDK version");
    }
    typed.types = { ...typed.types, Session: [...typed.types.Session, { name: "Pool", type: "ContractAddress" }] };
    typed.message.Pool = "0x0";
    const id = typedDataHash(agent, typed);
    const encoded = [...sdk.serializeSession(session), 0n];
    const register = {
      to: agent, selector: core.selector("register_session"),
      calldata: [...encoded, 1n, pool, method.selector, 0n],
    };

    function payment({ key, calldata, proof, nonce, bounds }) {
      if (key.guid !== keyGuid || calldata.length !== 36 || !proof.data || proof.facts.length !== 9) {
        throw new Error("Unexpected session key, calldata or proof shape");
      }
      const calls = [{ to: pool, selector: method.selector, calldata }];
      const tx = { chainId, sender: agent, calls, proof, nonce, bounds };
      const hash = core.invokeTransactionHash(tx);
      const { signer, r, s } = key.sign(sdk.sessionMessageHash(hash, id));
      const proofs = sdk.sessionProofs(session, calls);
      const signature = [
        0x73657373696f6en, 0x7472616e73616374696f6en, // 'session', 'transaction'
        ...encoded, 0n, signer.pubkey, r, s,
        BigInt(proofs.length), ...proofs.flatMap((p) => [BigInt(p.length), ...p]),
      ];
      return { hash, invoke: core.invokeTransaction(tx, "0x3", signature) };
    }
    return { id, register, payment };
  }
  return { sdk, core, session060 };
}

# F2 agent payments

**Local experiment only.** A controller can give an agent a lifetime spending
limit on a set of finalized notes, revoke the grant, and recover what remains.
Use a dedicated Outis 0.6.0 account with a session allowing only `agent_pay`.
Outis checks the session signature, method and fee budget. Templar checks
the note and allowance. An ERC20 balance check on the account cannot measure
a private transfer inside the pool.

This requires a **new pool**. [sandbox.py](sandbox.py) adds the
[interface](agents.cairo), [settlement logic](agent_pool.cairo) and a frozen
F2 proof route to a disposable copy of Pool V4. It checks each source anchor
before editing. The pinned F1 Cairo sources and existing Sepolia deployment
stay unchanged. Initialize F1 and then F2 before the first deposit. Verify
the adapter classes, statement identities and route parameters independently.

## Walkthrough

1. The controller generates a fresh, random 32-byte grant secret, independent
   of all wallet keys. Back it up with the terms and funding openings. Call
   `create_agent_grant` with the key ID, agent address, initial budget
   commitment and exclusive Unix expiry. The grant ID also binds the controller,
   chain, pool and token. It cannot be reset. Use a new secret for renewal.
   The pool only sees an opaque nonzero commitment at creation. Use
   [Grant.open_initial](../../wallet-formats/reference/agent.py) to check the
   intended positive limit against the authenticated ID before funding.
2. Fund [Grant.receiver](../../wallet-formats/reference/agent.py) with
   **unlabelled F1 outputs only**. A direct deposit or a note with review labels
   can strand funds. Even sealed labels must first be retired through F1.
   The receiver digest itself carries no public indication of this restriction.
   Before signing, call `grant.check_funding(secret, plan, outputs, expected_amount)`
   on the local F1 spend. It checks all three openings against the plan, rejects
   labels on grant outputs and returns the funded output indices. The funding
   amount can exceed the spending limit. This check covers the local plan only.
   Verify the grant, receipts, leaf positions and openings. Give the agent the
   dedicated secret, allowance opening and grant note openings. Keep the
   controller's F1 key and the recipient's decryption keys separate.
3. [vectors.py](vectors.py) registers a synthetic recipient, opens a contact
   from a separate payer account and publishes it before payment. These setup
   calls are outside the agent session. The recipient authenticates the
   contact and restores the delivered note against the published commitment.
4. [prepare](../../wallet-formats/reference/agent.py) creates an 84-word
   private witness and 36-word public call. Only the local prover gets the
   witness. The [statement](src/relation.cairo) proves one unlabelled input
   covers a positive payment and exact change, including a zero change leaf on
   full spend. It binds the grant, key, mode, height deadline, chain, pool,
   token, root, nullifier, budget transition, receipt, output commitments and
   delivery digests. The session signs the public call with the proof facts.
5. The pool checks caller, revocation, expiry, root and proof. It reads the
   prior commitment **from storage**, consumes the nullifier, replaces the
   commitment and appends both notes atomically. Two payments prepared against
   one allowance cannot both settle, even from different notes. Replay the
   winning receipt and re-prove the other payment if it still fits.
6. The controller may call `revoke_agent_grant`. Pending payments fail if
   revocation settles first. Settled payments stand. Revoke the Outis session
   separately to stop further fee use. The controller can call `recover_grant`
   with a fresh proof even after expiry, revocation or exhaustion. Recovery
   uses the same positional nullifier and leaves the allowance unchanged.
   Revoke first if racing the agent is a concern.

## Allowance and recovery

For grant secret `s` and remaining u128 allowance `r`, the public state is
`B(s,r) = PoseidonSpan('TMF2P_BUDGET', s.lo, s.hi, r)`. Payment proves
`0 < debit ≤ r` and the transition to `B(s,r − debit)`. An exhausted grant
retains a nonzero commitment. Recovery uses zero sentinels in the proof and
requires no allowance opening.

The indexed `AgentSettled` event carries the grant ID and eight data words.
The receipt adds the debit to a domain-separated Poseidon mask modulo the
Stark field. The mask binds the secret, grant, mode, input nullifier and
change commitment. Binding change separates competing amounts for one input.
Use `Settlement.decode` and `Budget.advance` to replay the receipts in order,
even for unfamiliar funding notes. Given an original opening, `recover_change`
also checks the nullifier and reconstructs the new value and rho against the
second commitment independently of the agent's ciphertext. Record the emitted
change position and fetch an updated Merkle path before spending it.

These are stateless helpers. The caller must authenticate successful events
from the correct pool on the canonical chain, persist the complete order,
handle rollback and compare the final commitment with pool storage. A masked
receipt alone does not authenticate a settlement.

## What stays visible

The limit, remaining balance and individual debit are omitted from public
calls and events. Both grant secret holders can read the entire receipt
history, including recovery. The grant ID, accounts, expiry, activity timing,
mode, commitments, positions and transaction links remain public. A public
F1 exit can reveal an amount, as it does in the example. Confidentiality
depends on high-entropy secrets, the masking construction and proof privacy.
There is no formal confidentiality proof.

All signers on the same account with the necessary permissions and openings
share the allowance. The pool cannot distinguish sessions on that account.
The tested session sets Outis's `pool` field to zero and lasts a day. Allow for
Outis's one-hour expiry margin. The Templar grant may expire earlier. Treat
the full allowance as discretionary. An agent can choose any destination,
pay itself or supply unusable delivery data. F2 has no direct withdrawal.
A recipient can subsequently withdraw through F1.

## Reproduce from the repository root

Use Scarb 2.18.0, Foundry 0.63.0 and Lean 4.36.0 for the default build. The
fast path computes simulated proof facts from the wallet and fixture identities.

```sh
python3 bench/b2s/f2/test_agent.py
python3 bench/b2s/f2/differential.py
python3 bench/b2s/f2/sandbox.py
(cd formal/lean && lake build Templar Tests F2Check && lake test)
```

For the full default suite build the [native F1 prerequisites](../../../docs/f1-native.md)
including the state fixture, virtual OS runner and Outis prover. The fixture
server needs loopback. All examples use public synthetic inputs. Proof
artifacts live only in temporary test directories.

```sh
RAYON_NUM_THREADS=8 python3 bench/b2s/f2/sandbox.py --prove --all
```

### Outis 0.6.0 with Sierra 1.10

Switch PATH to Scarb 2.22.0, Foundry 0.64.1, Universal Sierra Compiler 2.12.0,
Lean and Node 22.22. Use an adjacent Outis 0.6.0 checkout (`75b2f0f`) and a
built Outis agent checkout (`8a0f18a`, including typed-data WASM and agent dist).
The quick SDK test uses simulated facts and placeholder proof bytes.

```sh
python3 bench/b2s/f2/outis.py ../outis-contracts --sdk ../outis-agent
```

For **real proofs on a single synthetic block**, add the Outis prover
checkout (`9f83f96`) built with its `scripts/build-native.sh` and
`scripts/build-wasm.sh node`. This path needs the repository's `prove-outis`
binary and Rust nightly-2026-01-15 to link [os.rs](os.rs) against that native
build. It does not need a local RPC server or network access.

```sh
RAYON_NUM_THREADS=8 python3 bench/b2s/f2/outis.py ../outis-contracts \
  --sdk ../outis-agent --prover ../outis-wallet/prover-v031
```

[shared.py](shared.py) checks the fresh Sierra and CASM bytes against the
[F1 release](../results/f1-sierra110/pins.json) and [F2 fixture](shared-pins.json).
[shared_block.mjs](shared_block.mjs) recomputes class hashes, compiled class
hashes, addresses, both Patricia roots, the state root and an empty 0.14.4
block hash at height 100. It answers only the expected local reads. Both
statements execute against this same header using Outis TxSession. The block
contains the two statement accounts only. It has no network finality.

[replay.py](replay.py) derives the expected OS message and checks the native
proof against its exact output. [verify.mjs](verify.mjs) checks the resulting
nine facts with the Outis verifier and requires rejection of a changed block
hash and of a digest recomputed with the opposite statement tag.
[session.mjs](session.mjs) adapts the adjacent SDK's typed data, serialization
and signature prefix for 0.6.0. [sdk_fixture.mjs](sdk_fixture.mjs) checks that
the signed invoke preserves the payment proof and facts and that changing a
fact changes the hash. [sdk.cairo](sdk.cairo) recomputes the fixture's V3
transaction hash from the serialized call, fee bounds and verified facts
before exercising session validation, fee accounting and execution through
unmodified Outis. Substituting another payment's facts changes that hash.

Foundry simulates the owner self-call, transaction context including hash and
resource bounds, and network handoff of proof facts. Pool settlement runs in
Foundry separately from the statement block. The test does not broadcast,
establish fee sufficiency, or exercise live proof registration.

## Evidence and limits

A 350-unit deposit clears review. F1 funds two notes of 200 and 150 under a
100-unit grant. Competing payments of 60 and 41 are proved against that same
allowance. In either order only the first settles. After 60 settles, a new
40-unit payment exhausts the grant. It fails instead if revocation wins.
The recipient restores 60 and exits through F1. The controller recovers 140
in change and cannot recover the already spent second input.

Local runs on December 15, 2026 used public fixture keys and fixed inputs.
The step and byte counts describe the first 60-unit payment only.

| Test build | Native proofs verified | Foundry tests passed | OS steps | Proof bytes |
|---|---:|---:|---:|---:|
| Sierra 1.8, separate synthetic F1 and F2 block hashes | 7 | 317 | 117,749 | 236,591 |
| Sierra 1.10, shared synthetic block with Outis 0.6.0 | 7 | 9 targeted | 116,308 | 236,447 |

On Sierra 1.8 the previous public-amount payment took 107,435 OS steps. The
private allowance adds 10,314 steps (9.6%) in this fixture. These counts
do not measure end-to-end latency or network fees.

The [Lean model](../../../formal/lean/Templar/F2.lean) proves conservation of
note value, receipt arithmetic, the lifetime cap and remaining commitment,
mode-independent nullifiers, uniqueness of spends in a history, stale-payment
rejection and continued revocation after recovery. It assumes the intended
initial opening, binding of the compared commitment openings, an authenticated
caller, a verified statement and accepted roots. It does not model Outis or
prove confidentiality. Five valid witnesses and 95 rejection cases cross-check
the wallet, Cairo and Lean. The differential test caught Cairo normalizing
nonzero booleans. The statement now checks an explicit 0 or 1.

F2 has no compiled Sierra refinement proof. F1's existing refinement evidence
applies only to its pinned builds. Neither test run is an external audit.

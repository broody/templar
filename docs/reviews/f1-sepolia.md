# F1 payments and wallet recovery on Starknet Sepolia

2026-12-13 · [Test pool](https://sepolia.voyager.online/contract/0x773bd596e3efa71ce692e71ead430f1e5531e5c2b2e092bcdaaa339ff94e3fd) · [Addresses, classes, transactions and measurements](../../bench/b2s/results/f1-sepolia/report.json) · [Protocol](../provisional.md)

**Four native proofs settled on Sepolia.** Two private payments took place
before either deposit had a decision. After one deposit was flagged and the
other approved, Bob could withdraw 275 of his 300 test units. The remaining
25 stayed restricted under his key. A fresh scan recovered all three test
wallets and accounted for the full 600 units deposited.

## What happened on-chain

The test used a new single-token Pool V4 in F1 mode, a fixed routing adapter,
an F1 statement account and a test ERC20. Three test contracts registered
wallet entries for Alice, Bob and Carol. The payers published two encrypted
[contacts](https://sepolia.voyager.online/tx/0x5cfc706dec6ca6ec7d30a15eb35e74d971c116490ba124a64d012e3b31a6fd5).
Names, amounts inside private notes and the payment graph below come from the
synthetic wallets. The transaction links identify public settlement events.

| Block | Operation | Result |
|---:|---|---|
| 19586630 | [Deposit twice](https://sepolia.voyager.online/tx/0x15d22d15837b625f6c1d5ef6e1fa15c3a7a0bd793df31c175b8fab01ac4c964) | Alice deposited 350 from A and 250 from B. The second deposit crossed the shared 500-unit hourly threshold and needed the reviewer's endorsement. |
| 19586678 | [Pay Bob](https://sepolia.voyager.online/tx/0x6a57ea0e5e88904b3b465210f34ba3c1c63d5059d03228c749640c9bbae6600) | Bob received 350 from A and 50 from B. Alice kept 200 from B. |
| 19586697 | [Forward to Carol](https://sepolia.voyager.online/tx/0x583d6133acd91a22bbc2d063731c640e201d096e23647143156a4c1bf6058b9) | Carol received 75 from A and 25 from B. Bob kept 275 from A and 25 from B. |
| 19586702 | [Flag B](https://sepolia.voyager.online/tx/0x2ff8aae1f0731ccb1cb667c0d4ad7caac9b2a18735d9203dd944d20de742a23) | All 250 from B became restricted across the three wallets, 128 seconds after deposit. |
| 19586839 | [Approve A](https://sepolia.voyager.online/tx/0x12d765ccc9e13ab0f8ecdde684c20f52362633b972a1a803b2fecdd88a3254c) | The reviewer sealed A 12 seconds after the six-minute cutoff. |
| 19586861 | [Withdraw 275](https://sepolia.voyager.online/tx/0x3a7401c929e6786ebec67621d0a26138d3b41bc49a447ac29b8a5a775838141) | Bob's proof paid the public test account and returned the restricted 25 to Bob. |
| 19586885 | [Retain 25](https://sepolia.voyager.online/tx/0x1e7b4e457aae2e38680d37e84e06e33a8a4ff2d53d0b29fda2a9630611b29e4) | Bob spent that note into a new note under his own key with the same restriction and no decision evidence. |

## Recovery and accounting

A fresh process read 38 pool events from deployment block 19586418 through
19586885. It used the synthetic seeds, account index zero and public pool
parameters. It detected contacts, authenticated and decrypted notes,
recomputed commitments and matched spent nullifiers. The reconstructed note
root, decision root, five stream counts and five accumulators matched contract
reads at the final block. There were two contacts, 14 leaves including padding,
eight nullifiers and no open funding or asset registration events.

| Wallet | Final in pool | Flagged in pool | Withdrawn |
|---|---:|---:|---:|
| Alice | 0 | 200 | 0 |
| Bob | 0 | 25 | 275 |
| Carol | 75 | 25 | 0 |
| **Total** | **75** | **250** | **275** |

The pool's held amount and ERC20 balance both equaled 325. The test account
held 9,675 of its initial 10,000. The 250 flagged units still consumed
admission capacity. The reference wallet's default final-only policy declined
the pending 400-unit invoice. An explicit 400-unit provisional allowance
accepted it before the flag. Neither policy accepted the flagged invoice.

## Simulated failures and retry

These checks used the Sepolia node's simulation and estimation APIs. They
incurred no transaction fees.

| Condition | Rejection |
|---|---|
| Threshold-crossing deposit without endorsement | `GATE_ENDORSEMENT` |
| Approval before the cutoff | `GATE_CUTOFF` |
| Flag after the cutoff | `F1_TOO_LATE` |
| Old decision root | `F1_STALE` |
| Reuse of the last spend with a fresh transaction nonce | `NULLIFIER_USED` |

To isolate staleness from double spending, a historical simulation split
Carol's unspent 100 into 75 and 25 under her own key. The proof succeeded
at block 19586701 and failed at 19586702, the block containing the flag.
Rebuilding the decision paths and proof succeeded at 19586702. Only the
decision root changed in the pool calldata. The input, nullifiers, outputs,
deadlines and withdrawal fields stayed fixed. No retry was broadcast.

## Cost and evidence

| Operation | Native proving | Proof bytes | Receipt L2 gas | Fee in test STRK |
|---|---:|---:|---:|---:|
| Pay Bob | 5.420 s | 229,426 | 87,916,140 | 2.0248 |
| Forward to Carol | 5.345 s | 230,018 | 87,460,947 | 2.0143 |
| Partial withdrawal | 5.589 s | 230,528 | 87,778,430 | 2.0146 |
| Same-owner retention | 5.344 s | 231,600 | 86,675,974 | 1.9825 |

These are single desktop runs of the Outis 0.3.1 native prover with 16 Rayon
threads. Timing excludes witness preparation, state reads, OS execution,
verification and settlement. The four proof transactions cost 8.0362 test
STRK. All 24 successful transactions together cost 138.6723 test STRK,
including 127.2278 for six class declarations. These are testnet observations.

The Lean executable and wallet matched on each spend's binding and message
digest. Each proof verified locally against the reconstructed OS output.
The verifier rejected a changed digest, a flipped proof byte and truncation.
The harness checked all nine proof facts and simulated each signed request
before submitting it. The node returned successful receipts and matching
signatures, nonces, sender and calldata. Its transaction lookup omitted
proof facts, so the facts were checked against the submitted requests.

## Scope and build

- The Sepolia gateway rejected Sierra 1.8. The deployed contracts used the
  sources at `57ec095` built with Scarb 2.22.0 (Sierra 1.10). All 311 pool
  tests passed in an isolated build after regenerating the class-bound F1
  replay fixture and adjusting its block and expiry. A [follow-up offline
  check](f1-qualification.md) reproduced the four class hashes and matched
  the selected statement and pool equations to the Lean definitions.
- One test operator controlled the funding account, screener and both role
  helpers. The six-minute window and gate limits were chosen for this exercise.
  The pilot leaves flagged amounts permanently restricted. No real assets
  were used.
- The test checked registry commitments and state through one node. Independent
  storage authentication, separate operators, live outage and deposit burst
  exercises, device integration and external review remain open. The
  deployment exercised F1 only. Standard R0 and P1 remain separate work.

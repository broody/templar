# Mergeable notes with indefinite revocation

Research handoff · 2026-12-13 · Pool V4 baseline `d65c65d`

**Start here on the next machine.** Can a recipient merge value from different deposits,
restore the wallet from seed and later separate exactly the amount affected by a new flag,
without learning which public deposits funded the payment? Keep proving local. No global
viewing key, threshold decryption of wallet histories or routine disclosure to a provider.

The next task is to write a privacy analysis and a worked example for **indefinite** checks.
The [previous study](../../docs/reviews/mergeable-provenance-research.md) also considers a
finite review window. Keep that as a fallback. No window, new note format or change to V4
has been approved. No provenance circuit exists yet.

## Reproduce the starting point

Run from the repository root with Python 3.10+ and the standard library.

```sh
python3 -I bench/provenance/model.py
python3 -I bench/provenance/check.py
```

Expect 12 passing tests. The two-output solver covers 11,240 amounts across 1,348 ordered
input pairs. The planner with change bound to the owner covers 8,330 payable amounts across
2,401 pairs. These are small synthetic cases. The [model](model.py) can see every origin,
trusts the registry and assumes the change belongs to the payer. It checks accounting only.

- Set `window=None` for indefinite eligibility. No amount matures in this mode. It currently
  models **internal payments only**. Specify how an exit consumes approved amounts before
  testing withdrawals. A flag can restrict future use inside the pool. It cannot recall an exit.
- `K=2` means at most two distinct labeled amounts per note. The [three-output result](../../docs/reviews/mergeable-provenance-research.md#three-outputs-even-after-a-flag)
  covers two inputs, one owner, one asset, one payee, freely divisible integer amounts, no
  extra fees and a payment within the eligible balance and u128 limit. A recipient can get
  two notes. More than two distinct origins can still require multiple notes.
- The [V4 relation](../b2s/cairo/relation/src/spend.cairo) uses two inputs and two outputs
  and checks aggregate value. [ADR-0031](../../docs/adr/0031-screening-and-mergeable-notes.md)
  covers admission alone. Neither enforces the research model.

## First experiment on the next machine

Start with `test_merge_split_then_flag` in [check.py](check.py). That fixture uses seven
days. Repeat it with `window=None` and a flag after day seven. Alice merges 350 A and
250 B, pays Bob 400 and keeps 200. Bob restores from seed and authenticated public history
after Alice goes offline and B is flagged. Run both allocations. Seed recovery is part of
the new experiment, outside the existing Python model.

| What the payment committed to | Bob can still spend | Bob must retain | Alice must retain |
|---|---:|---:|---:|
| 350 A + 50 B | 350 | 50 | 200 |
| 150 A + 250 B | 150 | 250 | 0 |

For each approach, write down exactly what Alice sends, what Bob recovers, what a provider
publishes, what the next proof checks and what each party can infer. Repeat with an additional
private hop before the flag. Verify that each holder can spend the unaffected portion and
that all restricted portions still sum to 250. Include missing updates, an offline receiver,
an unavailable provider and an attempted payment under an obsolete policy root.

**Test the privacy limit first.** If the only public change names deposit B and Bob's available
balance falls by 50, Bob can infer a connection to B. Even freshly randomized handles cannot
hide that inference. Separate privacy before a flag from what the change in spendability
necessarily reveals afterwards. Test whether two recipients can recognize the same origin
before a flag, and what a provider colluding with a recipient or relayer could learn. Compare
histories that have the same visible amounts, timing and permitted status changes.

| Candidate | Question the worked example must answer |
|---|---|
| Stable opaque labels, the accounting baseline | Who can match two receipts or link a handle to its deposit? |
| Fresh commitments per hop with updatable private witnesses | How does an offline recipient refresh eligibility without a stable visible identifier or a per-note lookup? |
| Recursive proofs plus a committed map of origins to amounts | Where does the next holder get the exact split and fresh evidence after the sender disappears? How do storage and work grow? |
| Finite window with a final decision | Which later flags become unenforceable? What happens if a decision never arrives? |

Use the [literature and information bound](../../docs/reviews/mergeable-provenance-research.md#can-recursive-proofs-remove-the-cap)
as a starting point. Account separately for proof bytes, recipient data, public history,
update traffic and any trusted service. A short proof about yesterday's policy does not
establish today's eligibility. Flag any new cryptographic assumptions against Templar's
post-quantum goals.

**First deliverable** — save the comparison, concrete message flows, unavoidable disclosures
and a recommendation in `docs/reviews/indefinite-provenance.md`. A counterexample that rules
out a candidate is useful. If all candidates fail, identify the smallest concession needed
before spending time on proofs.

## Follow-up work if a candidate survives

1. **Isolated Cairo prototype.** Follow [AGENTS.md](../../AGENTS.md) for independent math
   review before cryptographic implementation and again after. Keep experiments under
   `bench/provenance/`. Prove exact per-origin conservation, same spending authority for
   held change, fresh policy binding and correct recovery. Check what fits in the
   [wallet format](../../docs/wallet-formats-spec.md#64-plaintext-layout). Old wallets
   ignore the 140-byte extension. Spending rules require a new note type.
2. **Measure on the larger machine.** Use [the pinned tools](../b2s/.tool-versions) and
   [baseline commands](../b2s/README.md#building-and-running-tests). Compare R0 2/2,
   2/3 with padding alone and 2/3 with provenance on the same host. Record hardware,
   versions, threads, peak memory, proving time, Blake compressions, payload size and gas.
   Run timed workloads in isolation. [Existing results](../b2s/README.md#proving) are
   reference measurements. The phone target is 3,276 Blake compressions.
3. **Replay a year of wallet activity.** Compare 1, 7 and 30 days with indefinite checks
   for consumers, merchants, payroll, unsolicited dust and DeFi returns. Track fragmented
   balances, one-proof payments, retries, restricted amounts and restore cost. Treat external
   value routes as unsupported until their accounting and source of funds are defined.
4. **Decide the policy.** Establish what evidence accepting services need, review delays and
   false positives, and define appeals, outages and exit rights with counsel. Decide whether
   indefinite exclusion justifies the continuing provider power and privacy cost. Record the
   decision separately from the benchmark.

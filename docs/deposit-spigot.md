# Pool V4 deposit spigot

Experimental single-asset initializer · 2026-12-13 · [Cairo interface](../bench/b2s/pool/src/spigot.cairo) · [Pool implementation](../bench/b2s/pool/src/pool_v4.cairo) · [Lean model](../formal/lean/Templar/Spigot.lean)

**The spigot controls new funding.** A new pool can require every funder to obtain an expiring grant and share the same admission limits. Approval and capacity are checked before custody. The deposit immediately issues an ordinary spendable note. No additional waiting period applies to the funder.

**In admission-only mode, review tracks capacity only.** An unresolved deposit counts against an outstanding limit even if the holder withdraws immediately. The reviewer cannot freeze an admitted ordinary note. This implements the entry control from the [spigot study](reviews/deposit-spigot.md).

The [F1 pilot](provisional.md) uses the same gate with a separate initializer and spend relation.
It adds limited retroactive exclusion, positive approvals and wallet preferences.
The [F1 lifetime proof](reviews/f1-lifetime.md) relates each consumed grant to
one deposit origin and tracks the charge through review and payment. The
[F1 entry checks](reviews/f1-correspondence.md) compare these transitions
with Pool V4 on both compiler profiles. The rest
of this document describes the admission-only pilot.

## Choose a deployment once

The owner calls either the existing `initialize` for standard V4 or `initialize_gated(r0_verifier, p1_verifier, config)` for the pilot. Both share the empty-tree and one-time checks. The gated initializer starts at version 1 in normal mode. There is no switch or migration after initialization. Check the deployment, `GateConfigured` event and `get_gate_config()` before use. The standard path returns a zero configuration and `get_usage()` rejects it.

The immutable `GateConfig` pins one ERC20 token, a screener, an independent reviewer, a guardian, two pairs of ordinary and hard limits, the outstanding limit, review duration and approval lifetime. Token and role addresses are nonzero and distinct from each other and the pool. Actual operator independence is an external assumption. Amounts are positive u128 quantities in the token's smallest units. Each ordinary threshold must be strictly below its hard ceiling. Durations are positive u64 seconds. All successful gate mutations check nondecreasing block timestamps. There are no production defaults.

Gated pools decline other ERC20s, both NFT receiver paths and all `apply_spend_with_invoke` calls including COMPUTE. Batch NFT receipt remains disabled. No unsolicited token transfer creates a credit. Standard R0 transfers, P1 settlement and exits use the existing verifier paths. The gate adds no note fields, private status queries or wallet accumulator streams. The existing verifier governance and token trust assumptions still apply.

## Admission sequence

1. Build the ordinary deposit locally. The public `Request` contains the exact funding caller, amount, 256-bit inner digest and the existing delivery digest of the ten-felt ciphertext. Pool and token are implicit in the contract and configuration.
2. The screener calls `authorize_deposit(request, expected_version, expires)` after its checks. It returns a fresh pool-wide serial. Expiry is exclusive and no later than the current timestamp plus `approval_ttl`. Replacing the same request issues a new serial and clears any endorsement. A grant reserves no capacity.
3. When required, the reviewer independently checks the same terms and calls `endorse_deposit(request, serial)`. Either screening role can revoke an unconsumed grant by exact request and serial. Inspect `get_grant(request)` with the current version and clock. Stored grants can be expired or stale.
4. The authorized funder approves the token allowance and calls the existing `deposit(token, amount, inner, ciphertext)`. Under the pool lock the contract validates the current grant and limits, consumes the grant, charges the full amount, records the review and emits `Admission`. The exact token pull, custody update and note publication are part of the same transaction. Any failure reverts all effects. A quote that now requires an endorsement can be retried after approval if still live.
5. The reviewer calls `resolve_review(serial)` only upon a positive decision or completed resolution **strictly after** the inclusive cutoff. This removes the pending record once and emits `ReviewClosed`. No timeout clears it automatically. Check `get_review(serial)` for the amount and cutoff. A zero amount indicates no active review. An outage can eventually stop new funding. It cannot revoke existing notes.

Grant calls publish their arguments on-chain, including requests that never fund. Public approvals, incident changes and review outcomes add metadata. The contract authenticates role calls. It does not evaluate address histories, provision a screening service or verify the basis of an operator's decision.

## Decision at settlement

All addresses use the same gross counters. Count prior successful external credits, including earlier calls at the same timestamp. No withdrawal, transfer or review release subtracts from either rolling counter. Rejections never consume capacity or change the volume latch.

| Condition on the proposed deposit | Effect |
|---|---|
| Guardian pause, missing or stale grant, wrong token | Decline |
| Either projected rolling total exceeds its hard ceiling, or projected unresolved principal exceeds its ceiling | Decline even with endorsement |
| Either projected rolling total exceeds its ordinary threshold, the volume latch is active, or the guardian requires strict screening | Require the extra endorsement for the entire deposit |
| Otherwise | The baseline grant suffices |

After a successful crossing the volume latch stays active until both pre-deposit totals are at most 75% of their ordinary thresholds. The guardian can call `set_incident_mode(expected_version, mode)` with 0 for normal, 1 for strict or 2 for paused. Each call increments the version and invalidates earlier grants, including on resumption. It never resets volumes or reviews. A pause lasts until the guardian acts. The pilot has no automatic expiry, on-chain reason field or role rotation. Document the incident, authority recovery and resumption process before considering real funds.

`get_usage()` reports the two metered totals, unresolved principal, effective volume latch, incident mode and version. The hourly meter scans 13 five-minute buckets. The daily meter scans 25 hourly buckets. The ring stores full epoch tags to distinguish reused slots. It retains the oldest overlapping bucket in full. Compared with exact windows (now − duration, now], it can count an older deposit for up to another five minutes or hour respectively. This bounds work per request without discarding in-window usage. It differs from the exact-event [Python research model](../bench/provenance/spigot.py).

## Verification

Run the following from the repository root with the pinned Lean and Cairo toolchains.

```sh
(cd formal/lean && lake build && lake test)
(cd formal/lean && lake env lean --run SpigotVectors.lean) > /tmp/templar-spigot.cairo
diff -u bench/b2s/pool/src/tests/test_pool_v4/spigot_vectors.cairo /tmp/templar-spigot.cairo
(cd bench/b2s/pool && scarb build && snforge test)
```

[Lean examples](../formal/lean/Tests.lean) include a valid nonempty trace, boundary cases and grant expiry checks. The [Cairo tests](../bench/b2s/pool/src/tests/test_pool_v4/spigot.cairo) replay [17 Lean-generated requests](../formal/lean/SpigotVectors.lean) against the actual pool and compare decisions, both counters, pending principal, latch, leaf count and token balance. Separate tests cover failed pulls and publication rollback, authorization roles, expiry, version changes, independent funders, blocked routes and a withdrawal under pause using a mock verifier.

| Result in Templar.Spigot | Machine-checked claim |
|---|---|
| `ring_exact`, `conservative` | Each live bucket matches the history for that epoch. The scanned volume covers every deposit in the exact rolling interval. |
| `ordinary_conditions`, `paused_denied`, `rolling_caps` | For every valid prefix, exact total and ordinary-only gross amounts stay within their respective ceilings. A paused gate declines every request. |
| `open_accounting`, `serials`, `release_once` | Unresolved principal equals the sum of open records, stays within its cap and adds to closed principal to give gross admissions. A released serial is absent from the pending list. |
| `rotated_grant_invalid`, `settlement_requires_live_grant`, `consumed_grant_cannot_replay`, `settlement_preserves` | A version change invalidates a current grant. A successful modeled settlement consumes the matching live grant and preserves validity given time order, freshness and positive value. |
| `gated_conservation` | For matched, reachable ordinary V4 traces with direct funding and no external returns, outstanding claims plus payouts equal unresolved plus closed principal under the existing binding assumptions. |

These are proofs of a mathematical model. They assume authentic role decisions, fresh serials, correct decoded values, storage-key separation, time order and atomic execution. The grant model describes successful issuance effects after caller, version and lifetime validation. It does not prove those entry checks, the compiled Cairo program, P1 correctness, token behavior, screening accuracy or service availability. The generated replay checks correspondence on concrete cases. No deployment, calibration or external audit is implied.

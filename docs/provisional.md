# Provisional funds and limited retroactive exclusion

Experimental F1 pool · [Admission limits](deposit-spigot.md) · [Window study](reviews/flexible-review-windows.md) · [Cairo relation](../bench/b2s/cairo/relation/src/provisional.cairo) · [Lean model](../formal/lean/Templar/Provisional.lean)

[Native proof and Lean evidence](f1-native.md) · [Desktop payment comparison](reviews/f1-payment-benchmark.md) · [Next milestones](../TODO.md#next-milestones)

An admitted deposit can fund a private payment immediately. Its original deadline follows
every provisional portion through transfers, splits and merges. **A timely flag restricts
only the remaining amount from that deposit, wherever it is now.** It cannot reverse a
payment or take the funds back from the current holder. A positive review after the
deadline makes that portion eligible for final settlement.

For example, Alice sends Bob 350 units from deposit A and 50 from B. Bob sends Carol 75
from A and 25 from B. The reviewer flags B in time and approves A after its deadline.
Bob can withdraw 275 and must keep 25 under his key. Carol can use 75 and must keep her
other 25. Alice's 200 of change from B is also restricted. The
[pool test](../bench/b2s/pool/src/tests/test_pool_v4/provisional.cairo) executes both
payments, invalidates Bob's old proof and settles his partial withdrawal.
The [Sepolia exercise](reviews/f1-sepolia.md) repeated this payment flow with
native proofs and recovered all three balances from test seeds and chain events.

## Pool configuration

The owner of a fresh, empty Pool V4 calls
`IProvisional.initialize_provisional(verifier, config)` once. This selects F1 for the
entire pool. The existing ordinary and admission-only initializers remain available
for separate pools. There is no conversion of existing balances. Only the configured
ERC20 can enter. R0 and P1 settlement, NFT funding and external execution are disabled.

Use the [spigot's](deposit-spigot.md) `GateConfig`, grants, strict screening, incident
modes and gross admission limits. All funders share the meters. The threshold-crossing
request itself needs the extra endorsement. Internal payments consume no admission
capacity. The guardian's pause stops new funding, while F1 settlement and review remain
available. A reviewer outage does not automatically trigger a pause.

Set `review_seconds` to a positive duration when initializing. For example, separate
test pools can use 86,400, 259,200 or 604,800 seconds. The duration is immutable within
a pool. A change in incident mode cannot change the duration. There is no second delay.
None of these example intervals has been calibrated against real screening outcomes.

The verifier address is a **deployment trust assumption**. Authenticate the pool, token,
role holders, verifier, statement address and class, OS program and proof policy before
relying on results. The supplied [routing adapter](../bench/b2s/pool/src/routing_adapter.cairo)
accepts one fixed F1 route with the F1 message tag and disables route edits. The initializer
alone cannot establish that an arbitrary verifier implements this policy.

Use `get_verifier(F1)` to read that address. The pool's generic proposal API recognizes
only R0 and P1 as verifier keys. It treats other keys, including F1, as shadow class
hashes. A proposal with key F1 and value 0 or 1 can therefore succeed without changing
the F1 verifier. External execution is disabled in this pool mode.

## Decisions and settlement

At `deposit`, the [pool](../bench/b2s/pool/src/pool_v4.cairo) commits the entire amount
to one lot. Its origin is the original deposit's zero-based note-tree position. Its cutoff
is the successful admission's block timestamp plus `review_seconds`. Pair `Admission`
(serial, version, endorsement, cutoff) with that deposit's `NotePublished` event.
The serial identifies the review to the operator. The position identifies it in the proof.

| Status at settlement | Allowed use of that amount |
|---|---|
| Pending, with current evidence and proof expiry strictly before the cutoff | Transfer privately, preserving origin, amount and cutoff across the outputs |
| Pending at or beyond the cutoff, or proof expiry reaches the cutoff | Keep under the same spending key until a positive decision |
| Flagged | Keep under the same spending key permanently in this pilot |
| Sealed by positive review, with current evidence | Remove the label and add exactly its amount to the final balance, available for payments and exits |
| No evidence supplied for this lot | Keep the label and amount under the same spending key, even when other value moves |

The configured reviewer has two mutually exclusive actions.

* `flag_review(serial)` is allowed **through the cutoff, inclusive**. The flag is terminal.
  The amount continues to count against the unresolved limit. There is no appeal or
  release mechanism for flags in this version.
* `resolve_review(serial)` is allowed **strictly after the cutoff** on an open, unflagged
  deposit. It writes a permanent positive decision and releases the admission capacity.
  Time alone never approves a deposit. A late report cannot introduce a new flag.

A missing decision can hold funds indefinitely. Enough flags or missing approvals can
stop new deposits. The reviewer can approve or withhold a seal after the deadline. The
contract enforces who may act and when. Screening quality and operator availability
remain external assumptions.

The [Lean capacity model](../formal/lean/Templar/ReviewCapacity.lean) bounds
new funding during an outage by the unused unresolved budget at its start.
The [queue study](reviews/f1-qualification.md#review-capacity) illustrates how
review cadence, window length and previously flagged principal affect that budget.

Each decision emits `Decision(serial, origin, code, root)` and updates a separate
depth-32 BLAKE2s tree indexed by origin. Leaves are 256-bit integers, initially zero
(pending), then either 1 (flagged) or 2 (sealed). The amount in `get_review(serial)`
tracks unresolved capacity. It stays nonzero for both pending and flagged deposits
and clears on approval. For an admitted deposit, use the decision at its origin
to distinguish these states. Rebuild the tree locally from canonical
events and check its root against `get_decision_node(32, 0)` on authenticated state.
Individual remote path queries can reveal which deposits a wallet holds.

Submission uses [`apply_provisional`](../bench/b2s/pool/src/provisional.cairo). The pool
checks an eligible note root, unused nullifiers, an inclusive timestamp bound `through`
and the existing block-number expiry grid for `valid_until`. A proof using any decision
must match the **current** decision root. Any intervening decision makes it stale, even
for an unrelated origin. Regenerate it against the latest tree. Zero as the public
decision root permits only final balance and same-owner retention of every labeled lot.
Such proofs survive decision updates. The zero marker and choice of expiry can reveal
information about the spend.

## Recipient policy and recovery

The [Python reference](../bench/wallet-formats/reference/provisional.py) defaults to
final-only invoices. `accepts` counts a lot with a verified seal as final. To accept
early, set both `max_provisional` in token base units and `max_remaining` in seconds.
The first bounds the sum across the entire invoice. The second bounds the time to
each pending cutoff. Neither promises when a seal will arrive. Flagged, overdue
unsealed and unverifiable lots fail the check. Unlabeled final value needs no decision
history.

This is a wallet decision about crediting a payment or delivering goods. It cannot
prevent unsolicited transfers. The caller must verify confirmations, unique leaves,
the payee, asset and invoice association before counting the notes. Supply all parts
of one invoice together. There is no cross-invoice reservation or on-chain invoice
authorization.

Use the existing 310-byte encrypted note transport. `plaintext` puts one of two
encodings into the ordinary plaintext's 140-byte extension, padded on the right with
zeros. `TMF1D` marks a deposit whose position and cutoff will be assigned at settlement.
`TMF1O` is followed by the two packed lots for a payment or change output. After
authentication and decryption, use `restore` with the expected receiver, trusted
position, commitment and, only for deposits, the admission cutoff. It checks the
canonical encoding and recomputes the F1 commitment. The ordinary V4 scanner uses a
different commitment. The [F1 recovery reference](../bench/wallet-formats/reference/provisional_recovery.py)
replays public pages across restarts and branch changes. It assumes a trusted
snapshot and a counter bound covering every sender reservation. Wallet integration
and snapshot authentication are still open. Keep `prepare`'s private witness local.
It contains spending keys.

**Privacy cost.** A recipient of provisional value learns the original public deposit
position, amount allocated to them and cutoff. They can link that portion to its
deposit. Origins and allocations are private proof inputs. Public data includes
admissions, decisions, the selected roots, expiry, nullifiers, output commitments,
ciphertexts and any withdrawal. Proving correct value flow does not establish that
a sender delivered a decryptable ciphertext.

## F1 encoding

A note has a u128 total and at most two positive lots in strictly increasing origin
order. Unused trailing slots are all zero. The total less both lots is final. Each
lot packs into a little-endian 256-bit word with its high 32 bits zero. The hashes
below use the existing BLAKE2s domains with NODE levels 100 and 101 reserved outside
the two trees.

```text
word = amount_u128 + origin_u32 * 2^128 + cutoff_u64 * 2^160
labels = NODE(101, word0, word1)
body = NODE(100, INNER(receiver, rho), labels)
cm = NOTE(chain, pool, token, total, body)
nf = NULLIFIER(nk, cm, position)
```

Two real inputs share an owner and note root. A single real input uses a zero-valued
dummy in slot two. Both nullifiers are consumed, including the dummy's. Use the
per-input deterministic dummy in the reference wallet. Every spend publishes three
outputs, including padding. Even a full withdrawal needs three free leaf positions.
Capacity planning and migration before tree exhaustion remain open.

The [statement](../bench/b2s/cairo/statement/src/lib.cairo) gets the chain ID from
transaction context. Its private data span has 457 felts. Each digest uses low then
high u128 limbs. Each path has 32 sibling digests from leaf to root, using the least
significant index bit first. Status 3 means retain without evidence. Use it with
zero siblings for empty slots. It is never a decision-tree leaf.

```text
Context = pool, token, decisions, through, valid_until, recipient, withdrawal
Value   = total, amount0, origin0, cutoff0, amount1, origin1, cutoff1
Input   = sk, rho, Value, position, note_path, (code, decision_path) × 2
Output  = receiver, rho, Value, delivery_digest
data    = Context, second_is_dummy, Input × 2, Output × 3

binding = PoseidonSpan('TMF1_BIND_B2S', chain, Context, note_root, nf0, nf1,
                       cm0, delivery0, cm1, delivery1, cm2, delivery2)
message = [class_hash, 'TMPZF1_DIRECT_B2S', chain, pool, binding]
```

The relation checks total input value against outputs plus withdrawal. For each
input origin, all occurrences agree on the cutoff and effective treatment. It sums
all corresponding output portions, requires exact conservation or full retirement,
and checks the receiver of every retained portion. A reverse check excludes new
output origins. At most six u128 terms contribute to a lot sum, so these sums fit
in a felt without reduction.

## Verification

Run from the repository root using the pinned toolchains.

```sh
(cd bench/b2s/cairo && scarb build -p templar_b2s_relation && scarb --profile contract build -p templar_b2s_statement)
python3 -I -B bench/b2s/check_f1.py
python3 -I -B bench/wallet-formats/check_provisional.py
python3 -I -B bench/wallet-formats/check_f1_recovery.py
(cd bench/b2s/pool && scarb build && snforge test)
(cd formal/lean && lake build && lake test)
```

The [wallet checks](../bench/wallet-formats/check_provisional.py) feed synthetic
Python witnesses into the standalone Cairo executable and compare the public
binding. In the offline receipt test, Alice authenticates Bob's public entry
in a simulated registry and opens a contact. Bob restores his keys from seed,
finds his output among three ciphertexts, checks the opening against its leaf
and spends the approved portion while retaining the flagged amount.
The [native proof and Lean checks](f1-native.md) verify four virtual-OS proofs,
replay their public outputs through the pool and compare the same private inputs in
Lean and compiled Cairo. Foundry simulates the handoff of transaction proof facts.
The Sierra check connects the pinned class's [accounting loops](f1-native.md#compiled-accounting-checks),
[structural reader and public serializers](f1-native.md#witness-decoding-and-public-binding),
[note, decision and slot checks](f1-native.md#notes-decisions-and-slots)
and [opening checks](f1-native.md#opening-checks)
to the model. The [pool check](f1-native.md#pool-settlement) connects
the public settlement guards to the same spend. Run
`python3 -I -B bench/b2s/verify_f1_sierra.py` and
`python3 -I -B bench/b2s/verify_f1_pool.py --storage`
after [building the fixture tool](f1-native.md#reproduce).
The [two-profile procedure](reviews/f1-qualification.md#reproduce) also checks
the Sierra 1.10 deployment build and exercises longer payment histories.

| Lean results | What they establish in the model |
|---|---|
| `inclusive`, `late_final_only`, `terminal` | The cutoff separates the two decisions and neither terminal outcome can change. |
| `ReviewCapacity.accounting`, `outage`, `headroom` | Admitted principal less approvals determines the change in unresolved value. Without approvals, admissions cannot exceed the initial unused capacity. Flags keep their charge. |
| `word_injective`, `decision_binds` | Packing preserves the fields. An authenticated path to the current root identifies the decision at that origin under local hash binding. |
| `all_labels`, `final_flow`, `no_early_exit` | The two directions of the lot checks conserve every active label. Final outputs plus exits equal incoming final value plus retired value. |
| `Sierra.gate_iff`, `Sierra.gate_iff_check` | Under the stated projection and translation assumptions, the extracted gate accepts exactly the modeled spends whose positive inputs agree on cutoff and treatment per origin. |
| `WitnessIO.exact_wire`, `run_public`, `preimage_injective` | The parsed witness reproduces its 457 words. The public fields follow from the openings and are uniquely represented by the 25 words supplied to Poseidon. |
| `Slots.openings_eq`, `note_membership` | The compiled opening guards agree with Lean. Given a known note snapshot and local path binding, each real input commitment occurs at its claimed position. |
| `Slots.decision_current`, `frame_valid`, `evaluate_eq`, `output_eq` | Under the current-root gate and local path binding, the extracted checks agree with Lean on rejection, public data, binding and message digest. |
| `Settlement.refines`, `Settled.retained`, `Settled.exit_bound` | A successful modeled settlement with a sound routed execution and local binding yields an accepted spend at the current registry, with timing, owner retention and withdrawal bounds. |
| `Storage.publish_refines`, `review_refines`, `transaction_refines` | The two note storage modes, root stamps, decision paths, spent bits and modeled rollback preserve the corresponding settlement state under the storage assumptions. |
| `Routing.adapter_eq`, `recover`, `settle_from_facts` | The singleton adapter checks and attested facts identify a matching statement witness. On successful settlement the updated store represents a valid next state. |
| `Lifetime.conservation`, `per_deposit`, `provenance`, `budget` | Live value equals the reserve. Every positive label traces to a unique deposit. Approval releases capacity and sets an upper bound on conversions. |
| `Lifetime.deposit_authority`, `requires_endorsement`, `serial_stable`, `decision_final` | Successful modeled deposits require a matching grant. Serial assignments survive later calls. A reviewer can decide once and only approval releases the charge. |
| `Lifetime.locked`, `flagged_balance` | A pending label past its cutoff stays with each holder until approval. A flag preserves each holder's share for all subsequent modeled calls. |
| `Cairo.admin_eq`, `deposit_eq`, `review_eq` | The translated operations and the lifetime model agree on failure and successful logical updates on reachable states. |
| `Cairo.admitted`, `decided`, `accounting` | The raw request selects the consumed grant. The charge is released only on approval. The projected state of each attempted-call history satisfies lifetime accounting under the entry assumptions. |
| `Settlement.trace_valid`, `no_replay`, `Settled.no_position_replay` | The modeled history preserves note prefixes, custody accounting and digest uniqueness. Position uniqueness also needs binding of the nullifier key. |
| `held_owner`, `frozen_across_spends`, `carry_only` | A retained amount stays with its owner. A flagged label's per-owner balance survives repeated modeled spends and reordering. |
| `invoice_split`, `invoice_final_only` | One limit covers both parts of a split invoice. A zero limit requires every positive lot to be sealed. |

The [lifetime proof and mixed replay](reviews/f1-lifetime.md) derive the
grant and review relationships in the model. The [execution assumptions](reviews/f1-storage-routing.md)
include correct Sierra translation, authenticated OS facts, pinned class
semantics, storage addressing, local hash binding, rollback and exact token
payments. The [entry-point correspondence](reviews/f1-correspondence.md)
covers a defined projection of Cairo with additional checks on both compiled
classes. Event histories, deployment configuration and wallet recovery
require separate evidence.
The ordinary R0 refinement is separate. This pilot has no production deployment or audit.

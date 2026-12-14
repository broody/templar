# F1 native proofs and Cairo–Lean checks

[Protocol](provisional.md) · [Four proofs](../bench/b2s/results/f1-native/) · [Measurement report](../bench/b2s/results/f1-native/report.json) · [Lean executable](../formal/lean/Templar/F1.lean)

The [Sepolia run](reviews/f1-sepolia.md) used fresh witnesses, live state and
Sierra 1.10. The measurements and compiled checks below describe the local
Sierra 1.8 fixtures. The [two-profile qualification](reviews/f1-qualification.md)
repeats the extraction for the Sepolia classes and verifies a second set of
four synthetic proofs. Function and statement locations below refer to 1.8.

Four successive spends of the same synthetic balances were proved locally. The
virtual OS ran the compiled F1 statement on a synthetic one-contract state. Each
Outis recursive proof verified against an independently reconstructed public output.

| Spend | OS steps | Proof bytes | Prove time | Peak RSS |
|---|---:|---:|---:|---:|
| Alice pays Bob from two deposits | 188,140 | 232,378 | 5.91 s | 2.15 GiB |
| Bob forwards part to Carol | 188,109 | 234,998 | 5.73 s | 2.29 GiB |
| Bob withdraws 275 and retains a flagged 25 | 187,751 | 230,987 | 5.57 s | 2.28 GiB |
| Bob retains 25 without decision evidence | 187,248 | 228,195 | 5.97 s | 2.28 GiB |

One local desktop run per case with 16 Rayon threads. Time covers the recursive
proving call. Peak RSS covers the prover process including verification and negative
checks. These measurements do not predict phone or browser performance.

The [matched payment comparison](reviews/f1-payment-benchmark.md) uses the
same F1 proof and a recorded Outis STRK20 payment. The optimized desktop
medians were 5.73 s and 6.18 s respectively over three runs. The table above
records an earlier single run. For on-chain execution work, see the separate
[Foundry gas measurements](../bench/b2s/README.md#measured-sizes-and-gas).

The [Merkle path study](reviews/f1-path-savings.md) benchmarks separate classes
that avoid hashing unused paths. It leaves this class and the saved proofs intact.

## What was checked

1. [Synthetic wallet payments](../bench/b2s/f1_vectors.py) use fixed public test keys
   and fresh Merkle paths. Each output becomes a leaf for subsequent payments. The
   fixture generator has every test seed and uses each recipient's change keys for
   encryption. The [wallet test](../bench/wallet-formats/check_provisional.py)
   separately exercises delivery from Alice to Bob using his registered public entry.
2. [Lean](../formal/lean/F1Check.lean) reads the same 457 private words as Cairo,
   checks widths, padding, ownership, paths, status and lot accounting, and computes
   the binding and message digest. It independently evaluates [BLAKE2s and Poseidon](../formal/lean/Templar/F1Hash.lean)
   using Hades constants supplied by the Python reference. The [comparison](../bench/b2s/check_f1.py)
   matched 53 accepted and 79 rejected cases. For rejections it requires the expected
   Cairo panic so an execution failure cannot count as a passing negative case.
3. The [proof driver](../bench/b2s/prove_f1.py) reconstructs state from the freshly
   built Sierra class. It checks the embedded OS hash, configuration, one message,
   sender, zero destination, class, F1 tag, chain, pool and binding. The
   [native helper](../bench/m31-small-path/prove-outis/src/main.rs) pins the header
   and small circuit root, verifies the recursive proof and checks rejection of a
   flipped byte, truncation and an altered message digest. A second process verifies
   the saved bytes against the expected preimage.
4. The [pool replay](../bench/b2s/pool/src/tests/test_pool_v4/f1_native.cairo) deploys
   the pool, F1 class, token and adapter in Foundry. It deposits 350 and 250, applies
   two transfers, flags one origin, approves the other after cutoff and applies the
   remaining spends. It checks 14 leaves, 275 paid out, 325 in custody and 250 still
   charged against the unresolved cap. Offline verification compares the entire
   [public replay](../bench/b2s/pool/src/tests/test_pool_v4/f1_public.txt) with a fresh
   serialization of the verified fixture.

The nine public words of the native proof are

```text
[1, 8, virtual_os_program, VIRTUAL_SNOS0, base_block, base_hash, config_hash, 1,
 PoseidonSpan(statement, 0, 5, class, TMPZF1_DIRECT_B2S, chain, pool, binding)]
```

The first two words frame the bootloader task. The pool test passes the remaining
seven words to the adapter after its configured `PROOF2` and `VIRTUAL_SNOS` labels.
The labels and the arrival of transaction facts are simulated. The proof attests
the virtual statement execution. Settlement runs separately in Foundry. The
[Sepolia exercise](reviews/f1-sepolia.md) also tested gateway submission and
L2 acceptance for the deployed F1 route.

## Scope of the Lean proof

`Templar.F1.run_refines` proves that success of the executable Lean checks implies
`Templar.Provisional.Accepted` for the decoded spend. It derives all-label conservation
from the two finite checks and derives final balances from gross totals. `run_exit`
bounds withdrawals. `run_at_current` and `run_retains_flag` extend the result to the
actual registry given correct authentication of statuses used. Skipped evidence
forces retention. `sums_exact` checks that six maximal u128 amounts fit in a felt.

## Compiled accounting checks

The [extractor](../bench/b2s/verify_f1_sierra.py) rebuilds the contract and checks
its SHA-256 against both a fixed pin and the native report. The
[fixture tool](../bench/m31-small-path/state-fixture/src/main.rs) unpacks the
class's Sierra program without using debug names. The extractor follows both
sides of each data branch in the selected code and emits
[Lean equations](../formal/lean/Templar/F1Sierra.lean). These cover the following
parts of the pinned program.

| Sierra function | Coverage |
|---|---|
| 37 | The carry branch and classification after successful decision checks |
| 41, 42, 45 | Input and output sums, cutoff and treatment checks, change ownership and origin lookup |
| 20, 21 | All input and output iterations, including zero slots and failure paths |
| 9 | Balance comparison and calls on the full spans, starting at statement 1865 and ending at panic or the start of public binding at 1901 |

The [Lean proof](../formal/lean/Templar/F1Equivalence.lean) works for arbitrary
lists within the value bounds. `Templar.F1.Sierra.gate_iff` proves that the
extracted gate succeeds exactly when the projected spend satisfies
`Provisional.Accepted` and all positive inputs sharing an origin agree on both
cutoff and effective treatment. These last two checks matter because the model
uses a single decision per origin and tracks quantities by the full label.
As in `F1.decode`, the snapshot uses evidence for an origin if any positive
input from that origin supplies it. The gate still checks each slot separately.
A flagged input and an unwitnessed input can agree on retention. Before the
cutoff, a witnessed pending input and an unwitnessed input disagree.

`gate_iff_check` gives the same result for the executable `F1.check` predicate
on the projected candidate, with both agreement checks explicit. `gate_exit`
bounds withdrawals by existing final value plus retired principal.
`gate_retains_flag` preserves each owner's quantity of a flagged label.
The proof bounds each modular addition in the scans. `valid_of_widths` derives
the field bounds from two u128 inputs, an aggregate limit for three u128 outputs
and a u128 withdrawal.

The accounting theorem starts with a frame. It assumes authenticated statuses
when witnessed, correct input ownership and destination change bits, and correct
totals covering the positive lots. The [slot proof](#notes-decisions-and-slots)
derives those premises from the witness under the conditions below.

## Witness decoding and public binding

The [wire extractor](../bench/b2s/f1_wire.py) follows the data span from
`F1Statement.__execute__` through the pinned Sierra program. It identifies
success and failure return tags, tracks the cursor and integer widths, and checks
that alternative successful paths agree on consumption. It follows both Merkle
path branches, including the read before a decision witness is skipped. It also
checks the order of the four u32 limbs in each u128 half and the operands that
reach the public serializers.

| Portion of the private span | Zero-based offsets | Words |
|---|---|---:|
| Context and dummy flag | 0–8 | 9 |
| First input | 9–214 | 206 |
| Second input, including a dummy | 215–420 | 206 |
| Three outputs | 421–456 | 36 |

The [generated reader and serializers](../formal/lean/Templar/F1SierraWire.lean)
and the [model](../formal/lean/Templar/F1Wire.lean) share primitive readers for
bounded natural numbers. The [proof](../formal/lean/Templar/F1WireEquivalence.lean)
checks their composition for arbitrary inputs. The theorems below are in
`Templar.F1.Sierra.WitnessIO`.

| Theorems | Result |
|---|---|
| `read_eq`, `decode_eq` | Both structural readers return the same fields and remainder, or fail together. Finishing rejects trailing words. |
| `exact_wire` | Every successful decode consumes 457 words. Re-encoding reproduces the original list, including unused siblings. |
| `run_public` | For a successful Lean spend, recomputing from the decoded openings gives the same context, first root, both nullifiers, three commitments and ordered deliveries as the candidate used by the executable. |
| `preimage_eq`, `preimage_injective` | All 25 Poseidon input words agree. Equal lists identify the same public data. Inferring this from equal digests also requires hash binding. |
| `payload_eq`, `lengths` | The destination is zero. The five payload words are the executing class hash, F1 message tag, transaction chain ID, pool and binding. |
| `evaluate_eq` | Substituting the extracted reader and serializers into the Lean evaluator preserves rejection or the resulting binding and message digest. This theorem shares Lean's semantic validation, accounting checks, hashes and OS framing. |

The Python extractor checks that the compiled sponge starts at zero, absorbs the
25 words in pairs with a final padding word of 1, passes all three state words
between 13 permutations and returns the first lane. The permutation itself is
opaque to the extractor. The Lean input equalities hold before hashing.

The structural input begins at the private span inside the account.
Natural numbers at or above the Stark field prime are rejected as noncanonical
representations. The reader covers layout and widths. The next proof replaces
the model's note, evidence and accounting checks with the compiled equations.

## Notes, decisions and slots

The [slot extractor](../bench/b2s/f1_slots.py) follows the successful and
rejecting branches of the selected guards. It checks the operands at the joins
with the wire reader, the order of all four source and six destination slots,
the owner used to identify change and the gross totals fed to the accounting
gate. It emits [equations](../formal/lean/Templar/F1SierraSlots.lean) for the
pinned class. The [guard proofs](../formal/lean/Templar/F1Slots.lean) and
[accounting projection](../formal/lean/Templar/F1Projection.lean) establish
the following results in `Templar.F1.Sierra.Slots`.

| Sierra functions | Lean result |
|---|---|
| 51, 33 | `valid_eq` checks canonical padding, positive cutoffs, strictly ordered origins and sufficient total for both lots. `pack_eq` and `commitment_eq` recover the packed fields and the order of the two labeled hashes at levels 101 and 100. |
| 35, 54 | `path_eq` proves the least-significant-bit-first traversal, including the child order and level at each node. Decoding supplies 32 siblings for each of two note paths and four decision paths. |
| 37 | `auth_iff` and `decision_current` show that a witnessed slot has positive amount and a path to the nonzero current root. `state_eq` recovers each occurrence's treatment. CARRY consumes the same path words and skips authentication. It only permits retention. |
| 40 | `change_iff` proves that comparison of all eight u32 limbs is equivalent to equality of the full owner and receiver. |
| 13, 40, 18, 9 | `frame_valid` derives input ownership, coverage and arithmetic bounds. A dummy's zero total forces both amounts to zero. `coherent_iff` accounts for repeated origins, including mixed CARRY and witnessed slots. |
| Combined | `evaluate_eq` proves equality of rejection or the full typed public result for arbitrary raw words under the stated premises. `run_retention` derives preservation of each owner's flagged balance directly from an accepted Lean run and the registry premises. |

**Registry assumptions.** `Current` requires the public decision root to be
zero or the actual depth-32 registry root, as checked by the
[pool](../bench/b2s/pool/src/pool_v4.cairo). Each witnessed occurrence also
requires local Merkle binding along its supplied path. A zero root can only
pass when all decisions use CARRY. The model may use pending as a placeholder
for an unwitnessed origin. Replacing that placeholder with the current status
leaves the accounting result unchanged because the evidence bit stays false.

## Opening checks

The [opening extractor](../bench/b2s/f1_openings.py) tracks each guard's
operands back to the private words, input results and published records.
It follows both outcomes through the compiled Boolean branches and requires
the same eight-limb nonzero test at all five sites. The
[generated equations](../formal/lean/Templar/F1SierraOpenings.lean) feed the
accounting projection directly. The [Lean proof](../formal/lean/Templar/F1Openings.lean)
establishes `Slots.openings_eq` against `Wire.Witness.openings` for every
structurally decoded witness, independently of the decision registry.

| Sierra functions | Conditions checked |
|---|---|
| 9 | Chain, pool and token are nonzero. Recipient is zero exactly when withdrawal is zero. The chain comes from a felt syscall. The evaluator also checks that its natural-number representation is below the field prime. |
| 13, 40 | Both keys, both input commitments, all receivers and all randomness values are nonzero. The proof derives the 256-bit bounds from the reader and hashes. |
| 9 | The first total is positive. A dummy second input has zero total. A real second input must match both root and owner, even if its total is zero. Both nullifiers are nonzero and distinct in either branch. |
| 23 | Each of the three published records has nonzero delivery and commitment. |

`Slots.note_membership` additionally assumes a known, zero-padded list of
commitments with the public note root and local Merkle binding on each real
path. It proves that the claimed positions contain the input commitments.
Nonzero commitments exclude padding. A dummy needs no membership premise.
Establishing that the pool actually recorded the supplied snapshot and that
the openings are unique requires separate storage and hash-binding arguments.

`Slots.output_eq` composes decoding, opening checks, note validity, decision
authentication, accounting and the public serializers. Under `Current`, both
evaluators reject or return the same binding and message digest using the
same hash implementation. The Sierra decoder, Python translation, libfunc
semantics, hash primitives, surrounding ABI, syscall values and sufficient
resources remain trusted. This result stops at the statement output. The
[settlement proof](#pool-settlement) adds the pool's public checks.

The batch driver compares the opening predicates even when other checks reject.
It compares all 25 public words before hashing on acceptance and reconstructs a
test registry from witnessed codes and checks each accepted slot's treatment.
This tests the projection on the 132 fixtures. Authentication against live
state still requires the registry premises above.

## Pool settlement

The [pool extractor](../bench/b2s/verify_f1_pool.py) rebuilds the pinned
PoolV4 class separately from the statement. It follows selected Sierra
branches and checks that required sites occur on every successful path.
The [generated equations](../formal/lean/Templar/F1SierraPool.lean) start
with an initialized, unlocked F1 pool and typed inputs.

| Sierra functions | What the extractor checks |
|---|---|
| 107 | The last timestamp, proof time, block expiry, grid, checked additions, zero-or-current decision root, withdrawal fields and verifier result. |
| 115 | The current note root is always eligible. A replaced root has a nonzero stamp and requires `height < stamp + window` with no u64 overflow. The stamp is the replacing block plus one. |
| 107, 262 | The pool serializes the same 25 words as the statement. The verifier receives an empty proof span and three public words in order, comprising chain, pool and binding. |
| 107, 147 | After verification, the pool consumes both nullifiers in order, appends the notes and calls payout for a positive withdrawal. Each nullifier must be nonzero. The spent-bit read and write use the same map and both halves of the digest. |
| 101, 99 | A review has positive amount. Flagging is allowed through the cutoff. Approval starts strictly later. |

The [public state model](../formal/lean/Templar/F1Pool.lean) maintains
an ordered list of note commitments. Appending three outputs records a root
after the first pair and another after the third output. `trace_valid` proves
that every nonzero replacement stamp identifies an actual prefix of the list,
spent digests remain unique, and modeled custody plus payouts equals funding.
`trace_clock` proves timestamps never decrease. `trace_terminal` proves that
neither a flag nor a seal can change. `no_replay` excludes either consumed
digest in either input slot after any intervening modeled steps, including a
dummy nullifier.

The [settlement theorem](../formal/lean/Templar/F1Settlement.lean)
`Templar.F1.Settlement.refines` connects a successful public check to the
specific routed statement execution. It uses local Poseidon binding and
preimage injectivity to identify the pool's exact public fields. It derives
the current decision premise from the pool guard and local decision paths.
It also recovers the accepted note prefix, membership of each real input,
the successful Lean run and an accepted spend at the current registry.

* `Settled.active` places active transfers strictly before the cutoff.
  `Settled.retained` preserves each owner's amount for flagged or overdue
  pending lots. `Settled.exit_bound` limits the public withdrawal to final
  input value plus retired principal.
* `Settled.distinct_positions` and `Settled.no_position_replay` rule out
  consuming the same real position twice within or across spends. They
  additionally require that the two openings of the same commitment at
  that position bind the same nullifier key.

The [storage and routing follow-up](reviews/f1-storage-routing.md) discharges
two premises of this theorem under narrower assumptions. Lean proves that
the full node map and frontier updates represent the same ordered note
history. Decision path writes represent the updated registry. For an installed
singleton F1 route, [`Routing.settle_from_facts`](../formal/lean/Templar/F1Routing.lean)
derives `Routed` from attested transaction facts, the adapter checks and
the pinned class semantics. It returns the matching 457-word witness, the
settlement result and the invariant for the committed store.

**Trust boundary.** This one-way result assumes correct extraction, typed
syscalls, storage layout and map addressing, successful checked arithmetic,
local hash binding, historical code identity and genuine OS execution.
The native verifier, chain anchoring and PROOF2 handoff remain external.
The settlement theorem assumes authorized review and serial lookup.
The [F1 lifetime model](reviews/f1-lifetime.md) derives those relationships
from modeled calls starting at installation. Both rely on atomic rollback
and exact token transfers. The extractor trusts output parsing and delivery
hashing in function 261, Poseidon internals in 127 and span copying in 114.
The compiled storage traces check selected operands against the logical
updates. The [entry-point proof and replay](reviews/f1-correspondence.md)
add a source translation, trace the grant and origin operands and check raw
publication against the statement. The translation itself remains trusted.

The [Foundry tests](../bench/b2s/pool/src/tests/test_pool_v4/provisional.cairo)
execute the statement and pool with simulated proof facts. They cover the last
eligible block for a historical note root, independent timestamp and block
limits, stale transfers versus zero-root carry, rollback on a reused second
nullifier and rollback after a rejected payout. Both rollback tests retry
successfully with corrected inputs. The additional storage replay forces the
token transfer to return false, compares the reverted state with Lean and
retries the identical spend in both tree modes.

## Reproduce

For both compiler profiles, follow the [qualification instructions](reviews/f1-qualification.md#reproduce).
The commands here build the shared Rust tools and run the original profile.

Use the pinned Scarb, Foundry and Lean toolchains, Python with `cryptography`, and
Rust. The Python drivers rebuild their Cairo and Lean targets. The first comparison
requires no Rust proof binaries. Run from the repository root.

```sh
python3 -I -B bench/b2s/check_f1.py
(cd formal/lean && lake build && lake test)
(cd bench/b2s/pool && snforge test)
```

`check_f1.py` builds once, runs Lean as a batch and executes the independent
Cairo cases with up to four workers by default. Use `--jobs 1` to run them
serially on a memory-constrained machine. Comparisons follow the original
vector order in either mode.

To check the compiled equations, build the fixture tool and run both extractors.
By default, `verify_f1_sierra.py` compares the four generated statement files
byte for byte and builds the equivalence proofs. Its 67 checks cover 10
accounting, 16 wire, 19 slot and 22 opening operands. `verify_f1_pool.py`
checks the PoolV4 and RoutingAdapter pins, runs 26 pool and 15 route checks,
compares the generated pool and adapter equations byte for byte, checks the
logical write traces and builds the settlement and routing proofs.
Each in-memory substitution must change an equation or trigger a specific
rejection.

Use `--write` only to regenerate the files after reviewing the class pin and
extraction boundaries. Run the default check again after regeneration.
`lake test` also checks the largest allowed field values, each of the 457
out-of-range positions, all truncated prefixes, an extra trailing word and
boundary cases for note validity, decision roots, owner equality, openings and
nullifiers that differ in just one half.

```sh
CARGO_TARGET_DIR="$PWD/target/m31-small-path/state-fixture-target" \
  cargo +1.95 build --release --locked --manifest-path bench/m31-small-path/state-fixture/Cargo.toml
python3 -I -B bench/b2s/verify_f1_sierra.py
python3 -I -B bench/b2s/verify_f1_pool.py --storage
```

For a fresh verifier build, set `OUTIS_PROVING` to a local checkout of
`outis-wallet/proving` containing tag `outis-v0.3.1`. Extract the pinned source
into an empty ignored directory. Skip extraction if that revision is already there.

```sh
mkdir -p target
mkdir target/proving-outis
git -C "$OUTIS_PROVING" archive 8e5804afdc0f3453436f291f6e8a04604c3484a3 | tar -x -C target/proving-outis
CARGO_TARGET_DIR="$PWD/target/m31-small-path/prove-outis-target" RUSTFLAGS="-C target-cpu=native" \
  cargo +nightly-2026-01-15 build --release --locked --manifest-path bench/m31-small-path/prove-outis/Cargo.toml
python3 -I -B bench/b2s/prove_f1.py --verify bench/b2s/results/f1-native
```

To regenerate, put `cairo-compile` from `cairo-lang==0.14.3a3` on PATH for the OS
runner build. The driver serves a hash-pinned fixture on loopback. Use a fresh
directory. The harness writes private calldata and execution traces, so use only
synthetic keys.

```sh
(cd server/os-runner && cargo build --release --locked)
RAYON_NUM_THREADS=16 python3 -I -B bench/b2s/prove_f1.py target/f1-new
python3 -I -B bench/b2s/prove_f1.py --verify target/f1-new
diff -u bench/b2s/pool/src/tests/test_pool_v4/f1_public.txt target/f1-new/f1_public.txt
```

The driver accepts `--runner`, `--fixture` and `--prover` for alternative binary
locations. Changing the class or fixture can invalidate saved proofs. Review
changes to the public replay before replacing pinned evidence.

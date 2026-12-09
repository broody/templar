# R0 V6 on the small proof path

2026-12-09. The question was whether the whole Templar spend can be proven on the user's device,
keeping the M31 note format. The device would make the compact client proof and then wrap it in
PROOF2 itself, with the prover Outis uses. The Outis apps prove on the small proof path, whose Cairo
components may not exceed 2^20 rows. The R0 V6 spend did not fit it.

The answer has two parts:
- **It fits now.** Packing the proof in calldata and trimming the bytecode the OS hashes bring
  every component of every V6 shape to 2^20 or below. A real small-path proof of the largest shape
  proves and verifies, on proving `b54ed94f` and on the release Sepolia verifies (`outis-v0.3.1`,
  upstream `e0035ffc`). The OS runs used the virtual OS at sequencer `625929ac`. The one Sepolia's
  gateway accepts (`148de445`) has a virtual OS program 4 felts longer (11,426 against 11,422), so
  the bootloader's share of Blake barely moves, but the OS run was not repeated there.
- **It is not phone-sized.** The Outis striped prover needs 7.95 GiB for it, against 2.10 GiB for
  StarkWare's sample transaction. Its trace is 570M cells, 7.8 times the sample's.

All results are in [results/summary.json](results/summary.json). The candidates are measurement
builds only. They have had no Math Reviewer pass and must never be deployed.

**What came next.** Because the M31 route is not phone-sized, Templar measured the spend run
directly in Cairo with a native hash ([`bench/direct-statement`](../direct-statement/README.md)).
It then moved to Blake2s notes ([`bench/b2s`](../b2s/README.md)), which prove in about 2.1 GiB.

## Result

The largest shape (`full`) at each stage. "Over" lists the components above 2^20.

| | Baseline | Packed | Packed and trimmed | Packed, trimmed and bound |
|---|---:|---:|---:|---:|
| Calldata felts | 30,683 | 8,942 | 8,942 | 8,942 |
| Poseidon instances (limit 8,192) | 15,407 | 4,537 | 4,537 | 4,537 |
| Blake compressions (limit 13,107) | 13,886 | 13,890 | 13,420 | **13,024** |
| `assert_eq_opcode_double_deref` rows (limit 1,048,576) | 994,716 | 959,043 | 933,667 | 920,983 |
| OS steps | 3,441,788 | 3,592,882 | 3,513,289 | 3,466,072 |
| Account CASM felts | 61,893 | 61,944 | 58,143 | 55,003 |
| Base trace cells | 877M | 653M | 653M | **570M** |
| Over 2^20 | `blake_g`, `cube_252`, `range_check_252_width_27` | `blake_g` | `blake_g` | none |

With every change in place, all eleven V6 proofs fit: the eight shapes, both `valid_until`
extremes and a repeat. Their Blake counts run from 12,836 to 13,024. Each run emits exactly one
message, `[class, 'TMPZR0_PAYMENT_V6', chain, pool, binding]`, with the binding starknet.js
computes.

### The Blake margin is thin

`blake_g` takes about 80 rows per Blake compression. The runs allow 79 or 80, since 13,024
compressions fit and 13,345 do not. At 80, the stricter reading, it reaches 2^21 above 13,107
compressions. The largest proof measured is 83 compressions under that. Blake grows by about 0.51 compressions per
packed calldata felt, because a larger proof has more Merkle siblings to hash. So the limit holds
for proofs up to about 9,105 packed felts.

Proof size depends on where the random queries land, not on the shape. 300 fresh `transfer` proofs
measured 8,402 to 9,025 packed felts, with mean 8,752 and standard deviation 117. The limit is 3.0
standard deviations above the mean. If the tail is normal, about one proof in 700 would be too
large and would have to be proven again.

### Proving

| Prover | PIE | Threads | Prove time | Peak memory | Proof |
|---|---|---:|---:|---:|---|
| `prove-small recursive`, proving `b54ed94f` (stock) | V6 `full`, bound | 16 | 15.9 s | 41.7 GiB | 229,093 bytes, verified |
| `prove-outis`, `outis-v0.3.1` (striped) | StarkWare sample transaction | 18 | 5.3 s | 2.10 GiB | verified |
| `prove-outis`, `outis-v0.3.1` (striped) | V6 `full`, bound | 18 | 15.7 s | **7.95 GiB** | 228,987 bytes, verified |
| `prove-outis`, `outis-v0.3.1` (striped) | V6 `full`, bound | 8 | 21.5 s | **7.92 GiB** | the same bytes, verified |

Every proof verified, and each verifier refused a flipped byte, a truncated proof and a changed
output. The sample transaction's 2.10 GiB is consistent with the Outis baselines (about 2.0 to
2.4 GiB on the `pay` capture, a different transaction).

As a control, the striped prover was given the trimmed build's PIE, which still has `blake_g` at
2^21. It refused it after 6.8 s at 19.4 GiB, well under the 64 GiB cap, with stwo's
`Not enough twiddles!`. The small path's twiddle tables only cover components up to 2^20, so a
larger component cannot be committed at all.

The two striped points give a rough model of about 1.24 GiB plus 1.18 GiB per 100M base cells.
That is two points, not a fit. A phone budget of 2.5 to 3 GiB would mean at most about 150M cells.
The bound V6 trace is 570M cells, with six components at 2^20 and four at 2^19.

## What each candidate changes

`build_packed.py` copies a baseline build of the V6 bridge and account and edits the copy.

1. **Packed calldata.** Two `Serde` impls in the copied `verifier_core` change. A Blake hash takes
   2 felts instead of 8, each holding four 32-bit words below 2^128. A QM31 takes 1 felt instead of
   4, holding four 31-bit slots that must each be a canonical M31. Every proof struct derives its
   `Serde` from these, so nothing else changes. `pack.py` writes the same encoding from the
   standard proof, and its round trip is exact.
2. **Trim (`--trim`).** The bridge's 29 `assert!` checks panic with short strings instead of
   ByteArrays, with the same messages. The nine components that the arithmetic profile leaves out
   are built with empty lookup elements instead of nine inlined clones of the real ones. Under this
   profile nothing reads those lookup elements.
3. **Bound (`--bound`).** The account calls `verify_payment_bound`, which makes the same checks and
   returns only `[chain, pool, binding]`. It also reads the proof's fields itself, in `Serde` order.
   Each failure exit in Cairo pads its result to the size of the function's return type. Returning
   three felts instead of a whole `Statement`, and failing in place instead of inside the derived
   deserializers of `CircuitProof` and `CommitmentSchemeProof`, removed most of that padding.

### Why Blake needed the trims

Packing fixes Poseidon, which comes from the virtual OS hashing the calldata for the transaction
hash. Blake comes from three places (`full` shape):

| Source | Baseline | Bound |
|---|---:|---:|
| Bootloader, hashing the OS program | 1,914 | 1,914 |
| OS, almost all hashing the account's bytecode | 7,997 | 7,135 |
| Bridge, Merkle checks of the client proof | 3,975 | 3,975 |

The OS hashes the whole bytecode of every function the transaction visits. In the packed build,
56,248 of the account's 61,944 felts sit in visited functions, but only about 19,000 of them run.
The two worst functions were `verify_payment` (5,146 felts, 774 run) and `CircuitAirNewImpl::new`
(4,122 felts, 314 run). In the bound build, 49,417 of 55,003 felts are hashed. `hashed.py` lists them, and `casm_calls.py` shows what calls a region makes.

## Method

- **Client proofs.** `prove_r6_suite.py` made the 22 R6 proofs, all with the pinned V6 circuit hash.
  `size_sample.py` made the 300 extra ones.
- **Baseline on live state.** `bench/adr27-d/measure_v6.py os` ran the deployed V6 statement account
  on Sepolia state from the local node. It only reads state. The rebuilt account's CASM bytecode and
  segment lengths equal the deployed class's. Its Sierra and class hash differ. The deployment notes
  (`bench/adr27-d/README.md`) say the declared copy was compiled with gas enabled, which is the
  likely reason. The OS executes and hashes the CASM, so the costs are the same.
- **Candidates on a synthetic state.** A class that is not on chain cannot run on live state.
  `state-fixture/` ports `bench/m31-append/state_fixture.rs` to a crate pinned to the OS runner's
  sequencer revision. It builds a one-contract state with valid roots and block hash.
  `os_fixture.py` serves it on loopback and runs `server/os-runner` against it. On the unchanged V6
  class the fixture reproduces the live run within 0.1% (3,441,788 against 3,444,634 steps). It
  gives the same Blake count and the same components over and at the limit.
- **Component sizes.** `prove-small trace` (proving `b54ed94f`, from `bench/m31-device-proof1`),
  summarised by `components.py`.
- **Blake attribution.** `blake-sites/` ports the September attribution tool to a crate. It finds
  the account's bytecode in the PIE and records its visited PCs.
- **Standalone checks.** `validate_packed.py` runs 43 cases on each candidate with `scarb execute`.
  It checks that the candidate returns exactly the baseline's `[chain, pool, token_out, binding]`
  for all ten honest proofs. It also checks that the candidate refuses:
  - the eleven forgeries the circuit admits, by the same named check;
  - tampered statement limbs, a flipped bit, and a trailing or missing felt;
  - encodings outside the packed form: a QM31 slot equal to P, a QM31 or hash felt at or above
    2^128, and a QM31 whose last slot is 2^32.
- **Proving.** `prove-small recursive` and `verify` on proving `b54ed94f`. `prove-outis/` is a small
  harness on a worktree of outis-wallet/proving at `outis-v0.3.1` (`8e5804af`). It calls
  `privacy_recursive_prove_once`, the path the Outis apps prove with, then
  `verify_recursive_circuit`. Peak memory is `/usr/bin/time`'s maximum resident set size, under a
  64 GiB cgroup cap with no swap, on the i9-10980XE development host.

## Reproduce

Paths are relative to the repository root. The runtime directory is
`~/.local/share/templar/runs/client-side`. Build outputs go under `target/`.

```sh
# Worktrees of the proving forks, detached at the pinned commits
git -C ~/development/proving worktree add --detach $PWD/target/proving-arith 250cc9c1e
git -C ~/development/proving worktree add --detach $PWD/target/proving-server b54ed94f8
git -C ~/development/outis-wallet/proving worktree add --detach $PWD/target/proving-outis 8e5804afd
# The client crate's optional oracle needs stwo 489a0f3 at target/direct-air/stwo

# Tools
(cd bench/m31-private-wrapper/client-port && cargo +nightly-2026-01-15 build --release --example prove_payment_r6 --example gen_cairo_consts)
(cd server/os-runner && PATH=<cairo-lang 0.14.3a3 venv>/bin:$PATH cargo build --release --locked)
python3 bench/m31-device-proof1/build.py prove-small
(cd bench/m31-small-path/state-fixture && CARGO_TARGET_DIR=../../../target/m31-small-path/state-fixture-target cargo build --release --offline)
(cd bench/m31-small-path/blake-sites && RUSTUP_TOOLCHAIN=nightly-2026-01-15 RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR=../../../target/m31-device-proof1/prove-small-target cargo build --release --offline)
(cd bench/m31-small-path/prove-outis && RUSTUP_TOOLCHAIN=nightly-2026-01-15 RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR=../../../target/m31-small-path/prove-outis-target cargo build --release --offline)

# Proofs and bridges
(cd bench/m31-private-wrapper/client-port && python3 prove_r6_suite.py ~/.local/share/templar/runs/r6-p1/proofs)   # rewrites results/stwo-client-r6/proofs/proofs.json; restore it
(cd bench/m31-private-wrapper/client-port && python3 build_bridge_arith.py results/stwo-client-r6/trusted-config.json ../../../target/m31-small-path/bridge-base)
python3 bench/m31-small-path/build_packed.py target/m31-small-path/bridge-base target/m31-small-path/bridge-packed
python3 bench/m31-small-path/build_packed.py target/m31-small-path/bridge-base target/m31-small-path/bridge-bound --bound

# Checks and runs (shown for the bound candidate)
python3 bench/m31-small-path/validate_packed.py target/m31-small-path/bridge-base target/m31-small-path/bridge-bound ~/.local/share/templar/runs/r6-p1/proofs RUN/validate-bound
target/m31-small-path/state-fixture-target/release/templar-state-fixture make target/m31-small-path/bridge-bound/target/contract/templar_membership_account_PaymentVerifierAccount.contract_class.json RUN/fixture/bound.json
python3 bench/m31-small-path/os_fixture.py RUN/fixture/bound.json ~/.local/share/templar/runs/r6-p1/proofs/full packed RUN/fixture-runs/bound-full
TEMPLAR_ADR27_RUN=RUN/baseline python3 bench/adr27-d/measure_v6.py os transfer full nft    # baseline, live Sepolia state
python3 bench/m31-small-path/size_sample.py 300 RUN/size-sample.jsonl transfer
target/m31-small-path/prove-outis-target/release/prove-outis RUN/fixture-runs/bound-full/os.pie.zip RUN/outis-prover/bound-full-18
python3 bench/m31-small-path/collect.py RUN
```

## Limits

- **Not reviewed.** The packed decoders, the trims and `verify_payment_bound` have had no Math
  Reviewer pass. A real change would also mean a new statement class, a new route on the routing
  adapter (deployed but never applied) and an SDK encoder.
- **The OS revision is September's.** The PIEs come from the virtual OS at sequencer `625929ac`. The
  `e0035ffc` prover proves and verifies them, but Sepolia's gateway accepts transactions run with
  the virtual OS at `148de445`. A submitted spend would need its OS run at that revision. The OS's
  own steps and Blake may move a little there.
- **The Blake margin is 0.6%.** About one proof in 700 would be over, by the sample above. Proving
  again until one fits would select proofs by size, which a hiding review would have to cover.
- **One machine.** Every time and memory figure comes from one x86 desktop, natively. No phone or
  browser has run the V6 proof.
- **Packing costs steps.** The bridge alone runs 13% more steps packed (2.04M to 2.30M on the
  `transfer` shape), which the shorter calldata hash in the OS partly offsets.

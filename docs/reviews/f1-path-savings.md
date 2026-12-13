# F1 Merkle path experiment

2026-12-13 · [Neon review](f1-neon-engineering.md) · [Baseline and proof scope](../f1-native.md) · [Measurements](../../bench/b2s/results/f1-paths.json)

**Keep the pinned F1 statement.** Skipping unused paths is feasible. Its
effect on native proving time is too uncertain to justify changing the class.
The private branch also makes execution work considerably more sensitive to
the evidence supplied for the same payment. If revisiting this optimization,
start with the public zero-root branch and a larger set of independent
witnesses. Profile Cairo proof generation and recursive verification-circuit
proving separately before investing in another statement change.

## Native proof results

Median seconds per recursive proof, three fresh processes per cell. The first
four cases are the existing F1 payment sequence. The last two are a paired
control. The parenthesized numbers count omitted paths in each alternative.

| Synthetic spend | Baseline | Private width | Public width |
|---|---:|---:|---:|
| Payment | 5.655 | 5.492 (2) | 5.242 (0) |
| Forward | 5.644 | 5.440 (3) | 5.518 (0) |
| Partial exit | 5.519 | 5.323 (3) | 5.458 (0) |
| Offline carry | 5.799 | 5.309 (5) | 5.363 (4) |
| Four flagged lots with evidence | 5.431 | 5.610 (0) | 5.644 (0) |
| Same lots retained without evidence | 5.430 | 5.775 (4) | 5.311 (0) |

Across the 12 runs of the payment sequence, median time was 5.645 s for
baseline, 5.442 s for private width and 5.452 s for public width. The public
branch saved 0.436 s on offline carry, but its payment run also saved 0.413 s
while skipping **zero** paths. In the paired control, private width took
0.345 s longer than baseline with four paths omitted. Class changes affect
the proof inputs and shape. This sample cannot isolate a time saving due to
the skipped hashes.

| Payment sequence | Median process peak RSS | Mean proof bytes |
|---|---:|---:|
| Baseline | 2.226 GiB | 231,640 |
| Private width | 2.177 GiB | 232,929 |
| Public width | 2.270 GiB | 235,035 |

The host was an Intel Core i9-10980XE with 16 Rayon threads. Each class and
case reused its own virtual OS execution artifact. Class order rotated across
cases and rounds. Timing covers the Outis `privacy_recursive_prove_once` call,
including its bootloader and precomputations. Peak RSS includes verification
and negative checks in that process. Wall time excludes the separate OS
execution, compilation and trace inspection. The same class and witness
reproduced the same proof bytes in each round. The 54 runs cover 18 distinct
proofs. These measurements do not predict
mobile performance.

## What changed in the experiment

The [F1 relation](../../bench/b2s/cairo/relation/src/provisional.cairo) consumes
two note paths and four decision paths. Each path costs 32 BLAKE2s node
evaluations. A dummy second input does not use its note root. A slot with
explicit code 3 (CARRY) does not use its decision root. An authenticated
flag or overdue pending decision also leads to retention, but **still requires
its path** when that evidence is supplied.

The [driver](../../bench/b2s/path_study.py) copies the workspace, checks that
the baseline rebuild matches the pinned class, then builds four alternatives.
All retain the 457-word witness, enforce digest widths and compute both
nullifiers. None changes the pool or the pinned relation.

| Branch | Paths skipped | Dependence on private choices |
|---|---|---|
| Baseline | None | Fixed path count |
| Private | Every explicit CARRY and a dummy second input's note path | Yes |
| Public | All four decision paths when the public decision root is zero | No new private branch |

Both experiments have two readers for a skipped path. The `read` variants keep
32 digest reads, including limb splitting. The `width` variants read exactly
64 checked u128 halves and omit the splits. The latter saved more OS steps
for every case with a skipped path, so they advanced to native proving.

## Why fewer hashes have limited impact

For offline carry, the private variant drops 160 of the relation's 232
compressions. The full bootloader records 3,155 BLAKE opcodes in the baseline
and 3,030 in the private width variant, a 4.0% reduction. The counts also
include work outside F1 and change with the compiled class. The observed OS
bitwise builtin count fell from 202 to 42, consistent with removing one level
XOR per skipped node.

| Offline carry | OS steps | Bootloader BLAKE opcodes | Padded base cells |
|---|---:|---:|---:|
| Baseline | 187,248 | 3,155 | 89,525,408 |
| Private, digest reads | 177,677 | 3,023 | 89,508,320 |
| Private, width checks | 158,375 | 3,030 | 89,508,320 |
| Public, digest reads | 179,774 | 3,051 | 89,514,016 |
| Public, width checks | 164,472 | 3,058 | 89,514,016 |

The [trace helper](../../bench/m31-small-path/prove-outis/examples/path_trace.rs)
runs the pinned privacy bootloader and sums the padded lengths of the Cairo
base columns. The shortest execution here saves 15.4% of OS steps but only
0.019% of base cells. Every measured case keeps a largest base column of
2²⁰ rows and a fixed lifting log of 23. These counts exclude interaction and
preprocessed columns and the recursive circuit. They explain why a drop in
OS steps alone is weak evidence of a faster recursive proof.

## Same public payment, different evidence

The paired control uses synthetic notes with four flagged lots. The owner
keeps every lot. One witness supplies four paths. The other selects CARRY in
all four slots and keeps the same nonzero decision root. The note openings,
outputs, time bounds, nullifiers and binding are identical. The driver checks
equal full expected OS messages within each class. The statement addresses
and class hashes differ across builds. These two fixtures exercise the
statement in isolation and make no claim about reachable pool history.

| Variant | OS steps with evidence | OS steps with CARRY | Gap | Equal base column counts by size? |
|---|---:|---:|---:|---|
| Baseline | 189,109 | 188,697 | 412 | Yes |
| Private width | 190,634 | 166,337 | 24,297 | No |
| Public width | 190,221 | 189,809 | 412 | Yes |

This difference matters to anyone able to observe execution work. Local steps
and internal trace dimensions are not public settlement fields. The experiment
does not establish that an outside observer can classify payments from recursive
proof bytes or timing. It also does not establish constant-time execution.

## Correctness checks and limits

- The [comparison](../../bench/b2s/check_paths.py) ran the same 474 cases on
  each of five builds. All matched Lean with 58 accepted and 416 rejected per
  build. Cases include all 320 potentially skipped halves at 2¹²⁸, maximal
  valid halves together, truncation, real zero-value membership and ownership,
  and evidence for flags and overdue lots. Rejections required the expected
  Cairo error. For each accepted case a separate instrumented executable
  returned the 25 serializer words before Poseidon. Every word agreed with
  the [Lean model](../../bench/b2s/path_words.lean).
- The driver checked a reconstructed class-specific fixture, the OS message
  and the bootloader preimage for all 30 traces. Each of the 54 timed proofs
  passed verification against the expected output and rejected all three
  negative controls. The baseline reproduced the four saved proof hashes.
- An independent math reviewer checked the experiment design and reviewed
  the generated Cairo differences. The existing Sierra equivalence results
  apply only to the baseline. Adopting either variant would require a new
  class review, updated extraction and proofs, and new deployment evidence.

## Reproduce

Use the [native prerequisites](../f1-native.md#reproduce) including the fixture
tool, OS runner and pinned Outis source. Run from the repository root with a
fresh ignored output directory. The loopback server uses synthetic state.
The directory contains private fixture inputs and traces. Use only test keys.

```sh
export RAYON_NUM_THREADS=16
export CARGO_TARGET_DIR="$PWD/target/m31-small-path/prove-outis-target"
RUSTFLAGS="-C target-cpu=native" cargo +nightly-2026-01-15 build --release --locked \
  --manifest-path bench/m31-small-path/prove-outis/Cargo.toml --bins --example path_trace
out=target/f1/path-experiment
python3 -I -B bench/b2s/path_study.py prepare "$out"
python3 -I -B bench/b2s/check_paths.py "$out"
python3 -I -B bench/b2s/path_study.py trace "$out"
python3 -I -B bench/b2s/path_study.py prove "$out"
python3 -I -B bench/b2s/path_study.py report "$out"
```

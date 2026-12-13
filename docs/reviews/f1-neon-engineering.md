# F1 engineering review

2026-12-13 · [Pilot rules](../provisional.md) · [Proof scope and reproduction](../f1-native.md)

Gemini 4 Neon XHigh reviewed a read-only snapshot of the working changes
relative to `6cdc19c` via `agy`. The snapshot included the new source files,
tests, Lean models and specifications alongside the tracked diff. It excluded
binary proofs, build outputs and unrelated files. The review covered functional
consistency, test coverage and performance. Neon did static inspection. The
measurements and regression checks below were run locally after review.
This work provides no independent security certification.

## What changed

- [Cairo and Lean comparison](../../bench/b2s/check_f1.py) runs independent
  Scarb executions concurrently after building once. It checks results in
  fixture order so a variant always follows its original binding. Six new cases
  cover repeated origins with different cutoffs, simultaneous retirement and
  mixed seal/carry evidence, each with small and maximum u128 amounts.
- [Native driver](../../bench/b2s/prove_f1.py) makes one Lean call for the four
  synthetic spends. Each spend still gets its own binding, message digest,
  expected OS output and proof verification.
- [Wallet tests](../../bench/wallet-formats/check_provisional.py) now exercise
  offline receipt through a registered contact. The previous payment fixture
  used the recipient's private change keys. Added checks cover final-only
  receipts without decision history and canonical encoding of labeled notes.
  The contact test uses a simulated registry and a known starting counter.
- [Pool tests](../../bench/b2s/pool/src/tests/test_pool_v4/provisional.cairo)
  show that a funding pause leaves private settlement, flagging, approval and
  partial withdrawal available. [Admission tests](../../bench/b2s/pool/src/tests/test_pool_v4/spigot.cairo)
  check that replacing a grant drops endorsement and reasserting the current
  incident mode invalidates old grants.
- [Research scripts](../../bench/provenance/README.md) reuse the 96 seeded
  schedules within each report. Both regenerated reports matched the existing
  Markdown files byte for byte.

## Local measurements

Median wall time over three isolated invocations per configuration on an
Intel Core i9-10980XE, Python 3.14.4, Scarb 2.18.0 and Lean 4.36.0. The comparison
used warm build caches and the same expanded suite on both sides. The research
baselines used the source snapshot taken before the edits.

| Command under `python3 -I -B` | Baseline | Updated |
|---|---:|---:|
| `bench/b2s/check_f1.py`, serial `--jobs 1` vs default four workers | 12.391 s | 4.253 s |
| `bench/provenance/sensitivity.py` | 17.807 s | 12.331 s |
| `bench/provenance/windows.py` | 4.941 s | 4.703 s |

These are development tool timings. Native proving time and on-chain gas were
outside the measurement. The pool and statement classes stayed unchanged.

## Validation

| Check | Result |
|---|---|
| Foundry pool suite | 311 passed, none ignored |
| Cairo and Lean on identical witnesses | 53 accepted, 79 rejected, zero mismatches |
| Pinned Sierra comparisons | 67 statement and 26 pool substitutions passed |
| Lean | Build and tests passed |
| Saved native proofs | All four reverified with the public replay |
| Wallet reference | 53 general and 8 F1 tests passed |
| Provenance research | 49 tests passed |

## Remaining decisions

1. **Keep the F1 verifier fixed.** The [pool proposal API](../../bench/b2s/pool/src/pool_v4.cairo)
   accepts shadow class toggles under keys other than R0 and P1. This includes
   the numeric key F1. A successful toggle leaves the F1 verifier unchanged.
   The [pilot documentation](../provisional.md#pool-configuration) now explains
   this behavior. Consider explicitly reserving the key at the next pool revision.
   Also use decision leaves to distinguish pending and flagged deposits. Both
   keep a nonzero unresolved review amount.
2. **Measure proof shape before changing Cairo.** The [follow-up study](f1-path-savings.md)
   compares both private and public branch conditions. The [relation](../../bench/b2s/cairo/relation/src/provisional.cairo)
   hashes paths even for carry slots and a dummy second input. Skipping those
   hashes would change work according to private input choices. Compare proof
   sizes, trace dimensions, memory and elapsed time across payment shapes
   before deciding whether the savings justify that privacy trade-off.
   Any change must retain all word reads and range checks and requires fresh
   class review, Sierra comparisons and native proof evidence.
3. **Keep sensitivity runs independent.** Neon suggested caching the extractor's
   control-flow analysis across operand changes. Operand IDs also enter return
   analysis. Reusing the wrong analysis could mask a changed equation. Compare
   every substitution against a full rebuild before adopting such a cache.

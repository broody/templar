# Comparing F1 and STRK20 payment proofs

13 December 2026 · [All 12 runs](../../bench/b2s/results/f1-payment-comparison.json) ·
[F1 proof scope](../f1-native.md) · [Pool execution gas](../../bench/b2s/README.md#measured-sizes-and-gas)

**Budget roughly the same proving time for both payments on the same device.**
On this desktop the CPU-optimized build saved 0.45 seconds for F1 compared with
the recorded STRK20 payment. Changing the build saved over four seconds for
each payment. Three repetitions of one input per protocol are enough to check
this comparison, but cannot establish typical wallet latency.

## Desktop measurements

Linux x86-64, Intel Core i9-10980XE, 16 Rayon threads, CPU only. Each row
summarizes three fresh processes. The ranges are the fastest and slowest
observations. Verification and maximum resident memory are medians.

| Build | Payment | Median prove | Range | Verify | Peak RSS |
|---|---|---:|---:|---:|---:|
| Default x86-64 | Outis STRK20 | 10.52 s | 10.52–10.58 s | 93 ms | 2.37 GiB |
| Default x86-64 | Templar F1 | 10.37 s | 10.29–10.38 s | 96 ms | 2.28 GiB |
| CPU-optimized | Outis STRK20 | 6.18 s | 6.15–6.22 s | 95 ms | 2.30 GiB |
| CPU-optimized | Templar F1 | 5.73 s | 5.68–5.75 s | 94 ms | 2.27 GiB |

Both builds use the Outis prover at `outis-v0.3.1` (`8e5804af`). The default
build links the timing harness to Outis's release libraries. The Templar
release build uses [`-C target-cpu=native`](../../bench/m31-small-path/prove-outis/Cargo.toml),
which enables AVX-512 on this host. We did not isolate individual CPU
instructions or other dependency build differences.

### What was timed

The [Rust timer](../../bench/m31-small-path/prove-outis/src/main.rs) starts
after loading the virtual OS execution archive (Cairo PIE). It measures
`privacy_recursive_prove_once`, including bootloader execution, precomputations,
Cairo proving and recursive proving. Verification has its own timer. Peak RSS
covers the process including verification and negative checks.

This excludes wallet startup, witness generation, RPC reads, virtual OS
execution to create the archive, relay submission and confirmation. Comparing
the 5.73 s desktop result with a 20 s phone or browser send would mix different
execution environments. No Templar phone or browser time has been measured.

### What was proved

- **STRK20.** The bundled Sepolia payment from `outis-wallet/prover` v0.3.1,
  `captures/pay`. We replayed its recorded state through Outis's transaction
  session and virtual OS and saved the resulting PIE with its original memory
  segments. The reference is the decoded proof from `response-213316.json`.
- **F1.** The [payment from two deposits](../provisional.md) on a synthetic
  one-contract state, using the baseline class in the [path study](f1-path-savings.md).
  The reference is the [saved payment proof](../../bench/b2s/results/f1-native/payment/proof.bin).
  The pool checks settlement separately in Foundry with simulated proof facts.

Runs alternated builds and payment types, one process at a time. All 12 proofs
verified and matched their respective reference bytes. Each verifier rejected
a changed output, a truncated proof and a flipped proof byte. The raw results
include proof hashes and execution dimensions. They contain no transaction
witnesses or Outis recordings.

| Execution measure | STRK20 | F1 |
|---|---:|---:|
| Virtual OS steps | 459,169 | 188,140 |
| Steps including the bootloader | 719,063 | 387,540 |
| BLAKE2s compressions | 5,328 | 3,155 |
| Padded Cairo base trace cells | 135,161,440 | 89,525,408 |
| Largest base column | 2²⁰ rows | 2²⁰ rows |
| Proof size | 223,086 bytes | 232,378 bytes |

F1 used 34% fewer base trace cells. Both runs still used a fixed lifting log
of 23 and the same recursive circuit. The [trace helper](../../bench/m31-small-path/prove-outis/examples/path_trace.rs)
counts only the base columns. A smaller base trace does not imply a
proportional reduction in total proof time or proof bytes.

## Next measurement

Keep the pinned F1 statement for the [device comparison](../../TODO.md#next-milestones).
Start with the Outis browser worker, then repeat on Android. On each device
use the same prover revision and thread settings for both payments. Report
warm and cold runs separately. Record preparation, OS, proving, verification
and submission times, peak memory, and any failed or retried runs. Compare
proof bytes with the reference for each replay before reporting timings.

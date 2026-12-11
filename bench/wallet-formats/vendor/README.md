# Vendored third-party files

The wallet formats checks use these files offline. They are copied unchanged from their sources.

## HQC v5.1.0 (`hqc-v5.1.0/`)

- **Source:** the official HQC repository, https://gitlab.com/pqc-hqc/hqc, tag `v5.1.0`
  (2026-10-26). The tagged archive `hqc-v5.1.0.tar.gz` had SHA-256
  `66fa3238403dc45bf3b63d097c05d307407d6bf5655582d536ced4c2a0464c7f`.
- **Specification:** `hqc_specifications_v5.1.pdf` (2026-11-09) from https://pqc-hqc.org,
  SHA-256 `45be0bc16b6a44836a5f6d9f7bafbaf39e368d0bceac6aa1fea64d1320471b2f`. It is converted to
  text in `hqc_specifications_v5.1.txt`.
- **Copied:**
  - the reference C code (`src-ref/`, `src-common/`, `lib/fips202`, `lib/nist-rng`);
  - HQC-1's 100 known-answer tests and their intermediate values (`kats/hqc-1/`);
  - `CHANGELOG`, `LICENSE` and `README.md`.
- **Known-answer file:** `kats/hqc-1/PQCkemKAT_32.rsp` has SHA-256
  `c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e`. The checks pin this value.
- **Licence:** the HQC code and its FIPS 202 code are public domain, as `hqc-v5.1.0/LICENSE`
  states. `lib/nist-rng` is NIST software under the notice at the top of `rng.c` and `rng.h`. It
  may be copied as long as that notice stays intact.

## X-Wing draft 06 test vectors (`x-wing-draft06/`)

- **Source:** `tests/test-vectors.json` of the RustCrypto `x-wing` crate, version 0.1.1
  (https://github.com/RustCrypto/KEMs/tree/master/x-wing). That version implements
  draft-connolly-cfrg-xwing-kem-06.
- **File:** `test-vectors.json` has SHA-256
  `a8726596f4c7629590f727b1bbeb483f6932292fbf5fd85c9cbb803190014f00`.
- **Licence:** Apache-2.0 or MIT, at your option, as the crate declares.

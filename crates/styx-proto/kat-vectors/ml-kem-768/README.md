# ML-KEM-768 KAT vectors (FIPS 203)

Used by `crates/styx-proto/src/crypto/kem.rs` to validate the ML-KEM-768
wrapper against NIST's official Algorithmic Validation Program (ACVP) test
vectors. Required by SPEC §5 ("No primitive ships without KATs") and
tracked open-problem closure for SPEC §18 #8.

## Source

- Repository: `github.com/usnistgov/ACVP-Server`
- Paths:
  - `gen-val/json-files/ML-KEM-keyGen-FIPS203/`
  - `gen-val/json-files/ML-KEM-encapDecap-FIPS203/`
- Pinned commit: `15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0`

NIST does not publish per-file hashes for these vectors; authenticity is
anchored on "official `usnistgov` repository + pinned commit". The SHA-256
values below are recorded here so that future drift (vector replacement,
silent revision, local corruption) is detected by the test suite.

## Files and SHA-256

| File | SHA-256 |
|------|---------|
| `ML-KEM-keyGen-FIPS203-prompt.json` | `3f9ce34f6c836c77958bad2729e837c3b213f44ac36c3065976e7acca6389523` |
| `ML-KEM-keyGen-FIPS203-expectedResults.json` | `a253d0ad91c95ebea5b409673defef0aa49d65d4ed72286399e2e798ddf073a4` |
| `ML-KEM-encapDecap-FIPS203-prompt.json` | `91d405f78eb450d42e59e40948148212566e7b31b3ff953366c01c084152a0e3` |
| `ML-KEM-encapDecap-FIPS203-expectedResults.json` | `5f1544d9604ca27c0388d114344fa14ee4d8f8e902a1c13832aa8ff5db3c535d` |

## Coverage

The KAT module `crypto::kem::kat::nist_acvp_*` reads these files at test
time and asserts byte-equality for ML-KEM-768 only (vectors for ML-KEM-512
and ML-KEM-1024 are present but skipped):

- `keyGen`: `from_seed(d || z)` → `(ek, dk)`
- `encapsulation`: `encapsulate_deterministic(ek, m)` → `(c, K)`
- `decapsulation`: `decapsulate(dk, c)` → `K`

Each KAT test recomputes the SHA-256 of its source file and asserts it
matches the value in this README — a drift check independent of the KAT
itself.

# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Independent NIST ACVP SLH-DSA-SHA2-128s (FIPS 205) conformance vectors for
  keyGen, sigGen, and sigVer, including deterministic/randomized pure and
  internal-interface cases and the exact pure/empty-context envelope, with
  source commit and file hashes recorded in
  `tests/vectors/slh-dsa-sha2-128s-acvp.json`.
- Native tests now compile and exercise the public WASM wrapper
  (`c/slh128s_wasm.c`) against ACVP keyGen vectors and a pure/empty-context
  digest envelope KAT independently checked with OpenSSL 3.5.9.
- WASM integration test (`scripts/test-wasm.mjs`) against the built `dist/`
  artifact covering ACVP keyGen vectors, the pure/empty-context digest envelope
  KAT, optrand randomization, one-key-per-instance, and wipe behaviour.

### Changed

- Corrected the trust-model documentation: the WASM boundary provides API
  containment, not key isolation. `HEAPU8` exposes all linear memory, including
  the stored secret key and caller-provided seed buffers; the 48-byte seed
  remains in module memory until `_slh128s_wipe()`, which zeroes only the
  stored key buffer and does not scrub caller or stack copies.

## [0.1.0] - 2026-12-22

### Added

- In-house C/WASM SLH-DSA-SHA2-128s signer for final FIPS 205 (pure mode, empty
  context), with a deterministic top-layer XMSS tree cache.
- Pinned Emscripten 6.0.13 build script (`build-wasm.sh`) producing
  `dist/slh128s_wasm.wasm` and local glue/integrity files; `dist/` is gitignored
  and the WASM binary is the GitHub Release artifact.
- Native C99 tests for SHA-256/MGF1 boundary cases, top-layer tree cache
  equivalence/fallbacks, and multi-key behavior.
- Manual-only CI (`workflow_dispatch`) for native C tests and pinned WASM
  rebuild; tag-triggered release workflow publishing the WASM artifact.

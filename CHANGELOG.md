# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

# Security

This signer is **experimental and unaudited**. It has not completed an external
security review. Do not use it to protect real funds or treat it as production
infrastructure without an independent audit.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Report it
privately through GitHub's **Private vulnerability reporting** on this
repository (Security tab → "Report a vulnerability", or
<https://github.com/nixprotocol/slh-dsa-sha2-128s-signer/security/advisories/new>)
and include:

- affected commit/tag and the SHA-256 of the WASM artifact (`slh128s_wasm.wasm`);
- a minimal reproduction or failing vector;
- impact assessment and any suggested fix.

## Scope

This repository contains the standalone C/WASM signer for final FIPS 205
SLH-DSA-SHA2-128s (pure mode, empty context): `c/`, `build-wasm.sh`, native
tests, and the release workflow that publishes `dist/slh128s_wasm.wasm`.

- The WASM API accepts a 48-byte seed and returns only the public key and
  signatures, but this is **API containment, not key isolation**. The module
  exports `HEAPU8`, exposing its entire linear memory, including the stored
  secret key and caller-supplied seed buffers. The seed (the first 48 bytes of
  the stored secret key) remains discoverable in module memory until
  `_slh128s_wipe()`; stack temporaries and caller-side buffers may also retain
  copies. `_slh128s_wipe()` zeroes the module's stored 64-byte secret-key buffer
  but does not scrub copies held elsewhere. Callers must clear their own seed
  buffers after key generation, call `_slh128s_wipe()` when done, and treat any
  code sharing the module's memory realm as trusted.
- The signer performs no network I/O and reads no files at runtime; the WASM
  binary is loaded by the embedding host.
- The signer does not verify signatures on-chain. The canonical Solidity
  verifier lives in the separate `slh-dsa-sha2-128s-verifier` repository.
- The JavaScript loader, wallet derivation, and package wrapper live in the
  NixWallet wallet repository and are out of scope for this repository.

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

- Secret keys are loaded and used inside the WASM module; callers receive only
  the public key and signatures.
- The signer performs no network I/O and reads no files at runtime; the WASM
  binary is loaded by the embedding host.
- The signer does not verify signatures on-chain. The canonical Solidity
  verifier lives in the separate `slh-dsa-sha2-128s-verifier` repository.
- The JavaScript loader, wallet derivation, and package wrapper live in the
  NixWallet wallet repository and are out of scope for this repository.

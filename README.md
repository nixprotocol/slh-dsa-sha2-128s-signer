# SLH-DSA-SHA2-128s signer (C/WASM)

In-house C/WASM signer for **final FIPS 205 SLH-DSA-SHA2-128s** (pure mode, empty
context; `n=16, h=63, d=7, h'=9, a=12, k=14, w=16, m=30`).

> **Status: experimental and unaudited.** This repository has not completed an
> external security audit. Do not use it to protect real funds or treat it as
> production infrastructure without an independent audit. See [`SECURITY.md`](SECURITY.md).

This is the standalone, artifact-only signer repository: C sources, the pinned
Emscripten build, native conformance tests, and WASM integration tests. It does
not ship a JavaScript loader, package metadata, or wallet key derivation; the
NixWallet wallet repository owns its runtime loader/derivation and pins this
build's artifact hashes. The release artifact is the WASM binary
`slh128s_wasm.wasm`.

## Build

Requires Emscripten 6.0.13 on `PATH` (`-O3 -flto`, fixed 32 MiB linear memory,
`ALLOW_MEMORY_GROWTH=0`):

```sh
./build-wasm.sh
node scripts/check-integrity.mjs
```

The build produces local, gitignored outputs under `dist/`:

- `dist/slh128s_wasm.wasm` — compiled signer binary, SHA-256
  `661e528709e875223d5df06db807e8b5e02aa5f4ad44a7ebf0e2407766b7cb23`
- `dist/slh128s_wasm.mjs` — Emscripten ES-module glue, SHA-256
  `f383cf62ed82aa04e484270b15060ff3edf4834b5f2f89f745f41de333cb782f`
- `dist/wasm128s-integrity.mjs`, `dist/integrity.json` — hash manifest generated
  by the build

The build fails if the glue or WASM hashes differ from the pinned Emscripten
6.0.13 build. Set `ALLOW_WASM_DRIFT=1` only for an intentional build change, then
update the pins in `build-wasm.sh` and `scripts/check-integrity.mjs` and publish
a new version.

## Release artifact

Pushing a `v*` tag runs `.github/workflows/release.yml`, which verifies lint and
native C tests, rebuilds with Emscripten 6.0.13, checks the pinned hashes, runs
the WASM integration tests, and attaches **only** `dist/slh128s_wasm.wasm` to
the GitHub Release. The `main` workflow is manual-only (`workflow_dispatch`).

Consumers embedding the WASM must supply their own loader/glue compatible with
the module's exports and verify the pinned WASM SHA-256 before compiling and
instantiating it. The module exposes:

- `_slh128s_keygen(seed48, pk32)` — one key per module instance; returns `-5` if
  a key is already loaded
- `_slh128s_sign_digest(digest32, optrand16, sig)` — signs the pure/empty-context
  envelope `0x00 0x00 || digest` into a 7,856-byte signature; `optrand16` is
  the 16-byte `opt_rand` input to `PRF_msg` (FIPS 205 deterministic signing
  passes `PK.seed` here)
- `_slh128s_wipe()`, `_slh128s_sig_bytes()`, `_slh128s_pk_bytes()`,
  `_slh128s_sk_bytes()`, `_malloc`, `_free`, and the linear-memory `HEAPU8`

**Trust model: API containment, not key isolation.** The exported API does not
return secret key material: `_slh128s_keygen` accepts the 48-byte seed and
callers receive only the 32-byte public key (`PK.seed || PK.root`) and
signatures. That is an API boundary, not an isolation boundary. The module
exports `HEAPU8`, which exposes its entire linear memory, and the seed arrives
through that same caller-controlled memory. `_slh128s_keygen` stores the seed
(the first 48 bytes of the 64-byte secret key: `SK.seed || SK.prf || PK.seed`)
in the module's key buffer, so after a caller clears its own seed allocation the
48-byte value remains discoverable in linear memory until `_slh128s_wipe()`.
Stack temporaries and caller-side buffers may also retain copies.

`_slh128s_wipe()` zeroes the module's stored 64-byte secret-key buffer and
disables signing until a new key is loaded, but it does not scrub copies held
elsewhere (caller buffers, JavaScript-side memory, or temporary stack copies).
Callers should clear their own seed buffer after key generation, call
`_slh128s_wipe()` when the key is no longer needed, and treat any code sharing
the module's memory realm as trusted.

## Repository layout

| Path | Description |
|---|---|
| `c/` | C signer: adapts the vendored SPHINCS+ reference C sources (MIT upstream; see [`c/LICENSE.upstream`](c/LICENSE.upstream)) to the final FIPS 205 SHA2-128s parameter row. No external SLH-DSA implementation is used at runtime. |
| `c/slh128s_wasm.c` | WASM API entry points (`slh128s_keygen`, `slh128s_sign_digest`, `slh128s_wipe`, size getters). |
| `c/top_tree_cache.c` | 128s-only top-layer XMSS tree cache. |
| `build-wasm.sh` | Pinned Emscripten 6.0.13 build script; writes gitignored `dist/`. |
| `scripts/test-c.mjs` | Native C99 tests (SHA-256/MGF1 boundaries, top-tree cache, multi-key, NIST ACVP keyGen/sigGen/sigVer conformance, and the WASM wrapper API compiled natively). |
| `scripts/test-wasm.mjs` | WASM integration tests against the built `dist/` artifact (ACVP keyGen, pure/empty-context digest envelope KAT, wipe + memory-containment behaviour). |
| `scripts/check-integrity.mjs` | Data-only audit of the built `dist/` against independent hash pins. |
| `scripts/lint.mjs` | Syntax/text lint for the repository scripts and docs. |
| `tests/test_c_signer.c` | Native signer test harness. |
| `tests/vectors/slh-dsa-sha2-128s-acvp.json` | Selected NIST ACVP SLH-DSA-SHA2-128s FIPS 205 vectors with source commit, file hashes, and pure/empty-context digest envelope KAT. |
| `.github/workflows/` | Manual-only CI and tag-triggered WASM-only release workflow. |

## Test

Requires Node.js 22.12+ (plus a C99 compiler for the native tests; Emscripten is
only needed to rebuild `dist/`). No npm dependencies:

```sh
node scripts/lint.mjs
node scripts/test-c.mjs
./build-wasm.sh                    # produces dist/
node scripts/check-integrity.mjs
node scripts/test-wasm.mjs         # against the built dist/ artifact
```

## License

MIT (`LICENSE`); the adapted SPHINCS+ reference C sources retain their upstream
license in [`c/LICENSE.upstream`](c/LICENSE.upstream). See
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

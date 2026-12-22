# SLH-DSA-SHA2-128s signer (C/WASM)

In-house C/WASM signer for **final FIPS 205 SLH-DSA-SHA2-128s** (pure mode, empty
context; `n=16, h=63, d=7, h'=9, a=12, k=14, w=16, m=30`).

> **Status: experimental and unaudited.** This repository has not completed an
> external security audit. Do not use it to protect real funds or treat it as
> production infrastructure without an independent audit. See [`SECURITY.md`](SECURITY.md).

This is the standalone, artifact-only signer repository: C sources, the pinned
Emscripten build, and native tests. It does not ship a JavaScript loader,
package metadata, or wallet key derivation; the NixWallet wallet repository owns
its runtime loader/derivation and pins this build's artifact hashes. The release
artifact is the WASM binary `slh128s_wasm.wasm`.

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
native C tests, rebuilds with Emscripten 6.0.13, checks the pinned hashes, and
attaches **only** `dist/slh128s_wasm.wasm` to the GitHub Release. The `main`
workflow is manual-only (`workflow_dispatch`).

Consumers embedding the WASM must supply their own loader/glue compatible with
the module's exports and verify the pinned WASM SHA-256 before compiling and
instantiating it. The module exposes:

- `_slh128s_keygen(seed48, pk32)` — one key per module instance; returns `-5` if
  a key is already loaded
- `_slh128s_sign_digest(digest32, optrand16, sig)` — signs the pure/empty-context
  envelope `0x00 0x00 || digest` into a 7,856-byte signature
- `_slh128s_wipe()`, `_slh128s_sig_bytes()`, `_slh128s_pk_bytes()`,
  `_slh128s_sk_bytes()`, `_malloc`, `_free`, and the linear-memory `HEAPU8`

Secret key material stays inside WASM memory; callers receive only the 32-byte
public key (`PK.seed || PK.root`) and signatures.

## Repository layout

| Path | Description |
|---|---|
| `c/` | C signer: adapts the vendored SPHINCS+ reference C sources (MIT upstream; see [`c/LICENSE.upstream`](c/LICENSE.upstream)) to the final FIPS 205 SHA2-128s parameter row. No external SLH-DSA implementation is used at runtime. |
| `c/slh128s_wasm.c` | WASM API entry points (`slh128s_keygen`, `slh128s_sign_digest`, `slh128s_wipe`, size getters). |
| `c/top_tree_cache.c` | 128s-only top-layer XMSS tree cache. |
| `build-wasm.sh` | Pinned Emscripten 6.0.13 build script; writes gitignored `dist/`. |
| `scripts/test-c.mjs` | Native C99 tests (SHA-256/MGF1 boundaries, top-tree cache, multi-key). |
| `scripts/check-integrity.mjs` | Data-only audit of the built `dist/` against independent hash pins. |
| `scripts/lint.mjs` | Syntax/text lint for the repository scripts and docs. |
| `tests/test_c_signer.c` | Native signer test harness. |
| `.github/workflows/` | Manual-only CI and tag-triggered WASM-only release workflow. |

## Test

Requires Node.js 22.12+ and a C99 compiler (no Emscripten or npm dependencies):

```sh
node scripts/lint.mjs
node scripts/test-c.mjs
node scripts/check-integrity.mjs   # after ./build-wasm.sh
```

## License

MIT (`LICENSE`); the adapted SPHINCS+ reference C sources retain their upstream
license in [`c/LICENSE.upstream`](c/LICENSE.upstream). See
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

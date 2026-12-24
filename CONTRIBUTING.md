# Contributing

Thanks for considering a contribution. This repository is a single-purpose,
standalone C/WASM signer; keep changes small and focused. Participation is
governed by the [Code of Conduct](CODE_OF_CONDUCT.md). Security issues follow
[SECURITY.md](SECURITY.md) — do not open public issues for them. Release notes
live in [CHANGELOG.md](CHANGELOG.md).

## Development

Requires Node.js 22.12+ (for the C test/lint scripts) and a C99 compiler.
Rebuilding `dist/` requires Emscripten 6.0.13 on `PATH`.

```bash
node scripts/lint.mjs
node scripts/test-c.mjs          # native C tests (no Emscripten)
./build-wasm.sh                  # rebuild dist/ and enforce pinned hashes
node scripts/check-integrity.mjs # audit the built dist/ artifacts against pins
node scripts/test-wasm.mjs       # WASM integration tests against dist/
```

- Do not commit private keys, mnemonics used for funds, RPC credentials, `.env`
  files, or other secrets. `dist/` is generated and gitignored.
- Any change to `c/` or the build flags that changes the WASM artifact hashes is
  a new signer version: update the pins in `build-wasm.sh` and
  `scripts/check-integrity.mjs`, rerun the native tests, and coordinate
  consumers.
- Add or update tests for behavior changes.

## Security issues

Do not open a public issue for a suspected vulnerability. Follow
[`SECURITY.md`](SECURITY.md) instead.

## License

By contributing, you agree that your contributions are licensed under the
repository's MIT license (see [`LICENSE`](LICENSE)). The vendored SPHINCS+
reference-derived C sources retain their upstream license in
[`c/LICENSE.upstream`](c/LICENSE.upstream).

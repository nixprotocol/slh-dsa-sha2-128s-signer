## Summary

<!-- What changed and why? -->

## Checklist

- [ ] I ran `node scripts/lint.mjs`, `node scripts/test-c.mjs`, and (if I changed build inputs) `./build-wasm.sh && node scripts/check-integrity.mjs`.
- [ ] I updated tests for behavior changes; no real keys, mnemonics, or secrets are included.
- [ ] If `c/` or build flags changed, I updated the pinned hashes in `build-wasm.sh` and `scripts/check-integrity.mjs` and documented the new signer version.
- [ ] I updated docs (`README.md`, `CHANGELOG.md`) where needed.

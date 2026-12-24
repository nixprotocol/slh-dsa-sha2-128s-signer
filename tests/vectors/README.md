# Test vectors

`slh-dsa-sha2-128s-acvp.json` contains selected NIST ACVP vectors for
**SLH-DSA-SHA2-128s (FIPS 205)**, extracted from the NIST ACVP-Server repository
at commit `3adf0837732eab0f801b387692b2db2166687208`:

- `gen-val/json-files/SLH-DSA-keyGen-FIPS205/{prompt,expectedResults}.json`
- `gen-val/json-files/SLH-DSA-sigGen-FIPS205/{prompt,expectedResults}.json`
- `gen-val/json-files/SLH-DSA-sigVer-FIPS205/{prompt,expectedResults}.json`

The fixture's `source.files` records each source path and its SHA-256. It
contains:

- **keyGen**: all 10 SLH-DSA-SHA2-128s vectors (`skSeed || skPrf || pkSeed`,
  expected `sk` and `pk`);
- **sigGen**: deterministic and randomized external-pure vectors (including
  empty-context vectors `tgId 19 / tcId 159` and `tgId 55 / tcId 471`), plus
  internal-interface vectors;
- **sigVer**: external-pure and internal-interface vectors covering passing,
  failing, and malformed-length signatures;
- **pureEmptyContextDigestKat**: a FIPS 205 pure/empty-context signature over a
  32-byte digest using the `slh128s_sign_digest` envelope
  (`0x00 0x00 || digest`), with deterministic `opt_rand = PK.seed`, using the
  key from keyGen `tcId 1`. The expected signature was generated and verified
  independently with OpenSSL 3.5.9 deterministic SLH-DSA-SHA2-128s signing and
  matches the C/WASM implementation byte-for-byte.

`scripts/test-c.mjs` compiles the native C tests against these vectors (and
compiles `c/slh128s_wasm.c` natively to exercise the public wrapper).
`scripts/test-wasm.mjs` runs the keyGen vectors and the digest-envelope KAT
against the built `dist/` WASM artifact.

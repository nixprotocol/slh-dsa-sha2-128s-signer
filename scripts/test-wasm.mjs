#!/usr/bin/env node
// WASM integration tests against the built dist/ artifact.
//
// Requires ./build-wasm.sh to have produced dist/slh128s_wasm.mjs and
// dist/slh128s_wasm.wasm. Exercises the public exported API only:
//   - NIST ACVP SLH-DSA-SHA2-128s keyGen vectors through _slh128s_keygen;
//   - the exact pure/empty-context digest envelope (0x00 0x00 || digest32)
//     through _slh128s_sign_digest against an independently generated
//     OpenSSL 3.5.9 deterministic KAT for ACVP keyGen tcId 1;
//   - one-key-per-instance, wipe, and memory-containment behaviour.
//
// The WASM module intentionally exposes signing only (no verify entry point),
// so ACVP sigVer vectors and full arbitrary-message sigGen vectors are covered
// by scripts/test-c.mjs against the same C sources, including the public
// wrapper compiled natively. This test covers the built artifact itself.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const gluePath = path.join(root, 'dist', 'slh128s_wasm.mjs');
const wasmPath = path.join(root, 'dist', 'slh128s_wasm.wasm');
const fixturePath = path.join(root, 'tests', 'vectors', 'slh-dsa-sha2-128s-acvp.json');

if (!fs.existsSync(gluePath) || !fs.existsSync(wasmPath)) {
  throw new Error('dist/ WASM artifact not found; run ./build-wasm.sh first');
}
const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
const { default: createSLH128sSigner } = await import(pathToFileURL(gluePath).href);
const mod = await createSLH128sSigner();

const SIG_BYTES = 7856;
const PK_BYTES = 32;
const SK_BYTES = 64;
const SEED_BYTES = 48;

assert.equal(typeof mod._slh128s_keygen, 'function');
assert.equal(typeof mod._slh128s_sign_digest, 'function');
assert.equal(typeof mod._slh128s_wipe, 'function');
assert.equal(typeof mod._malloc, 'function');
assert.equal(typeof mod._free, 'function');
assert.equal(mod._slh128s_sig_bytes(), SIG_BYTES);
assert.equal(mod._slh128s_pk_bytes(), PK_BYTES);
assert.equal(mod._slh128s_sk_bytes(), SK_BYTES);

const heap = () => mod.HEAPU8;
assert.ok(heap() instanceof Uint8Array, 'module must export linear-memory HEAPU8 view');

const ptrs = {
  seed: mod._malloc(SEED_BYTES),
  pk: mod._malloc(PK_BYTES),
  digest: mod._malloc(32),
  optrand: mod._malloc(16),
  sig: mod._malloc(SIG_BYTES),
};
for (const [name, ptr] of Object.entries(ptrs)) {
  assert.notEqual(ptr, 0, `_malloc failed for ${name}`);
}
const write = (ptr, bytes) => heap().set(bytes, ptr);
const read = (ptr, len) => Buffer.from(heap().subarray(ptr, ptr + len));
const hex = (bytes) => Buffer.from(bytes).toString('hex').toUpperCase();
const seedOf = (v) => Buffer.from(v.skSeed + v.skPrf + v.pkSeed, 'hex');

function countOccurrences(haystack, needle) {
  let count = 0;
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    count++;
  }
  return count;
}

let keygenCount = 0;
for (const v of fixture.keyGen) {
  const seed = seedOf(v);
  assert.equal(seed.length, SEED_BYTES, `seed length for keyGen tcId ${v.tcId}`);
  assert.equal(mod._slh128s_wipe(), 0);
  write(ptrs.seed, seed);
  assert.equal(mod._slh128s_keygen(ptrs.seed, ptrs.pk), 0,
    `keygen should succeed for ACVP keyGen tcId ${v.tcId}`);
  assert.equal(hex(read(ptrs.pk, PK_BYTES)), v.pk.toUpperCase(),
    `public key mismatch for ACVP keyGen tcId ${v.tcId}`);
  assert.equal(mod._slh128s_keygen(ptrs.seed, ptrs.pk), -5,
    `second keygen in one instance must return -5 (tcId ${v.tcId})`);
  keygenCount++;
}

// Exact pure/empty-context digest envelope through the public WASM API.
const kat = fixture.pureEmptyContextDigestKat;
const katKey = fixture.keyGen.find((v) => v.tcId === kat.keygenTcId);
assert.ok(katKey, `missing keyGen vector for envelope KAT tcId ${kat.keygenTcId}`);
const katSeed = seedOf(katKey);
const digest = Buffer.from(kat.digest, 'hex');
const optrand = Buffer.from(kat.optrand, 'hex');
const expectedSig = Buffer.from(kat.signature, 'hex');
assert.equal(digest.length, 32);
assert.equal(optrand.length, 16);
assert.equal(expectedSig.length, SIG_BYTES);

assert.equal(mod._slh128s_wipe(), 0);
write(ptrs.seed, katSeed);
assert.equal(mod._slh128s_keygen(ptrs.seed, ptrs.pk), 0);
assert.equal(hex(read(ptrs.pk, PK_BYTES)), katKey.pk.toUpperCase());

// Clear the caller's seed allocation. HEAPU8 exposes the whole linear memory,
// so the 48-byte seed (the first 48 bytes of the stored 64-byte secret key)
// still remains discoverable in module memory until _slh128s_wipe(): this is
// API containment, not key isolation. The test asserts the documented state.
heap().fill(0, ptrs.seed, ptrs.seed + SEED_BYTES);
assert.ok(countOccurrences(heap(), katSeed) >= 1,
  'expected seed to remain in linear memory after clearing caller copy');

write(ptrs.digest, digest);
write(ptrs.optrand, optrand);
assert.equal(mod._slh128s_sign_digest(ptrs.digest, ptrs.optrand, ptrs.sig), 0);
const sig = read(ptrs.sig, SIG_BYTES);
assert.equal(hex(sig), kat.signature.toUpperCase(),
  'pure/empty-context digest envelope signature mismatch');

// A different optrand must yield a different signature.
const altOptr = Buffer.from(optrand);
altOptr[0] ^= 0x01;
write(ptrs.optrand, altOptr);
assert.equal(mod._slh128s_sign_digest(ptrs.digest, ptrs.optrand, ptrs.sig), 0);
const altSig = read(ptrs.sig, SIG_BYTES);
assert.notEqual(hex(altSig), hex(sig), 'optrand must randomize the signature');

// _slh128s_wipe clears the stored key buffer and disables signing.
assert.equal(mod._slh128s_wipe(), 0);
assert.equal(countOccurrences(heap(), katSeed), 0,
  'seed must be gone from module memory after _slh128s_wipe()');
write(ptrs.optrand, optrand);
assert.equal(mod._slh128s_sign_digest(ptrs.digest, ptrs.optrand, ptrs.sig), -2,
  'signing after wipe must return -2');

// A fresh key can be loaded after wipe.
const next = fixture.keyGen[0];
write(ptrs.seed, seedOf(next));
assert.equal(mod._slh128s_keygen(ptrs.seed, ptrs.pk), 0);
assert.equal(hex(read(ptrs.pk, PK_BYTES)), next.pk.toUpperCase());
assert.equal(mod._slh128s_wipe(), 0);

console.log(`WASM signer tests ok: ${keygenCount} ACVP keyGen vectors, ` +
  'pure/empty-context digest envelope KAT, one-key guard, optrand randomization, ' +
  'wipe + memory-containment checks passed.');

// Native C test runner for the 128s signer:
//   - SHA-256 / MGF1 output equivalence against Node's crypto (all boundary
//     lengths and incremental/seeded-state variants);
//   - top-layer tree cache differential vs the uncached treehash for boundary
//     and sampled leaf indices, cache fallback branches, and multi-key process
//     behaviour.
// Requires a C99 compiler (CC or cc) on PATH; no Emscripten needed.

import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const signerDir = path.resolve(__dirname, '..');
const cDir = path.join(signerDir, 'c');
const testSrc = path.join(signerDir, 'tests', 'test_c_signer.c');
const sources = [
  'address.c', 'fors.c', 'hash_sha2.c', 'merkle.c', 'randombytes.c', 'sha2.c',
  'sign.c', 'utils.c', 'utilsx1.c', 'wots.c', 'wotsx1.c',
  'thash_sha2_simple.c', 'top_tree_cache.c',
].map((f) => path.join(cDir, f));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nixw-128s-c-test-'));
const bin = path.join(tmp, 'test_c_signer');
try {
  const cc = process.env.CC || 'cc';
  const compile = spawnSync(cc, ['-O2', '-std=c99', '-I', cDir, ...sources, testSrc, '-o', bin], {
    encoding: 'utf8',
  });
  if (compile.error) {
    throw new Error(`failed to run C compiler ${cc}: ${compile.error.message}`);
  }
  if (compile.status !== 0) {
    throw new Error(`C compile failed:\n${compile.stderr || compile.stdout}`);
  }

  const run = spawnSync(bin, [], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (run.error) throw new Error(`failed to run C test binary: ${run.error.message}`);
  if (run.status !== 0) {
    throw new Error(`C test binary failed (status ${run.status}):\n${run.stdout}\n${run.stderr}`);
  }

  const lines = run.stdout.split('\n').filter(Boolean);
  const sha = (hex) => crypto.createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
  function mgf1(seedHex, outLen) {
    const seed = Buffer.from(seedHex, 'hex');
    const parts = [];
    let total = 0;
    for (let i = 0; total < outLen; i++) {
      const ctr = Buffer.alloc(4);
      ctr.writeUInt32BE(i, 0);
      const h = crypto.createHash('sha256').update(Buffer.concat([seed, ctr])).digest();
      parts.push(h);
      total += h.length;
    }
    return Buffer.concat(parts).subarray(0, outLen).toString('hex');
  }

  let hashCount = 0;
  let mgfCount = 0;
  const labels = new Set();
  const results = [];
  for (const line of lines) {
    const parts = line.split(' ');
    if (parts[0] === 'HASH') {
      const [, label, inputHex, digestHex] = parts;
      if (!label || inputHex === undefined || !digestHex) throw new Error(`malformed HASH line: ${line}`);
      if (labels.has(label)) throw new Error(`duplicate HASH label: ${label}`);
      labels.add(label);
      if (sha(inputHex) !== digestHex) throw new Error(`SHA-256 mismatch for ${label}`);
      hashCount++;
    } else if (parts[0] === 'MGF1') {
      const [, outLenStr, seedHex, outHex] = parts;
      const outLen = Number(outLenStr);
      if (!Number.isInteger(outLen) || !seedHex || !outHex) throw new Error(`malformed MGF1 line: ${line}`);
      if (mgf1(seedHex, outLen) !== outHex) throw new Error(`MGF1 mismatch for outlen ${outLen}`);
      mgfCount++;
    } else if (line === 'ALL C TESTS PASSED') {
      results.push(line);
    } else if (/^(FALLBACK_NOCACHE|FALLBACK_LEAF_MISMATCH|MULTIKEY|DIFFCACHE) /.test(line)) {
      if (line.includes('FAIL')) throw new Error(`C test reported failure: ${line}`);
      results.push(line);
    } else {
      throw new Error(`unexpected C test output: ${line}`);
    }
  }
  if (!lines.includes('ALL C TESTS PASSED')) throw new Error('C test did not print ALL C TESTS PASSED');
  if (hashCount < 60) throw new Error(`unexpectedly few SHA-256 cases: ${hashCount}`);
  if (mgfCount !== 2) throw new Error(`expected 2 MGF1 cases, got ${mgfCount}`);
  for (const section of ['FALLBACK_NOCACHE PASS', 'FALLBACK_LEAF_MISMATCH PASS', 'MULTIKEY PASS']) {
    if (!results.includes(section)) throw new Error(`missing C test result: ${section}`);
  }
  console.log(`C signer tests ok: ${hashCount} SHA-256 boundary/incremental/seeded cases, ` +
    `${mgfCount} MGF1 cases, ${results.filter((r) => r.startsWith('DIFFCACHE')).join(', ')} ` +
    `(cached vs uncached top layer), fallback + multi-key checks passed.`);
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

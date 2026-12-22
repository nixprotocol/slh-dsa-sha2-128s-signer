#!/usr/bin/env node
// Lightweight repository lint/syntax check:
// - node --check on every .mjs script (skipping node_modules/.git/dist)
// - final newline check for hand-written docs and the build script
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const skipDirs = new Set(['node_modules', '.git', 'dist']);
const jsFiles = [];
function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!skipDirs.has(entry.name)) walk(path.join(dir, entry.name));
    } else if (entry.name.endsWith('.mjs')) {
      jsFiles.push(path.join(dir, entry.name));
    }
  }
}
walk(root);

for (const file of jsFiles.sort()) {
  execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
}
const textFiles = [
  'README.md', 'CONTRIBUTING.md', 'SECURITY.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md',
  'THIRD-PARTY-NOTICES.md', 'build-wasm.sh',
];
for (const rel of textFiles) {
  const text = fs.readFileSync(path.join(root, rel), 'utf8');
  if (!text.endsWith('\n')) throw new Error(`missing final newline: ${rel}`);
}
console.log(`lint: ${jsFiles.length} JS files, ${textFiles.length} text files OK`);

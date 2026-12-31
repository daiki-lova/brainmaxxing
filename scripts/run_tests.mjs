#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isolatedEnv } from './lib/test_env.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const env = isolatedEnv();

function collectTests(dir) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectTests(abs));
    else if (entry.isFile() && entry.name.endsWith('.test.mjs')) out.push(abs);
  }
  return out.sort();
}

const args = process.argv.slice(2);
const onlyIdx = args.indexOf('--only');
const only = onlyIdx >= 0 ? args[onlyIdx + 1] : null;

const build = spawnSync(process.execPath, [path.join(root, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', path.join(root, 'tsconfig.json')], {
  cwd: root,
  env,
  stdio: 'inherit',
});
if (build.status !== 0) process.exit(build.status ?? 1);

let testFiles = collectTests(path.join(root, 'test'));
if (only === 'redteam') {
  testFiles = testFiles.filter((f) => path.basename(f).includes('redteam'));
} else if (only === 'unit') {
  testFiles = testFiles.filter((f) => !path.basename(f).includes('redteam'));
}

if (testFiles.length === 0) {
  console.error('No test files found.');
  process.exit(1);
}

const res = spawnSync(process.execPath, ['--test', ...testFiles], {
  cwd: root,
  env,
  stdio: 'inherit',
});
process.exit(res.status ?? 1);

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { evaluateScope, type ScopeCallerContext } from '../kernel/scope-policy.js';
import type { KeySource } from '../kernel/store-crypto.js';
import { readVaultMeta } from './lock.js';
import { parseDecisionNote, parseDurableNote } from './schema.js';
import { listVaultRelMdFiles, readVaultText } from './store.js';

/**
 * Scope フィルタ済み・論理 slug スナップショット（原型 `snapshot.sh` の `/tmp/brain-snapshot.md` を置換）。
 * - 固定パス `/tmp/*.md` を使わず、`0700` 一時ディレクトリ＋`0600` ファイルに書き出し、`cleanup()` で消去する。
 * - 実ファイルパスを一切出力せず、論理 slug ヘッダ（`=== codebase/foo ===`）のみを使う。
 */

export interface SnapshotResult {
  readonly dir: string;
  readonly file: string;
  readonly noteCount: number;
  readonly cleanup: () => void;
}

const DURABLE_DIRS = ['principles', 'codebase', 'plans'] as const;

export function createVaultSnapshot(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly caller: ScopeCallerContext;
  readonly keySource?: KeySource;
}): SnapshotResult {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lcm-vault-snap-'));
  fs.chmodSync(dir, 0o700);
  const file = path.join(dir, 'vault-snapshot.md');
  const cleanup = (): void => {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // noop
    }
  };

  const meta = readVaultMeta(opts.vaultDir);
  if (meta === null) {
    fs.writeFileSync(file, '', { encoding: 'utf8', mode: 0o600 });
    return { dir, file, noteCount: 0, cleanup };
  }

  const cryptoOpts = {
    securityTier: meta.securityTier,
    projectId: opts.projectId,
    ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
  };

  const chunks: string[] = [];
  let noteCount = 0;

  for (const sub of DURABLE_DIRS) {
    for (const rel of listVaultRelMdFiles(opts.vaultDir, sub, meta.securityTier)) {
      const raw = readVaultText(opts.vaultDir, rel, cryptoOpts);
      if (raw === null) continue;
      const slug = rel.slice(0, -'.md'.length);
      try {
        const parsed = parseDurableNote(raw);
        if (!evaluateScope(parsed.meta.scope, opts.caller).allowed) continue;
        chunks.push(`=== ${slug} ===\n${raw.trimEnd()}\n\n`);
        noteCount += 1;
      } catch {
        // plans/index.md のような構造索引は含めてよい（機密本文を持たない）
        if (slug === 'plans/index') {
          chunks.push(`=== ${slug} ===\n${raw.trimEnd()}\n\n`);
          noteCount += 1;
        }
      }
    }
  }

  for (const rel of listVaultRelMdFiles(opts.vaultDir, 'decisions', meta.securityTier)) {
    const raw = readVaultText(opts.vaultDir, rel, cryptoOpts);
    if (raw === null) continue;
    const parsed = parseDecisionNote(raw);
    if (!evaluateScope(parsed.meta.scope, opts.caller).allowed) continue;
    if (parsed.meta.status !== 'active') continue;
    const slug = rel.slice(0, -'.md'.length);
    chunks.push(`=== ${slug} ===\n${raw.trimEnd()}\n\n`);
    noteCount += 1;
  }

  fs.writeFileSync(file, chunks.join(''), { encoding: 'utf8', mode: 0o600 });
  return { dir, file, noteCount, cleanup };
}

import fs from 'node:fs';
import path from 'node:path';
import { writeFileAtomic } from '../kernel/atomic-file.js';
import {
  resolveMasterKey,
  sealText,
  StoreSealedError,
  unsealText,
  type KeySource,
} from '../kernel/store-crypto.js';
import type { SecurityTier } from './schema.js';

/**
 * Vault ファイル読み書き抽象（Tier A `plain_v1` / Tier B `sealed_v1` 共通＋symlink 脱出防御）。
 *
 * - すべての相対パスは `vaultDir` 内に閉じ込め、途中ディレクトリを含む全経路で symlink を拒否する。
 * - Tier B ではノート単位 DEK の `.md.sealed` のみを読み書きし、平文ダウングレード・鍵不在・改竄は
 *   すべて `StoreSealedError` で fail-closed する（空を返さない）。
 */

export class PathEscapeError extends Error {
  constructor(relPath: string) {
    super(`path escape or symlink rejected: ${relPath}`);
    this.name = 'PathEscapeError';
  }
}

export interface StoreCryptoOptions {
  readonly securityTier: SecurityTier;
  readonly projectId: string;
  readonly keySource?: KeySource;
}

function assertNoSymlinkPath(baseDir: string, targetPath: string): void {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  if (resolvedTarget !== resolvedBase && !resolvedTarget.startsWith(resolvedBase + path.sep)) {
    throw new PathEscapeError(targetPath);
  }
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (rel === '') return;
  const parts = rel.split(path.sep);
  let cur = resolvedBase;
  for (const part of parts) {
    if (part === '' || part === '.' || part === '..') throw new PathEscapeError(targetPath);
    cur = path.join(cur, part);
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) throw new PathEscapeError(rel);
    } catch (err) {
      if (err instanceof PathEscapeError) throw err;
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') break;
      throw err;
    }
  }
}

/** 論理相対パス（例 `codebase/foo.md`）を安全に物理パスへ解決する。 */
export function resolveVaultFilePath(vaultDir: string, relMdPath: string, tier: SecurityTier): string {
  const normalized = relMdPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (normalized.includes('..') || normalized.startsWith('/')) {
    throw new PathEscapeError(relMdPath);
  }
  const actualRel = tier === 'sealed_v1' && normalized.endsWith('.md')
    ? `${normalized}.sealed`
    : normalized;
  const abs = path.resolve(vaultDir, actualRel);
  assertNoSymlinkPath(vaultDir, abs);
  return abs;
}

export function writeVaultText(
  vaultDir: string,
  relMdPath: string,
  plainText: string,
  opts: StoreCryptoOptions,
): void {
  const abs = resolveVaultFilePath(vaultDir, relMdPath, opts.securityTier);
  if (opts.securityTier === 'plain_v1') {
    writeFileAtomic(abs, plainText, { mode: 0o600 });
    return;
  }
  if (opts.keySource === undefined) {
    throw new StoreSealedError('no_key', `${opts.projectId}:${relMdPath}`, 'keySource required for sealed_v1');
  }
  const mk = resolveMasterKey(opts.keySource, { create: true });
  if (mk === null) {
    throw new StoreSealedError('no_key', `${opts.projectId}:${relMdPath}`, 'master key unavailable');
  }
  const envelope = sealText(plainText, `${opts.projectId}:${relMdPath}`, mk);
  writeFileAtomic(abs, `${JSON.stringify(envelope, null, 2)}\n`, { mode: 0o600 });
}

export function readVaultText(
  vaultDir: string,
  relMdPath: string,
  opts: StoreCryptoOptions,
): string | null {
  if (opts.securityTier === 'sealed_v1') {
    // 平文ダウングレード攻撃の検知: sealed_v1 なのに平文 .md が置かれていたら fail-closed
    const plainAbs = resolveVaultFilePath(vaultDir, relMdPath, 'plain_v1');
    const sealedAbs = resolveVaultFilePath(vaultDir, relMdPath, 'sealed_v1');
    if (fs.existsSync(plainAbs) && !fs.existsSync(sealedAbs)) {
      throw new StoreSealedError('downgraded', `${opts.projectId}:${relMdPath}`, 'plaintext file found in sealed_v1 vault');
    }
    if (!fs.existsSync(sealedAbs)) return null;
    const raw = fs.readFileSync(sealedAbs, 'utf8');
    const mk = opts.keySource === undefined ? null : resolveMasterKey(opts.keySource, { create: false });
    return unsealText(raw, `${opts.projectId}:${relMdPath}`, mk);
  }

  const abs = resolveVaultFilePath(vaultDir, relMdPath, 'plain_v1');
  if (!fs.existsSync(abs)) return null;
  const st = fs.lstatSync(abs);
  if (st.isSymbolicLink() || !st.isFile()) throw new PathEscapeError(relMdPath);
  return fs.readFileSync(abs, 'utf8');
}

export function vaultFileExists(vaultDir: string, relMdPath: string, tier: SecurityTier): boolean {
  const abs = resolveVaultFilePath(vaultDir, relMdPath, tier);
  return fs.existsSync(abs);
}

/** 物理ファイル削除（archive 退避完了後・purge --apply でのみ使用）。削除前にゼロ上書きする。 */
export function shredVaultFile(vaultDir: string, relMdPath: string, tier: SecurityTier): boolean {
  const abs = resolveVaultFilePath(vaultDir, relMdPath, tier);
  if (!fs.existsSync(abs)) return false;
  try {
    const st = fs.lstatSync(abs);
    if (st.isFile() && st.size > 0) {
      fs.writeFileSync(abs, Buffer.alloc(st.size, 0));
    }
  } catch {
    // best-effort overwrite before unlink
  }
  fs.unlinkSync(abs);
  return true;
}

/** 指定サブディレクトリ配下の論理 `.md` パス一覧を返す（symlink はスキップせずエラーにする）。 */
export function listVaultRelMdFiles(vaultDir: string, subDir: string, tier: SecurityTier): string[] {
  const rootAbs = path.resolve(vaultDir, subDir);
  if (!fs.existsSync(rootAbs)) return [];
  assertNoSymlinkPath(vaultDir, rootAbs);

  const ext = tier === 'sealed_v1' ? '.md.sealed' : '.md';
  const results: string[] = [];

  const walk = (dirAbs: string): void => {
    for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
      const childAbs = path.join(dirAbs, entry.name);
      if (entry.isSymbolicLink()) {
        throw new PathEscapeError(path.relative(vaultDir, childAbs));
      }
      if (entry.isDirectory()) {
        walk(childAbs);
      } else if (entry.isFile()) {
        if (tier === 'sealed_v1' && entry.name.endsWith('.md')) {
          throw new StoreSealedError('downgraded', path.relative(vaultDir, childAbs), 'plaintext .md in sealed_v1 vault');
        }
        if (entry.name.endsWith(ext)) {
          const rel = path.relative(vaultDir, childAbs).replace(/\\/g, '/');
          results.push(tier === 'sealed_v1' ? rel.slice(0, -'.sealed'.length) : rel);
        }
      }
    }
  };

  walk(rootAbs);
  return results.sort();
}

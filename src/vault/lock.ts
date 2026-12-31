import fs from 'node:fs';
import path from 'node:path';
import { writeFileAtomic } from '../kernel/atomic-file.js';
import { VAULT_SCHEMA_VERSION, type SecurityTier, type VaultMeta } from './schema.js';

/**
 * Vault 排他ロック + CAS バージョン管理（`serialize-shared-state-mutations` + `make-operations-idempotent`）。
 * 途中クラッシュで残ったロックファイルは PID 生存確認と経過時間で自己修復する。
 */

const LOCK_FILE = '.lock';
const META_FILE = 'meta.json';
export const DEFAULT_STALE_LOCK_MS = 30_000;

interface LockRecord {
  readonly pid: number;
  readonly createdAtMs: number;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    // EPERM は別ユーザーだが生存している
    return code === 'EPERM';
  }
}

function readLockRecord(lockPath: string): LockRecord | null {
  try {
    const raw = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as Record<string, unknown>;
    if (typeof raw.pid === 'number' && typeof raw.createdAtMs === 'number') {
      return { pid: raw.pid, createdAtMs: raw.createdAtMs };
    }
    return null;
  } catch {
    return null;
  }
}

function isLockStale(lockPath: string, nowMs: number, staleMs: number): boolean {
  const rec = readLockRecord(lockPath);
  if (rec === null) {
    try {
      const st = fs.lstatSync(lockPath);
      return nowMs - st.mtimeMs > staleMs;
    } catch {
      return true;
    }
  }
  if (!isPidAlive(rec.pid)) return true;
  return nowMs - rec.createdAtMs > staleMs;
}

export class VaultLockError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultLockError';
  }
}

export class VaultCasConflictError extends Error {
  readonly expected: number;
  readonly actual: number;
  constructor(expected: number, actual: number) {
    super(`vault CAS conflict: expected version ${expected}, found ${actual}`);
    this.name = 'VaultCasConflictError';
    this.expected = expected;
    this.actual = actual;
  }
}

export function withVaultLock<T>(
  vaultDir: string,
  fn: () => T,
  opts: { readonly staleMs?: number; readonly retries?: number } = {},
): T {
  fs.mkdirSync(vaultDir, { recursive: true, mode: 0o700 });
  const lockPath = path.join(vaultDir, LOCK_FILE);
  const staleMs = opts.staleMs ?? DEFAULT_STALE_LOCK_MS;
  const maxRetries = opts.retries ?? 20;

  let acquired = false;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    const payload = JSON.stringify({ pid: process.pid, createdAtMs: Date.now() });
    try {
      fs.writeFileSync(lockPath, payload, { flag: 'wx', mode: 0o600 });
      acquired = true;
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== 'EEXIST') throw err;
      if (isLockStale(lockPath, Date.now(), staleMs)) {
        try {
          fs.unlinkSync(lockPath);
        } catch {
          // 別プロセスが先に消した
        }
        continue;
      }
      if (attempt === maxRetries) {
        throw new VaultLockError(`could not acquire vault lock at ${path.basename(vaultDir)} after ${maxRetries} retries`);
      }
      // 短い同期バックオフ（同一マシン内のミリ秒競合のみ）
      const waitUntil = Date.now() + 10 + Math.min(attempt * 5, 50);
      while (Date.now() < waitUntil) {
        // spin wait (max 50ms)
      }
    }
  }

  if (!acquired) throw new VaultLockError('vault lock acquisition failed');
  try {
    return fn();
  } finally {
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // noop
    }
  }
}

export function readVaultMeta(vaultDir: string): VaultMeta | null {
  const metaPath = path.join(vaultDir, META_FILE);
  if (!fs.existsSync(metaPath)) return null;
  const st = fs.lstatSync(metaPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error('vault_meta_invalid_file');
  }
  const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as Record<string, unknown>;
  if (
    parsed.schema !== VAULT_SCHEMA_VERSION
    || typeof parsed.projectId !== 'string'
    || (parsed.securityTier !== 'plain_v1' && parsed.securityTier !== 'sealed_v1')
    || typeof parsed.casVersion !== 'number'
    || typeof parsed.createdAt !== 'string'
    || typeof parsed.updatedAt !== 'string'
  ) {
    throw new Error('vault_meta_corrupted');
  }
  return {
    schema: VAULT_SCHEMA_VERSION,
    projectId: parsed.projectId,
    securityTier: parsed.securityTier as SecurityTier,
    casVersion: parsed.casVersion,
    createdAt: parsed.createdAt,
    updatedAt: parsed.updatedAt,
  };
}

export function initVaultMeta(vaultDir: string, projectId: string, securityTier: SecurityTier = 'plain_v1'): VaultMeta {
  return withVaultLock(vaultDir, () => {
    const existing = readVaultMeta(vaultDir);
    if (existing !== null) {
      if (existing.projectId !== projectId) {
        throw new Error(`vault_project_id_mismatch: expected ${projectId}, found ${existing.projectId}`);
      }
      return existing;
    }
    const nowIso = new Date().toISOString();
    const meta: VaultMeta = {
      schema: VAULT_SCHEMA_VERSION,
      projectId,
      securityTier,
      casVersion: 1,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    writeFileAtomic(path.join(vaultDir, META_FILE), `${JSON.stringify(meta, null, 2)}\n`, { mode: 0o600 });
    return meta;
  });
}

export function bumpCasVersion(vaultDir: string, expectedVersion: number): VaultMeta {
  const current = readVaultMeta(vaultDir);
  if (current === null) throw new Error('vault_not_initialized');
  if (current.casVersion !== expectedVersion) {
    throw new VaultCasConflictError(expectedVersion, current.casVersion);
  }
  const updated: VaultMeta = {
    ...current,
    casVersion: current.casVersion + 1,
    updatedAt: new Date().toISOString(),
  };
  writeFileAtomic(path.join(vaultDir, META_FILE), `${JSON.stringify(updated, null, 2)}\n`, { mode: 0o600 });
  return updated;
}

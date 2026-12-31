import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

/**
 * Tier B（V3）ノート単位暗号化封筒（AES-256-GCM / Master Key → ノート単位 DEK）。
 * lcm_project_v8/apps/capture/src/store-crypto.ts の設計原則を継承:
 * - 開けられない封筒を握りつぶして空を返さない（StoreSealedError で必ず fail-closed）
 * - `/usr/bin/security` 絶対パス呼出・書込後の往復一致検証
 * - ノートごとに独立 DEK を発行するため、`lcm vault purge --apply` は DEK 破棄による鍵消去になる
 */

export const SEALED_SCHEMA = 'lcm_vault_sealed.v1';
const KEYCHAIN_SERVICE = 'lcm-vault-master';
const KEYCHAIN_ACCOUNT = 'lcm-vault';
const SECURITY_BIN = '/usr/bin/security';
const ERR_SEC_ITEM_NOT_FOUND = 44;
const KEY_BYTES = 32;
const IV_BYTES = 12;

export type SealedFailureReason = 'no_key' | 'decrypt_failed' | 'malformed' | 'downgraded';

export class StoreSealedError extends Error {
  readonly reason: SealedFailureReason;
  readonly binding: string;
  constructor(reason: SealedFailureReason, binding: string, detail: string) {
    super(`sealed vault item "${binding}" is unreadable (${reason}): ${detail}`);
    this.name = 'StoreSealedError';
    this.reason = reason;
    this.binding = binding;
  }
}

export interface SealedBlock {
  readonly alg: 'AES-256-GCM';
  readonly iv: string;
  readonly tag: string;
  readonly ct: string;
}

export interface SealedEnvelope {
  readonly schema: typeof SEALED_SCHEMA;
  readonly binding: string;
  readonly wrap: SealedBlock;
  readonly payload: SealedBlock;
  readonly sealedAtTs: number;
}

export interface KeySource {
  find(): string | null;
  create(b64: string): void;
}

function errorCode(err: unknown): number | string | undefined {
  if (typeof err === 'object' && err !== null && 'status' in err) {
    return (err as { status?: number | string }).status;
  }
  return undefined;
}

export function macosKeySource(): KeySource {
  return {
    find(): string | null {
      try {
        const out = execFileSync(
          SECURITY_BIN,
          ['find-generic-password', '-s', KEYCHAIN_SERVICE, '-a', KEYCHAIN_ACCOUNT, '-w'],
          { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
        );
        const stored = out.replace(/\n$/, '');
        return stored === '' ? null : stored;
      } catch (err) {
        if (errorCode(err) === ERR_SEC_ITEM_NOT_FOUND) return null;
        throw err;
      }
    },
    create(b64: string): void {
      execFileSync(
        SECURITY_BIN,
        ['add-generic-password', '-s', KEYCHAIN_SERVICE, '-a', KEYCHAIN_ACCOUNT, '-w'],
        { input: `${b64}\n${b64}\n`, encoding: 'utf8', stdio: ['pipe', 'ignore', 'ignore'] },
      );
    },
  };
}

/** テスト・隔離実行用インメモリ鍵ソース（実機 Keychain へ一切触れない）。 */
export function createInMemoryKeySource(initialB64: string | null = null): KeySource {
  let stored: string | null = initialB64;
  return {
    find: () => stored,
    create: (b64: string) => {
      stored = b64;
    },
  };
}

export function resolveMasterKey(src: KeySource, opts: { readonly create: boolean }): Buffer | null {
  const found = src.find();
  if (found !== null) {
    const buf = Buffer.from(found, 'base64');
    if (buf.length !== KEY_BYTES) {
      throw new StoreSealedError('malformed', 'master_key', `expected ${KEY_BYTES} bytes, got ${buf.length}`);
    }
    return buf;
  }
  if (!opts.create) return null;
  const fresh = crypto.randomBytes(KEY_BYTES);
  src.create(fresh.toString('base64'));
  const echoed = src.find();
  if (echoed === null) {
    throw new StoreSealedError('no_key', 'master_key', 'key read-back returned null');
  }
  const echoedBuf = Buffer.from(echoed, 'base64');
  if (echoedBuf.length !== KEY_BYTES || !crypto.timingSafeEqual(echoedBuf, fresh)) {
    throw new StoreSealedError('decrypt_failed', 'master_key', 'key read-back mismatch');
  }
  return echoedBuf;
}

function aadFor(binding: string, sealedAtTs: number): Buffer {
  return Buffer.from(`${SEALED_SCHEMA}|${binding}|${sealedAtTs}`, 'utf8');
}

function encryptBlock(key: Buffer, plain: Buffer, aad: Buffer): SealedBlock {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  return {
    alg: 'AES-256-GCM',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ct: ct.toString('base64'),
  };
}

function decryptBlock(key: Buffer, block: SealedBlock, aad: Buffer): Buffer {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(block.iv, 'base64'));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(block.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(block.ct, 'base64')), decipher.final()]);
}

function isBlock(v: unknown): v is SealedBlock {
  if (typeof v !== 'object' || v === null) return false;
  const b = v as Record<string, unknown>;
  return b.alg === 'AES-256-GCM'
    && typeof b.iv === 'string'
    && typeof b.tag === 'string'
    && typeof b.ct === 'string';
}

export function isSealedEnvelope(parsed: unknown): parsed is SealedEnvelope {
  if (typeof parsed !== 'object' || parsed === null) return false;
  const e = parsed as Record<string, unknown>;
  return e.schema === SEALED_SCHEMA
    && typeof e.binding === 'string'
    && isBlock(e.wrap)
    && isBlock(e.payload)
    && typeof e.sealedAtTs === 'number'
    && Number.isFinite(e.sealedAtTs);
}

/** ノート本文を新規 DEK で封筒化する。`binding` は `<projectId>:<slug>` とし、ノート間すり替えを検知する。 */
export function sealText(plainText: string, binding: string, mk: Buffer, now: number = Date.now()): SealedEnvelope {
  const dek = crypto.randomBytes(KEY_BYTES);
  const aad = aadFor(binding, now);
  return {
    schema: SEALED_SCHEMA,
    binding,
    wrap: encryptBlock(mk, dek, aad),
    payload: encryptBlock(dek, Buffer.from(plainText, 'utf8'), aad),
    sealedAtTs: now,
  };
}

/**
 * 封筒を復号する。`expectedBinding` と AAD が不一致、鍵不在、改竄、平文ダウングレードは必ず throw。
 */
export function unsealText(rawJsonOrObj: string | unknown, expectedBinding: string, mk: Buffer | null): string {
  let parsed: unknown = rawJsonOrObj;
  if (typeof rawJsonOrObj === 'string') {
    const trimmed = rawJsonOrObj.trim();
    if (!trimmed.startsWith('{')) {
      throw new StoreSealedError('downgraded', expectedBinding, 'expected sealed envelope JSON, got plaintext');
    }
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new StoreSealedError('malformed', expectedBinding, 'invalid JSON in sealed file');
    }
  }
  if (!isSealedEnvelope(parsed)) {
    throw new StoreSealedError('malformed', expectedBinding, 'schema mismatch or missing fields');
  }
  if (parsed.binding !== expectedBinding) {
    throw new StoreSealedError('decrypt_failed', expectedBinding, 'envelope binding mismatch');
  }
  if (mk === null) {
    throw new StoreSealedError('no_key', expectedBinding, 'master key unavailable');
  }
  const aad = aadFor(expectedBinding, parsed.sealedAtTs);
  let dek: Buffer;
  try {
    dek = decryptBlock(mk, parsed.wrap, aad);
  } catch (err) {
    throw new StoreSealedError('decrypt_failed', expectedBinding, `DEK unwrap failed: ${(err as Error).message}`);
  }
  try {
    return decryptBlock(dek, parsed.payload, aad).toString('utf8');
  } catch (err) {
    throw new StoreSealedError('decrypt_failed', expectedBinding, `payload decrypt failed: ${(err as Error).message}`);
  }
}

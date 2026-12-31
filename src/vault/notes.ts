import { maskSecrets } from '../kernel/mask.js';
import { gateMemoryWrite, validateSlug } from '../kernel/memory-write-gate.js';
import {
  evaluateScope,
  isValidScopeIdent,
  type ConfidentialityLevel,
  type ScopeCallerContext,
} from '../kernel/scope-policy.js';
import type { KeySource } from '../kernel/store-crypto.js';
import { checkDecision } from './decision.js';
import { collectIndexEntries, rebuildVaultIndex } from './index-builder.js';
import { appendAudit, appendDerivedLinks } from './ledger.js';
import { bumpCasVersion, initVaultMeta, readVaultMeta, withVaultLock } from './lock.js';
import {
  DURABLE_KINDS,
  generateOpaqueId,
  hasFrontmatterSmuggling,
  isValidRef,
  parseDecisionNote,
  parseDurableNote,
  serializeNoteMarkdown,
  type DurableKind,
  type DurableNoteMeta,
  type SecurityTier,
  type VaultMeta,
} from './schema.js';
import { readVaultText, shredVaultFile, writeVaultText } from './store.js';

export function initVault(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly securityTier?: SecurityTier;
  readonly keySource?: KeySource;
  readonly seedPlansIndex?: boolean;
}): VaultMeta {
  const tier = opts.securityTier ?? 'plain_v1';
  const meta = initVaultMeta(opts.vaultDir, opts.projectId, tier);
  withVaultLock(opts.vaultDir, () => {
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: opts.projectId,
      ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
    };
    if (opts.seedPlansIndex !== false) {
      const existing = readVaultText(opts.vaultDir, 'plans/index.md', cryptoOpts);
      if (existing === null) {
        writeVaultText(opts.vaultDir, 'plans/index.md', '# Plans\n', cryptoOpts);
      }
    }
    rebuildVaultIndex(opts.vaultDir, meta.securityTier);
    appendAudit(opts.vaultDir, { event: 'vault_init', outcome: meta.securityTier });
  });
  return meta;
}

export interface WriteNoteInput {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly slug: string;
  readonly kind: DurableKind;
  readonly body: string;
  readonly refs: readonly string[];
  readonly target?: string | null;
  readonly task?: string | null;
  readonly confidentiality?: ConfidentialityLevel;
  readonly derivedFrom?: readonly string[];
  readonly securityTier?: SecurityTier;
  readonly keySource?: KeySource;
  readonly client?: string;
}

export type WriteNoteResult =
  | { readonly ok: true; readonly meta: DurableNoteMeta; readonly archivedPreviousId: string | null }
  | { readonly ok: false; readonly reason: string; readonly detail?: string };

export function writeDurableNote(input: WriteNoteInput): WriteNoteResult {
  const slugCheck = validateSlug(input.slug);
  if (!slugCheck.ok) return { ok: false, reason: 'invalid_slug', detail: slugCheck.reason };
  if (input.slug.startsWith('decisions/')) {
    return { ok: false, reason: 'use_decision_command_for_decisions' };
  }
  if (!DURABLE_KINDS.includes(input.kind)) return { ok: false, reason: 'invalid_kind' };
  if (!Array.isArray(input.refs) || input.refs.length === 0 || !input.refs.every(isValidRef)) {
    return { ok: false, reason: 'invalid_or_missing_refs' };
  }
  if (input.target !== undefined && input.target !== null && !isValidScopeIdent(input.target)) {
    return { ok: false, reason: 'invalid_target' };
  }
  if (input.task !== undefined && input.task !== null && !isValidScopeIdent(input.task)) {
    return { ok: false, reason: 'invalid_task' };
  }
  if (hasFrontmatterSmuggling(input.body)) {
    return { ok: false, reason: 'frontmatter_smuggling_rejected' };
  }

  const masked = maskSecrets(input.body);
  const gate = gateMemoryWrite(masked.masked);
  if (!gate.ok) return { ok: false, reason: 'memory_write_gate_rejected', detail: gate.reason };

  initVaultMeta(input.vaultDir, input.projectId, input.securityTier ?? 'plain_v1');

  return withVaultLock(input.vaultDir, () => {
    const meta = readVaultMeta(input.vaultDir)!;
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: input.projectId,
      ...(input.keySource !== undefined ? { keySource: input.keySource } : {}),
    };
    const relPath = `${input.slug}.md`;
    const existingRaw = readVaultText(input.vaultDir, relPath, cryptoOpts);
    let archivedPreviousId: string | null = null;
    if (existingRaw !== null) {
      try {
        const prev = parseDurableNote(existingRaw);
        const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
        const safeSlug = input.slug.replace(/\//g, '__');
        const archiveRel = `archive/notes/${day}__${safeSlug}__${prev.meta.id}.md`;
        writeVaultText(input.vaultDir, archiveRel, existingRaw, cryptoOpts);
        archivedPreviousId = prev.meta.id;
      } catch {
        // non-frontmatter legacy file: still archive safely
        const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
        const safeSlug = input.slug.replace(/\//g, '__');
        writeVaultText(input.vaultDir, `archive/notes/${day}__${safeSlug}__legacy.md`, existingRaw, cryptoOpts);
      }
    }

    const derivedFrom = [...(input.derivedFrom ?? [])];
    const noteMeta: DurableNoteMeta = {
      id: generateOpaqueId('n'),
      kind: input.kind,
      slug: input.slug,
      scope: {
        case: input.projectId,
        confidentiality: input.confidentiality ?? 'internal',
        target: input.target ?? null,
        task: input.task ?? null,
      },
      origin_verified: false,
      refs: [...input.refs],
      derived_from: derivedFrom,
      updated_at: new Date().toISOString(),
    };
    const md = serializeNoteMarkdown(noteMeta, masked.masked);
    writeVaultText(input.vaultDir, relPath, md, cryptoOpts);
    bumpCasVersion(input.vaultDir, meta.casVersion);
    rebuildVaultIndex(input.vaultDir, meta.securityTier);

    if (derivedFrom.length > 0) {
      appendDerivedLinks(
        input.vaultDir,
        noteMeta.id,
        derivedFrom,
        input.kind === 'principle' ? 'distilled_principle' : 'derived_from',
      );
    }
    if (archivedPreviousId !== null) {
      // 同一 slug の旧版アーカイブも双方向で連結し、purge 時に旧版平文が残存しないことを保証（AGENTS §7）
      appendDerivedLinks(input.vaultDir, noteMeta.id, [archivedPreviousId], 'supersedes');
      appendDerivedLinks(input.vaultDir, archivedPreviousId, [noteMeta.id], 'supersedes');
    }
    appendAudit(input.vaultDir, {
      event: 'note_write',
      id: noteMeta.id,
      slug: input.slug,
      ...(input.client !== undefined ? { client: input.client } : {}),
    });

    return { ok: true, meta: noteMeta, archivedPreviousId };
  });
}

export type ReadNoteResult =
  | { readonly ok: true; readonly slug: string; readonly id: string | null; readonly body: string; readonly meta: unknown }
  | { readonly ok: false; readonly reason: string; readonly status?: string };

/**
 * 論理 slug による境界付き読取（実ファイルパスは一切返さない）。
 * 読取成功時に `read_receipt` を追記する（AGENTS §6: 取得だけで強化しない）。
 */
export function readVaultNote(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly slug: string;
  readonly caller: ScopeCallerContext;
  readonly nowMs?: number;
  readonly keySource?: KeySource;
  readonly client?: string;
}): ReadNoteResult {
  const slugCheck = validateSlug(opts.slug);
  if (!slugCheck.ok) return { ok: false, reason: 'invalid_slug' };

  if (opts.slug.startsWith('decisions/')) {
    const key = opts.slug.slice('decisions/'.length);
    const res = checkDecision({
      vaultDir: opts.vaultDir,
      projectId: opts.projectId,
      decisionKey: key,
      caller: opts.caller,
      ...(opts.nowMs !== undefined ? { nowMs: opts.nowMs } : {}),
      ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
    });
    if (!res.ok) {
      return { ok: false, reason: res.reason, ...(res.status !== undefined ? { status: res.status } : {}) };
    }
    appendAudit(opts.vaultDir, {
      event: 'read_receipt',
      id: res.meta.id,
      slug: opts.slug,
      ...(opts.client !== undefined ? { client: opts.client } : {}),
    });
    return { ok: true, slug: opts.slug, id: res.meta.id, body: res.body, meta: res.meta };
  }

  const meta = readVaultMeta(opts.vaultDir);
  if (meta === null) return { ok: false, reason: 'vault_not_initialized' };
  const cryptoOpts = {
    securityTier: meta.securityTier,
    projectId: opts.projectId,
    ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
  };
  const raw = readVaultText(opts.vaultDir, `${opts.slug}.md`, cryptoOpts);
  if (raw === null) return { ok: false, reason: 'not_found' };

  if (opts.slug === 'plans/index') {
    appendAudit(opts.vaultDir, { event: 'read_receipt', slug: opts.slug });
    return { ok: true, slug: opts.slug, id: null, body: raw, meta: null };
  }

  const parsed = parseDurableNote(raw);
  const verdict = evaluateScope(parsed.meta.scope, opts.caller);
  if (!verdict.allowed) return { ok: false, reason: verdict.reason };

  appendAudit(opts.vaultDir, {
    event: 'read_receipt',
    id: parsed.meta.id,
    slug: opts.slug,
    ...(opts.client !== undefined ? { client: opts.client } : {}),
  });
  return { ok: true, slug: opts.slug, id: parsed.meta.id, body: parsed.body, meta: parsed.meta };
}

export type ArchiveNoteResult =
  | { readonly ok: true; readonly id: string; readonly archivedRel: string }
  | { readonly ok: false; readonly reason: string };

/** 陳腐化ノートの退役（`rm` 禁止・`archive/notes/` へ追記移動し `index.md` から外す）。 */
export function archiveDurableNote(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly slug: string;
  readonly reason: string;
  readonly keySource?: KeySource;
}): ArchiveNoteResult {
  const slugCheck = validateSlug(opts.slug);
  if (!slugCheck.ok) return { ok: false, reason: 'invalid_slug' };
  if (opts.slug.startsWith('decisions/')) return { ok: false, reason: 'use_decision_replace_withdrawn' };
  if (opts.reason.trim() === '') return { ok: false, reason: 'archive_reason_required' };

  return withVaultLock(opts.vaultDir, () => {
    const meta = readVaultMeta(opts.vaultDir);
    if (meta === null) return { ok: false, reason: 'vault_not_initialized' };
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: opts.projectId,
      ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
    };
    const relPath = `${opts.slug}.md`;
    const raw = readVaultText(opts.vaultDir, relPath, cryptoOpts);
    if (raw === null) return { ok: false, reason: 'not_found' };
    const parsed = parseDurableNote(raw);
    const day = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    const safeSlug = opts.slug.replace(/\//g, '__');
    const archivedRel = `archive/notes/${day}__${safeSlug}__${parsed.meta.id}.md`;
    writeVaultText(opts.vaultDir, archivedRel, raw, cryptoOpts);
    shredVaultFile(opts.vaultDir, relPath, meta.securityTier);
    bumpCasVersion(opts.vaultDir, meta.casVersion);
    rebuildVaultIndex(opts.vaultDir, meta.securityTier);
    appendAudit(opts.vaultDir, {
      event: 'note_archive',
      id: parsed.meta.id,
      slug: opts.slug,
      reason: opts.reason.trim(),
    });
    return { ok: true, id: parsed.meta.id, archivedRel };
  });
}

/** Scope exact-match を通過した論理 slug 一覧だけを返す。 */
export function listAllowedSlugs(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly caller: ScopeCallerContext;
  readonly nowMs?: number;
  readonly keySource?: KeySource;
}): ReadonlySet<string> {
  const meta = readVaultMeta(opts.vaultDir);
  if (meta === null) return new Set();
  const cryptoOpts = {
    securityTier: meta.securityTier,
    projectId: opts.projectId,
    ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
  };
  const entries = collectIndexEntries(opts.vaultDir, meta.securityTier);
  const allowed = new Set<string>();
  const nowMs = opts.nowMs ?? Date.now();
  for (const e of entries) {
    if (e.slug === 'plans/index') {
      allowed.add(e.slug);
      continue;
    }
    const raw = readVaultText(opts.vaultDir, `${e.slug}.md`, cryptoOpts);
    if (raw === null) continue;
    try {
      if (e.slug.startsWith('decisions/')) {
        const d = parseDecisionNote(raw);
        if (!evaluateScope(d.meta.scope, opts.caller).allowed) continue;
        if (d.meta.status !== 'active') continue;
        const eff = d.meta.applicability.effective_at;
        const exp = d.meta.applicability.expires_at;
        if (eff !== null && nowMs < Date.parse(eff)) continue;
        if (exp !== null && nowMs >= Date.parse(exp)) continue;
        allowed.add(e.slug);
      } else {
        const n = parseDurableNote(raw);
        if (evaluateScope(n.meta.scope, opts.caller).allowed) allowed.add(e.slug);
      }
    } catch {
      // 不正なノートは一覧へ出さない
    }
  }
  return allowed;
}

import { maskSecrets } from '../kernel/mask.js';
import { gateMemoryWrite } from '../kernel/memory-write-gate.js';
import {
  evaluateScope,
  isValidScopeIdent,
  isWithinApplicabilityWindow,
  type ConfidentialityLevel,
  type ScopeCallerContext,
} from '../kernel/scope-policy.js';
import type { KeySource } from '../kernel/store-crypto.js';
import { rebuildVaultIndex } from './index-builder.js';
import { appendAudit, appendDerivedLinks } from './ledger.js';
import { bumpCasVersion, initVaultMeta, readVaultMeta, withVaultLock } from './lock.js';
import {
  DECISION_KEY_RE,
  DECISION_STATUSES,
  generateOpaqueId,
  hasFrontmatterSmuggling,
  isStrictIsoTimestamp,
  isValidRef,
  nextRevId,
  parseDecisionNote,
  REV_ID_RE,
  serializeNoteMarkdown,
  type DecisionNoteMeta,
  type DecisionStatus,
  type ParsedNote,
} from './schema.js';
import { listVaultRelMdFiles, readVaultText, writeVaultText } from './store.js';

export interface SetDecisionInput {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly decisionKey: string;
  readonly body: string;
  readonly status?: DecisionStatus;
  readonly replaces?: string | null;
  readonly reason?: string | null;
  readonly refs: readonly string[];
  readonly target?: string | null;
  readonly task?: string | null;
  readonly effectiveAt?: string | null;
  readonly expiresAt?: string | null;
  readonly confidentiality?: ConfidentialityLevel;
  readonly pin?: 'startup' | null;
  readonly derivedFrom?: readonly string[];
  readonly keySource?: KeySource;
  readonly client?: string;
}

export type SetDecisionResult =
  | { readonly ok: true; readonly meta: DecisionNoteMeta; readonly archivedRev: string | null }
  | { readonly ok: false; readonly reason: string; readonly detail?: string };

export function setOrReplaceDecision(input: SetDecisionInput): SetDecisionResult {
  if (!DECISION_KEY_RE.test(input.decisionKey)) {
    return { ok: false, reason: 'invalid_decision_key' };
  }
  const status: DecisionStatus = input.status ?? 'active';
  if (!DECISION_STATUSES.includes(status)) {
    return { ok: false, reason: 'invalid_status' };
  }
  if (!Array.isArray(input.refs) || input.refs.length === 0 || !input.refs.every(isValidRef)) {
    return { ok: false, reason: 'invalid_or_missing_refs' };
  }
  if (input.target !== undefined && input.target !== null && !isValidScopeIdent(input.target)) {
    return { ok: false, reason: 'invalid_target' };
  }
  if (input.task !== undefined && input.task !== null && !isValidScopeIdent(input.task)) {
    return { ok: false, reason: 'invalid_task' };
  }
  if (input.effectiveAt !== undefined && input.effectiveAt !== null && !isStrictIsoTimestamp(input.effectiveAt)) {
    return { ok: false, reason: 'invalid_effective_at' };
  }
  if (input.expiresAt !== undefined && input.expiresAt !== null && !isStrictIsoTimestamp(input.expiresAt)) {
    return { ok: false, reason: 'invalid_expires_at' };
  }
  if (
    input.effectiveAt !== undefined && input.effectiveAt !== null
    && input.expiresAt !== undefined && input.expiresAt !== null
    && Date.parse(input.effectiveAt) >= Date.parse(input.expiresAt)
  ) {
    return { ok: false, reason: 'invalid_applicability_window' };
  }
  if (input.reason !== undefined && input.reason !== null && input.reason.trim() === '') {
    return { ok: false, reason: 'reason_empty_or_whitespace' };
  }
  if (hasFrontmatterSmuggling(input.body)) {
    return { ok: false, reason: 'frontmatter_smuggling_rejected' };
  }

  const masked = maskSecrets(input.body);
  const gate = gateMemoryWrite(masked.masked);
  if (!gate.ok) {
    return { ok: false, reason: 'memory_write_gate_rejected', detail: gate.reason };
  }
  const keyGate = gateMemoryWrite(input.decisionKey.replace(/[-_]+/g, ' '));
  if (!keyGate.ok) {
    return { ok: false, reason: 'decision_key_gate_rejected', detail: keyGate.reason };
  }

  initVaultMeta(input.vaultDir, input.projectId);

  return withVaultLock(input.vaultDir, () => {
    const meta = readVaultMeta(input.vaultDir)!;
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: input.projectId,
      ...(input.keySource !== undefined ? { keySource: input.keySource } : {}),
    };
    const relPath = `decisions/${input.decisionKey}.md`;
    const existingRaw = readVaultText(input.vaultDir, relPath, cryptoOpts);
    let existing: ParsedNote<DecisionNoteMeta> | null = null;
    if (existingRaw !== null) {
      existing = parseDecisionNote(existingRaw);
    }

    const replaces = input.replaces ?? null;
    const reason = input.reason !== undefined && input.reason !== null ? input.reason.trim() : null;

    if (existing !== null) {
      // 既存決定の更新は必ず現行 rev_id と一致する `--replaces` と `--reason` を要求（遅着ロールバックを構造で防止）
      if (replaces === null || !REV_ID_RE.test(replaces)) {
        return { ok: false, reason: 'replace_rev_required', detail: `current rev is ${existing.meta.rev_id}` };
      }
      if (replaces !== existing.meta.rev_id) {
        return {
          ok: false,
          reason: 'revision_conflict',
          detail: `expected ${existing.meta.rev_id}, got ${replaces}`,
        };
      }
      if (reason === null || reason === '') {
        return { ok: false, reason: 'replacement_reason_required' };
      }
    } else if (replaces !== null) {
      return { ok: false, reason: 'replace_target_not_found' };
    }

    let archivedRev: string | null = null;
    if (existing !== null && existingRaw !== null) {
      const archiveRel = `archive/decisions/${input.decisionKey}__${existing.meta.rev_id}.md`;
      writeVaultText(input.vaultDir, archiveRel, existingRaw, cryptoOpts);
      archivedRev = existing.meta.rev_id;
    }

    const newRev = nextRevId(existing?.meta.rev_id ?? null);
    const derivedFrom = [...(input.derivedFrom ?? [])];
    const newMeta: DecisionNoteMeta = {
      id: generateOpaqueId('d'),
      decision_key: input.decisionKey,
      rev_id: newRev,
      status,
      replaces: existing?.meta.rev_id ?? null,
      reason,
      pin: input.pin ?? existing?.meta.pin ?? null,
      applicability: {
        target: input.target !== undefined ? input.target : (existing?.meta.applicability.target ?? null),
        task: input.task !== undefined ? input.task : (existing?.meta.applicability.task ?? null),
        effective_at: input.effectiveAt !== undefined ? input.effectiveAt : (existing?.meta.applicability.effective_at ?? null),
        expires_at: input.expiresAt !== undefined ? input.expiresAt : (existing?.meta.applicability.expires_at ?? null),
      },
      scope: {
        case: input.projectId,
        confidentiality: input.confidentiality ?? existing?.meta.scope.confidentiality ?? 'internal',
        target: input.target !== undefined ? input.target : (existing?.meta.scope.target ?? null),
        task: input.task !== undefined ? input.task : (existing?.meta.scope.task ?? null),
      },
      origin_verified: false,
      refs: [...input.refs],
      derived_from: derivedFrom,
      updated_at: new Date().toISOString(),
    };

    const md = serializeNoteMarkdown(newMeta, masked.masked);
    writeVaultText(input.vaultDir, relPath, md, cryptoOpts);
    bumpCasVersion(input.vaultDir, meta.casVersion);
    rebuildVaultIndex(input.vaultDir, meta.securityTier);

    if (derivedFrom.length > 0) {
      appendDerivedLinks(input.vaultDir, newMeta.id, derivedFrom, 'derived_from');
    }
    if (existing !== null) {
      appendDerivedLinks(input.vaultDir, newMeta.id, [existing.meta.id], 'supersedes');
      appendDerivedLinks(input.vaultDir, existing.meta.id, [newMeta.id], 'supersedes');
    }
    appendAudit(input.vaultDir, {
      event: existing === null ? 'decision_set' : 'decision_replace',
      id: newMeta.id,
      decisionKey: input.decisionKey,
      revId: newRev,
      ...(archivedRev !== null ? { replaces: archivedRev } : {}),
      ...(input.client !== undefined ? { client: input.client } : {}),
    });

    return { ok: true, meta: newMeta, archivedRev };
  });
}

export interface CheckDecisionInput {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly decisionKey: string;
  readonly expectId?: string | null;
  readonly caller: ScopeCallerContext;
  readonly nowMs?: number;
  readonly keySource?: KeySource;
}

export type CheckDecisionResult =
  | {
      readonly ok: true;
      readonly meta: DecisionNoteMeta;
      readonly body: string;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly status?: DecisionStatus;
      readonly currentRevId?: string;
      readonly bodyHidden: true;
    };

/**
 * 外部操作・確定直前の決定照合（`lcm decision check --key <k> --expect-id <rev>`）。
 * 未決・保留・撤回は本文を伏せて状態のみ返す。期限外・Scope 不一致・版不一致は fail-closed。
 */
export function checkDecision(input: CheckDecisionInput): CheckDecisionResult {
  if (!DECISION_KEY_RE.test(input.decisionKey)) {
    return { ok: false, reason: 'invalid_decision_key', bodyHidden: true };
  }
  const meta = readVaultMeta(input.vaultDir);
  if (meta === null) return { ok: false, reason: 'vault_not_initialized', bodyHidden: true };
  const cryptoOpts = {
    securityTier: meta.securityTier,
    projectId: input.projectId,
    ...(input.keySource !== undefined ? { keySource: input.keySource } : {}),
  };
  const raw = readVaultText(input.vaultDir, `decisions/${input.decisionKey}.md`, cryptoOpts);
  if (raw === null) return { ok: false, reason: 'not_found', bodyHidden: true };

  const parsed = parseDecisionNote(raw);
  const scopeVerdict = evaluateScope(parsed.meta.scope, input.caller);
  if (!scopeVerdict.allowed) {
    return { ok: false, reason: scopeVerdict.reason, bodyHidden: true };
  }
  if (parsed.meta.status !== 'active') {
    return {
      ok: false,
      reason: `decision_${parsed.meta.status}`,
      status: parsed.meta.status,
      currentRevId: parsed.meta.rev_id,
      bodyHidden: true,
    };
  }
  const nowMs = input.nowMs ?? Date.now();
  const win = isWithinApplicabilityWindow(
    parsed.meta.applicability.effective_at,
    parsed.meta.applicability.expires_at,
    nowMs,
  );
  if (!win.active) {
    return {
      ok: false,
      reason: win.reason,
      status: parsed.meta.status,
      currentRevId: parsed.meta.rev_id,
      bodyHidden: true,
    };
  }
  if (input.expectId !== undefined && input.expectId !== null && parsed.meta.rev_id !== input.expectId) {
    return {
      ok: false,
      reason: 'rev_mismatch',
      status: parsed.meta.status,
      currentRevId: parsed.meta.rev_id,
      bodyHidden: true,
    };
  }
  appendAudit(input.vaultDir, {
    event: 'decision_check',
    id: parsed.meta.id,
    decisionKey: input.decisionKey,
    revId: parsed.meta.rev_id,
    outcome: 'ok',
  });
  return { ok: true, meta: parsed.meta, body: parsed.body };
}

/** Scope と有効期間・`status === 'active'` を満たす現行決定のみ列挙する。 */
export function listActiveDecisions(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly caller: ScopeCallerContext;
  readonly nowMs?: number;
  readonly keySource?: KeySource;
}): readonly ParsedNote<DecisionNoteMeta>[] {
  const meta = readVaultMeta(opts.vaultDir);
  if (meta === null) return [];
  const cryptoOpts = {
    securityTier: meta.securityTier,
    projectId: opts.projectId,
    ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
  };
  const nowMs = opts.nowMs ?? Date.now();
  const files = listVaultRelMdFiles(opts.vaultDir, 'decisions', meta.securityTier);
  const out: ParsedNote<DecisionNoteMeta>[] = [];
  for (const rel of files) {
    const raw = readVaultText(opts.vaultDir, rel, cryptoOpts);
    if (raw === null) continue;
    const parsed = parseDecisionNote(raw);
    if (!evaluateScope(parsed.meta.scope, opts.caller).allowed) continue;
    if (parsed.meta.status !== 'active') continue;
    if (!isWithinApplicabilityWindow(parsed.meta.applicability.effective_at, parsed.meta.applicability.expires_at, nowMs).active) {
      continue;
    }
    out.push(parsed);
  }
  return out;
}

/** 現行＋`archive/decisions/` の履歴を版昇順で返す（履歴参照専用）。 */
export function readDecisionHistory(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly decisionKey: string;
  readonly caller: ScopeCallerContext;
  readonly keySource?: KeySource;
}): readonly ParsedNote<DecisionNoteMeta>[] {
  if (!DECISION_KEY_RE.test(opts.decisionKey)) return [];
  const meta = readVaultMeta(opts.vaultDir);
  if (meta === null) return [];
  const cryptoOpts = {
    securityTier: meta.securityTier,
    projectId: opts.projectId,
    ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
  };
  const out: ParsedNote<DecisionNoteMeta>[] = [];
  const prefix = `archive/decisions/${opts.decisionKey}__`;
  for (const rel of listVaultRelMdFiles(opts.vaultDir, 'archive/decisions', meta.securityTier)) {
    if (!rel.startsWith(prefix)) continue;
    const raw = readVaultText(opts.vaultDir, rel, cryptoOpts);
    if (raw === null) continue;
    const parsed = parseDecisionNote(raw);
    if (evaluateScope(parsed.meta.scope, opts.caller).allowed) out.push(parsed);
  }
  const curRaw = readVaultText(opts.vaultDir, `decisions/${opts.decisionKey}.md`, cryptoOpts);
  if (curRaw !== null) {
    const parsed = parseDecisionNote(curRaw);
    if (evaluateScope(parsed.meta.scope, opts.caller).allowed) out.push(parsed);
  }
  return out.sort((a, b) => a.meta.rev_id.localeCompare(b.meta.rev_id));
}

import { maskSecrets } from '../kernel/mask.js';
import { gateMemoryWrite } from '../kernel/memory-write-gate.js';
import { isValidScopeIdent, type ConfidentialityLevel } from '../kernel/scope-policy.js';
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
  parseHandoffNote,
  REV_ID_RE,
  serializeNoteMarkdown,
  type DecisionNoteMeta,
  type DecisionStatus,
  type HandoffNoteMeta,
  type ObservedDecisionRef,
} from './schema.js';
import { readVaultText, writeVaultText } from './store.js';

/**
 * 原子一括 `session-record`（全置換・追加・引き継ぎを同一ロック下で事前検証し、
 * 1 件でも不正・版競合があれば 1 バイトも書かずに全体ロールバックする）。
 */

export interface SessionRecordDecisionItem {
  readonly action?: 'set' | 'replace';
  readonly key: string;
  readonly body: string;
  readonly status?: DecisionStatus;
  readonly replaces?: string | null;
  readonly reason?: string | null;
  readonly refs: readonly string[];
  readonly target?: string | null;
  readonly task?: string | null;
  readonly effective_at?: string | null;
  readonly expires_at?: string | null;
  readonly confidentiality?: ConfidentialityLevel;
  readonly pin?: 'startup' | null;
}

export interface SessionRecordHandoffItem {
  readonly body: string;
  readonly task?: string | null;
  readonly target?: string | null;
  readonly observed_decision_refs?: readonly ObservedDecisionRef[];
}

export interface SessionRecordPayload {
  readonly task?: string | null;
  readonly target?: string | null;
  readonly decisions?: readonly SessionRecordDecisionItem[];
  readonly handoff?: SessionRecordHandoffItem | string | null;
}

export type SessionRecordResult =
  | {
      readonly ok: true;
      readonly decisionsStored: readonly { readonly key: string; readonly revId: string; readonly id: string }[];
      readonly handoffStored: boolean;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };

export function applySessionRecordBatch(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly client: string;
  readonly payload: SessionRecordPayload;
  readonly keySource?: KeySource;
}): SessionRecordResult {
  const rootTask = opts.payload.task ?? null;
  const rootTarget = opts.payload.target ?? null;
  if (rootTask !== null && !isValidScopeIdent(rootTask)) return { ok: false, reason: 'invalid_root_task' };
  if (rootTarget !== null && !isValidScopeIdent(rootTarget)) return { ok: false, reason: 'invalid_root_target' };

  const decisions = opts.payload.decisions ?? [];
  const rawHandoff = opts.payload.handoff ?? null;
  const handoffObj: SessionRecordHandoffItem | null =
    typeof rawHandoff === 'string'
      ? { body: rawHandoff }
      : rawHandoff;

  initVaultMeta(opts.vaultDir, opts.projectId);

  return withVaultLock(opts.vaultDir, () => {
    const meta = readVaultMeta(opts.vaultDir)!;
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: opts.projectId,
      ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
    };

    // --- Phase 1: 全件ドライ検証（ここで 1 件でも落ちたら 1 バイトも書かない） ---
    interface StagedDecision {
      readonly key: string;
      readonly relPath: string;
      readonly newMeta: DecisionNoteMeta;
      readonly newMarkdown: string;
      readonly prevId: string | null;
      readonly prevRev: string | null;
      readonly prevRaw: string | null;
    }

    const stagedDecisions: StagedDecision[] = [];
    const seenKeys = new Map<string, DecisionNoteMeta>();

    for (const item of decisions) {
      if (typeof item.key !== 'string' || !DECISION_KEY_RE.test(item.key)) {
        return { ok: false, reason: 'invalid_decision_key' };
      }
      const status: DecisionStatus = item.status ?? 'active';
      if (!DECISION_STATUSES.includes(status)) return { ok: false, reason: 'invalid_status' };
      if (!Array.isArray(item.refs) || item.refs.length === 0 || !item.refs.every(isValidRef)) {
        return { ok: false, reason: 'invalid_or_missing_refs', detail: item.key };
      }
      if (item.reason !== undefined && item.reason !== null && item.reason.trim() === '') {
        return { ok: false, reason: 'reason_empty_or_whitespace', detail: item.key };
      }
      const task = item.task !== undefined ? item.task : rootTask;
      const target = item.target !== undefined ? item.target : rootTarget;
      if (task !== null && !isValidScopeIdent(task)) return { ok: false, reason: 'invalid_task', detail: item.key };
      if (target !== null && !isValidScopeIdent(target)) return { ok: false, reason: 'invalid_target', detail: item.key };
      if (rootTask !== null && item.task !== undefined && item.task !== null && item.task !== rootTask) {
        return { ok: false, reason: 'task_mismatch_with_root', detail: item.key };
      }
      if (rootTarget !== null && item.target !== undefined && item.target !== null && item.target !== rootTarget) {
        return { ok: false, reason: 'target_mismatch_with_root', detail: item.key };
      }
      if (item.effective_at !== undefined && item.effective_at !== null && !isStrictIsoTimestamp(item.effective_at)) {
        return { ok: false, reason: 'invalid_effective_at', detail: item.key };
      }
      if (item.expires_at !== undefined && item.expires_at !== null && !isStrictIsoTimestamp(item.expires_at)) {
        return { ok: false, reason: 'invalid_expires_at', detail: item.key };
      }
      if (typeof item.body !== 'string' || hasFrontmatterSmuggling(item.body)) {
        return { ok: false, reason: 'frontmatter_smuggling_rejected', detail: item.key };
      }
      const masked = maskSecrets(item.body);
      const gate = gateMemoryWrite(masked.masked);
      if (!gate.ok) return { ok: false, reason: 'memory_write_gate_rejected', detail: gate.reason };

      const relPath = `decisions/${item.key}.md`;
      const existingRaw = readVaultText(opts.vaultDir, relPath, cryptoOpts);
      const prevMeta = seenKeys.get(item.key) ?? (existingRaw !== null ? parseDecisionNote(existingRaw).meta : null);

      const replaces = item.replaces ?? null;
      const reason = item.reason !== undefined && item.reason !== null ? item.reason.trim() : null;
      if (prevMeta !== null) {
        if (replaces === null || !REV_ID_RE.test(replaces)) {
          return { ok: false, reason: 'replace_rev_required', detail: item.key };
        }
        if (replaces !== prevMeta.rev_id) {
          return {
            ok: false,
            reason: 'revision_conflict',
            detail: `${item.key}: expected ${prevMeta.rev_id}, got ${replaces}`,
          };
        }
        if (reason === null || reason === '') {
          return { ok: false, reason: 'replacement_reason_required', detail: item.key };
        }
      } else if (replaces !== null || item.action === 'replace') {
        return { ok: false, reason: 'replace_target_not_found', detail: item.key };
      }

      const newRev = nextRevId(prevMeta?.rev_id ?? null);
      const newMeta: DecisionNoteMeta = {
        id: generateOpaqueId('d'),
        decision_key: item.key,
        rev_id: newRev,
        status,
        replaces: prevMeta?.rev_id ?? null,
        reason,
        pin: item.pin ?? prevMeta?.pin ?? null,
        applicability: {
          target: target ?? prevMeta?.applicability.target ?? null,
          task: task ?? prevMeta?.applicability.task ?? null,
          effective_at: item.effective_at ?? prevMeta?.applicability.effective_at ?? null,
          expires_at: item.expires_at ?? prevMeta?.applicability.expires_at ?? null,
        },
        scope: {
          case: opts.projectId,
          confidentiality: item.confidentiality ?? prevMeta?.scope.confidentiality ?? 'internal',
          target: target ?? prevMeta?.scope.target ?? null,
          task: task ?? prevMeta?.scope.task ?? null,
        },
        origin_verified: false,
        refs: [...item.refs],
        derived_from: [],
        updated_at: new Date().toISOString(),
      };
      seenKeys.set(item.key, newMeta);
      stagedDecisions.push({
        key: item.key,
        relPath,
        newMeta,
        newMarkdown: serializeNoteMarkdown(newMeta, masked.masked),
        prevId: prevMeta?.id ?? null,
        prevRev: prevMeta?.rev_id ?? null,
        prevRaw: existingRaw,
      });
    }

    let stagedHandoff: { readonly relPath: string; readonly meta: HandoffNoteMeta; readonly markdown: string } | null = null;
    if (handoffObj !== null) {
      const hTask = handoffObj.task !== undefined ? handoffObj.task : rootTask;
      const hTarget = handoffObj.target !== undefined ? handoffObj.target : rootTarget;
      if (hTask !== null && !isValidScopeIdent(hTask)) return { ok: false, reason: 'invalid_handoff_task' };
      if (hTarget !== null && !isValidScopeIdent(hTarget)) return { ok: false, reason: 'invalid_handoff_target' };
      if (typeof handoffObj.body !== 'string' || hasFrontmatterSmuggling(handoffObj.body)) {
        return { ok: false, reason: 'frontmatter_smuggling_rejected' };
      }
      const hMasked = maskSecrets(handoffObj.body);
      const hGate = gateMemoryWrite(hMasked.masked);
      if (!hGate.ok) return { ok: false, reason: 'memory_write_gate_rejected', detail: hGate.reason };

      const obsRefs: ObservedDecisionRef[] = [];
      for (const r of handoffObj.observed_decision_refs ?? []) {
        if (!DECISION_KEY_RE.test(r.key) || !REV_ID_RE.test(r.rev_id)) {
          return { ok: false, reason: 'invalid_observed_decision_ref' };
        }
        // 同バッチ内で訂正された決定なら新しい版へ接続
        const updated = seenKeys.get(r.key);
        obsRefs.push({ key: r.key, rev_id: updated !== undefined ? updated.rev_id : r.rev_id });
      }
      const hRel = hTask === null ? 'hot/handoff.md' : `hot/handoff--${hTask}.md`;
      const existingH = readVaultText(opts.vaultDir, hRel, cryptoOpts);
      const nowMs = Date.now();
      if (existingH !== null) {
        const parsedH = parseHandoffNote(existingH);
        if (nowMs < Date.parse(parsedH.meta.updated_at)) {
          return { ok: false, reason: 'stale_handoff_rejected' };
        }
      }
      const hMeta: HandoffNoteMeta = {
        id: generateOpaqueId('h'),
        slot: hTask === null ? 'session-handoff' : `session-handoff:${hTask}`,
        task: hTask,
        target: hTarget,
        client: opts.client,
        session_hash: null,
        observed_decision_refs: obsRefs,
        updated_at: new Date(nowMs).toISOString(),
      };
      stagedHandoff = {
        relPath: hRel,
        meta: hMeta,
        markdown: serializeNoteMarkdown(hMeta, hMasked.masked),
      };
    }

    // --- Phase 2: 全検証通過後のみ一括原子適用 ---
    for (const sd of stagedDecisions) {
      if (sd.prevRaw !== null && sd.prevRev !== null) {
        writeVaultText(opts.vaultDir, `archive/decisions/${sd.key}__${sd.prevRev}.md`, sd.prevRaw, cryptoOpts);
      }
      writeVaultText(opts.vaultDir, sd.relPath, sd.newMarkdown, cryptoOpts);
      if (sd.prevId !== null) {
        appendDerivedLinks(opts.vaultDir, sd.newMeta.id, [sd.prevId], 'supersedes');
        appendDerivedLinks(opts.vaultDir, sd.prevId, [sd.newMeta.id], 'supersedes');
      }
      appendAudit(opts.vaultDir, {
        event: sd.prevRev === null ? 'decision_set' : 'decision_replace',
        id: sd.newMeta.id,
        decisionKey: sd.key,
        revId: sd.newMeta.rev_id,
        ...(sd.prevRev !== null ? { replaces: sd.prevRev } : {}),
        client: opts.client,
      });
    }

    if (stagedHandoff !== null) {
      writeVaultText(opts.vaultDir, stagedHandoff.relPath, stagedHandoff.markdown, cryptoOpts);
      appendAudit(opts.vaultDir, {
        event: 'handoff_write',
        id: stagedHandoff.meta.id,
        slug: stagedHandoff.relPath.slice(0, -'.md'.length),
        client: opts.client,
      });
    }

    if (stagedDecisions.length > 0 || stagedHandoff !== null) {
      bumpCasVersion(opts.vaultDir, meta.casVersion);
      if (stagedDecisions.length > 0) rebuildVaultIndex(opts.vaultDir, meta.securityTier);
    }

    return {
      ok: true,
      decisionsStored: stagedDecisions.map((s) => ({ key: s.key, revId: s.newMeta.rev_id, id: s.newMeta.id })),
      handoffStored: stagedHandoff !== null,
    };
  });
}

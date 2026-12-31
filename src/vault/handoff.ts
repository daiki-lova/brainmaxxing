import { maskSecrets } from '../kernel/mask.js';
import { gateMemoryWrite } from '../kernel/memory-write-gate.js';
import { isValidScopeIdent, isWithinApplicabilityWindow, type ScopeCallerContext } from '../kernel/scope-policy.js';
import { validateStopWriteback } from '../kernel/stop-writeback-gate.js';
import type { KeySource } from '../kernel/store-crypto.js';
import { appendAudit } from './ledger.js';
import { bumpCasVersion, initVaultMeta, readVaultMeta, withVaultLock } from './lock.js';
import {
  DECISION_KEY_RE,
  generateOpaqueId,
  hasFrontmatterSmuggling,
  parseDecisionNote,
  parseHandoffNote,
  REV_ID_RE,
  serializeNoteMarkdown,
  type HandoffNoteMeta,
  type ObservedDecisionRef,
  type ParsedNote,
} from './schema.js';
import { readVaultText, writeVaultText } from './store.js';

export interface WriteHandoffInput {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly body: string;
  readonly task?: string | null;
  readonly target?: string | null;
  readonly client: string;
  readonly sessionHash?: string | null;
  readonly observedDecisionRefs?: readonly ObservedDecisionRef[];
  readonly stopHookActive?: boolean;
  readonly enforceStopGate?: boolean;
  readonly recordedAtMs?: number;
  readonly keySource?: KeySource;
}

export type WriteHandoffResult =
  | { readonly ok: true; readonly meta: HandoffNoteMeta }
  | { readonly ok: false; readonly reason: string; readonly detail?: string };

function handoffRelPath(task: string | null): string {
  return task === null ? 'hot/handoff.md' : `hot/handoff--${task}.md`;
}

export function writeHandoff(input: WriteHandoffInput): WriteHandoffResult {
  const task = input.task ?? null;
  const target = input.target ?? null;
  if (task !== null && !isValidScopeIdent(task)) return { ok: false, reason: 'invalid_task' };
  if (target !== null && !isValidScopeIdent(target)) return { ok: false, reason: 'invalid_target' };
  if (hasFrontmatterSmuggling(input.body)) return { ok: false, reason: 'frontmatter_smuggling_rejected' };

  if (input.enforceStopGate) {
    const sw = validateStopWriteback({
      stopHookActive: input.stopHookActive ?? false,
      handoff: input.body,
      epistemicStatus: 'confirmed',
    });
    if (!sw.ok) {
      return { ok: false, reason: sw.reason, ...(sw.detail !== undefined ? { detail: sw.detail } : {}) };
    }
  }

  const masked = maskSecrets(input.body);
  const gate = gateMemoryWrite(masked.masked);
  if (!gate.ok) return { ok: false, reason: 'memory_write_gate_rejected', detail: gate.reason };

  const observedRefs: ObservedDecisionRef[] = [];
  for (const r of input.observedDecisionRefs ?? []) {
    if (!DECISION_KEY_RE.test(r.key) || !REV_ID_RE.test(r.rev_id)) {
      return { ok: false, reason: 'invalid_observed_decision_ref' };
    }
    observedRefs.push({ key: r.key, rev_id: r.rev_id });
  }

  initVaultMeta(input.vaultDir, input.projectId);

  return withVaultLock(input.vaultDir, () => {
    const meta = readVaultMeta(input.vaultDir)!;
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: input.projectId,
      ...(input.keySource !== undefined ? { keySource: input.keySource } : {}),
    };
    const rel = handoffRelPath(task);
    const existingRaw = readVaultText(input.vaultDir, rel, cryptoOpts);
    const nowMs = input.recordedAtMs ?? Date.now();
    if (existingRaw !== null) {
      const existing = parseHandoffNote(existingRaw);
      // 遅着要求で新しい引き継ぎを古い内容へ巻き戻さない
      if (nowMs < Date.parse(existing.meta.updated_at)) {
        return { ok: false, reason: 'stale_handoff_rejected' };
      }
    }

    const handoffMeta: HandoffNoteMeta = {
      id: generateOpaqueId('h'),
      slot: task === null ? 'session-handoff' : `session-handoff:${task}`,
      task,
      target,
      client: input.client,
      session_hash: input.sessionHash ?? null,
      observed_decision_refs: observedRefs,
      updated_at: new Date(nowMs).toISOString(),
    };
    writeVaultText(input.vaultDir, rel, serializeNoteMarkdown(handoffMeta, masked.masked), cryptoOpts);
    bumpCasVersion(input.vaultDir, meta.casVersion);
    appendAudit(input.vaultDir, {
      event: 'handoff_write',
      id: handoffMeta.id,
      slug: rel.slice(0, -'.md'.length),
      client: input.client,
    });
    return { ok: true, meta: handoffMeta };
  });
}

export interface DecisionDrift {
  readonly key: string;
  readonly observedRevId: string;
  readonly currentRevId: string | null;
  readonly currentStatus: string;
}

export interface HandoffReadResult {
  readonly handoff: ParsedNote<HandoffNoteMeta> | null;
  readonly stale: boolean;
  readonly recheckRequired: boolean;
  readonly driftedDecisions: readonly DecisionDrift[];
}

export const DEFAULT_HANDOFF_MAX_AGE_DAYS = 21;

/**
 * 引き継ぎを読み、記録時の `observed_decision_refs` と現行 `decisions/*.md` を決定論的に突合する。
 * 1 件でも版が変わった・撤回/保留された・期限切れになった場合は `recheckRequired: true` を返す。
 */
export function readHandoffWithDrift(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly caller: ScopeCallerContext;
  readonly maxAgeDays?: number;
  readonly nowMs?: number;
  readonly keySource?: KeySource;
}): HandoffReadResult {
  const meta = readVaultMeta(opts.vaultDir);
  if (meta === null) {
    return { handoff: null, stale: false, recheckRequired: false, driftedDecisions: [] };
  }
  const cryptoOpts = {
    securityTier: meta.securityTier,
    projectId: opts.projectId,
    ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
  };
  const rel = handoffRelPath(opts.caller.task);
  const raw = readVaultText(opts.vaultDir, rel, cryptoOpts);
  if (raw === null) {
    return { handoff: null, stale: false, recheckRequired: false, driftedDecisions: [] };
  }
  const parsed = parseHandoffNote(raw);
  // 条件付き引き継ぎ（target 指定あり）は呼び手 target 完全一致時のみ返す
  if (parsed.meta.target !== null && parsed.meta.target !== opts.caller.target) {
    return { handoff: null, stale: false, recheckRequired: false, driftedDecisions: [] };
  }

  const nowMs = opts.nowMs ?? Date.now();
  const maxAgeMs = (opts.maxAgeDays ?? DEFAULT_HANDOFF_MAX_AGE_DAYS) * 86_400_000;
  const ageMs = nowMs - Date.parse(parsed.meta.updated_at);
  if (ageMs < -60_000 || ageMs > maxAgeMs) {
    return { handoff: null, stale: true, recheckRequired: false, driftedDecisions: [] };
  }

  const drifted: DecisionDrift[] = [];
  for (const ref of parsed.meta.observed_decision_refs) {
    const decRaw = readVaultText(opts.vaultDir, `decisions/${ref.key}.md`, cryptoOpts);
    if (decRaw === null) {
      drifted.push({ key: ref.key, observedRevId: ref.rev_id, currentRevId: null, currentStatus: 'missing' });
      continue;
    }
    const dec = parseDecisionNote(decRaw);
    const win = isWithinApplicabilityWindow(
      dec.meta.applicability.effective_at,
      dec.meta.applicability.expires_at,
      nowMs,
    );
    if (dec.meta.rev_id !== ref.rev_id || dec.meta.status !== 'active' || !win.active) {
      drifted.push({
        key: ref.key,
        observedRevId: ref.rev_id,
        currentRevId: dec.meta.rev_id,
        currentStatus: !win.active ? win.reason : dec.meta.status,
      });
    }
  }

  return {
    handoff: parsed,
    stale: false,
    recheckRequired: drifted.length > 0,
    driftedDecisions: drifted,
  };
}

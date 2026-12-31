import crypto from 'node:crypto';
import YAML from 'yaml';
import {
  CONFIDENTIALITY_LEVELS,
  isValidScopeIdent,
  type ConfidentialityLevel,
  type SecurityScope,
} from '../kernel/scope-policy.js';

export const VAULT_SCHEMA_VERSION = 1;

export type SecurityTier = 'plain_v1' | 'sealed_v1';
export type DurableKind = 'codebase' | 'principle' | 'plan';
export type DecisionStatus = 'active' | 'pending' | 'deferred' | 'withdrawn';

export const DECISION_STATUSES: readonly DecisionStatus[] = ['active', 'pending', 'deferred', 'withdrawn'];
export const DURABLE_KINDS: readonly DurableKind[] = ['codebase', 'principle', 'plan'];

export interface VaultMeta {
  readonly schema: typeof VAULT_SCHEMA_VERSION;
  readonly projectId: string;
  readonly securityTier: SecurityTier;
  readonly casVersion: number;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface DurableNoteMeta {
  readonly id: string;
  readonly kind: DurableKind;
  readonly slug: string;
  readonly scope: SecurityScope;
  readonly origin_verified: boolean;
  readonly refs: readonly string[];
  readonly derived_from: readonly string[];
  readonly updated_at: string;
}

export interface DecisionApplicability {
  readonly target: string | null;
  readonly task: string | null;
  readonly effective_at: string | null;
  readonly expires_at: string | null;
}

export interface DecisionNoteMeta {
  readonly id: string;
  readonly decision_key: string;
  readonly rev_id: string;
  readonly status: DecisionStatus;
  readonly replaces: string | null;
  readonly reason: string | null;
  readonly pin: 'startup' | null;
  readonly applicability: DecisionApplicability;
  readonly scope: SecurityScope;
  readonly origin_verified: boolean;
  readonly refs: readonly string[];
  readonly derived_from: readonly string[];
  readonly updated_at: string;
}

export interface ObservedDecisionRef {
  readonly key: string;
  readonly rev_id: string;
}

export interface HandoffNoteMeta {
  readonly id: string;
  readonly slot: string;
  readonly task: string | null;
  readonly target: string | null;
  readonly client: string;
  readonly session_hash: string | null;
  readonly observed_decision_refs: readonly ObservedDecisionRef[];
  readonly updated_at: string;
}

export interface ParsedNote<TMeta> {
  readonly meta: TMeta;
  readonly body: string;
}

/** ランダム不透明 ID（内容ハッシュにしないことで purge 後の存在推測オラクルを構造解消）。 */
export function generateOpaqueId(prefix: 'n' | 'd' | 'h'): string {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

export const DECISION_KEY_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const REV_ID_RE = /^rev_\d{4,}$/;
export const OPAQUE_ID_RE = /^[ndh]_[0-9a-f]{12}$/;

const REF_PATTERNS: readonly RegExp[] = [
  /^git:[0-9a-f]{7,40}(?:#[A-Za-z0-9._/-]{1,80})?$/i,
  /^record:[A-Za-z0-9._-]{1,80}(?:#[A-Za-z0-9._-]{1,80})?$/,
  /^correction:[A-Za-z0-9._-]{1,80}(?:#[A-Za-z0-9._-]{1,80})?$/,
  /^session:[A-Za-z0-9._-]{1,80}$/,
  /^note:[ndh]_[0-9a-f]{12}$/,
];

export function isValidRef(ref: unknown): ref is string {
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 160) return false;
  if (ref.includes('..') || /\s/.test(ref)) return false;
  return REF_PATTERNS.some((re) => re.test(ref));
}

export function nextRevId(currentRevId: string | null): string {
  if (currentRevId === null) return 'rev_0001';
  const m = /^rev_(\d+)$/.exec(currentRevId);
  const n = m === null ? 0 : Number.parseInt(m[1]!, 10);
  return `rev_${String(n + 1).padStart(4, '0')}`;
}

const ISO_WITH_TZ_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;

/** 時差付き ISO-8601 のみ許可し、2026-02-30 のような不存在暦日の丸めを拒否する。 */
export function isStrictIsoTimestamp(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const m = ISO_WITH_TZ_RE.exec(value);
  if (m === null) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const hh = Number(m[4]);
  const mm = Number(m[5]);
  const ss = Number(m[6]);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mm > 59 || ss > 59) return false;
  const check = new Date(Date.UTC(y, mo - 1, d));
  if (check.getUTCFullYear() !== y || check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== d) {
    return false;
  }
  return Number.isFinite(Date.parse(value));
}

/**
 * 本文先頭に偽の YAML フロントマターを混ぜて `origin_verified: true` や `scope` を密輸する攻撃を検出・拒否する。
 */
const FRONTMATTER_SMUGGLE_RE = /^\s*---\s*\r?\n[\s\S]{0,800}?(?:origin_verified|scope|decision_key|rev_id|cas_version|confidentiality|status)\s*:/im;

export function hasFrontmatterSmuggling(body: string): boolean {
  if (FRONTMATTER_SMUGGLE_RE.test(body)) return true;
  if (/^\s*---\s*\r?\n[\s\S]*?\r?\n---\s*(?:\r?\n|$)/.test(body)) return true;
  return false;
}

export function serializeNoteMarkdown(meta: object, body: string): string {
  const yamlStr = YAML.stringify(meta, { lineWidth: 0 }).trimEnd();
  const cleanBody = body.replace(/\r\n/g, '\n').trim();
  return `---\n${yamlStr}\n---\n\n${cleanBody}\n`;
}

export function parseRawFrontmatter(markdown: string): { readonly meta: Record<string, unknown>; readonly body: string } {
  const normalized = markdown.replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) {
    throw new Error('note_missing_frontmatter');
  }
  const endIdx = normalized.indexOf('\n---\n', 4);
  if (endIdx < 0) {
    throw new Error('note_unterminated_frontmatter');
  }
  const yamlPart = normalized.slice(4, endIdx);
  const bodyPart = normalized.slice(endIdx + 5).trim();
  const parsed: unknown = YAML.parse(yamlPart);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('note_invalid_frontmatter_object');
  }
  return { meta: parsed as Record<string, unknown>, body: bodyPart };
}

function parseScope(raw: unknown): SecurityScope {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('invalid_scope_object');
  }
  const s = raw as Record<string, unknown>;
  if (typeof s.case !== 'string' || s.case.trim() === '') throw new Error('invalid_scope_case');
  const conf = s.confidentiality;
  if (typeof conf !== 'string' || !CONFIDENTIALITY_LEVELS.includes(conf as ConfidentialityLevel)) {
    throw new Error('invalid_scope_confidentiality');
  }
  const target = s.target === undefined || s.target === null ? null : s.target;
  const task = s.task === undefined || s.task === null ? null : s.task;
  if (target !== null && (typeof target !== 'string' || !isValidScopeIdent(target))) {
    throw new Error('invalid_scope_target');
  }
  if (task !== null && (typeof task !== 'string' || !isValidScopeIdent(task))) {
    throw new Error('invalid_scope_task');
  }
  return {
    case: s.case,
    confidentiality: conf as ConfidentialityLevel,
    target,
    task,
  };
}

function parseStringArray(raw: unknown, field: string): readonly string[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || !raw.every((x) => typeof x === 'string')) {
    throw new Error(`invalid_array_${field}`);
  }
  return raw;
}

export function parseDurableNote(markdown: string): ParsedNote<DurableNoteMeta> {
  const { meta: m, body } = parseRawFrontmatter(markdown);
  if (typeof m.id !== 'string' || !OPAQUE_ID_RE.test(m.id)) throw new Error('invalid_note_id');
  if (typeof m.kind !== 'string' || !DURABLE_KINDS.includes(m.kind as DurableKind)) {
    throw new Error('invalid_note_kind');
  }
  if (typeof m.slug !== 'string' || m.slug === '') throw new Error('invalid_note_slug');
  if (typeof m.origin_verified !== 'boolean') throw new Error('invalid_origin_verified');
  if (typeof m.updated_at !== 'string' || !isStrictIsoTimestamp(m.updated_at)) {
    throw new Error('invalid_updated_at');
  }
  return {
    meta: {
      id: m.id,
      kind: m.kind as DurableKind,
      slug: m.slug,
      scope: parseScope(m.scope),
      origin_verified: m.origin_verified,
      refs: parseStringArray(m.refs, 'refs'),
      derived_from: parseStringArray(m.derived_from, 'derived_from'),
      updated_at: m.updated_at,
    },
    body,
  };
}

export function parseDecisionNote(markdown: string): ParsedNote<DecisionNoteMeta> {
  const { meta: m, body } = parseRawFrontmatter(markdown);
  if (typeof m.id !== 'string' || !OPAQUE_ID_RE.test(m.id)) throw new Error('invalid_decision_id');
  if (typeof m.decision_key !== 'string' || !DECISION_KEY_RE.test(m.decision_key)) {
    throw new Error('invalid_decision_key');
  }
  if (typeof m.rev_id !== 'string' || !REV_ID_RE.test(m.rev_id)) throw new Error('invalid_rev_id');
  if (typeof m.status !== 'string' || !DECISION_STATUSES.includes(m.status as DecisionStatus)) {
    throw new Error('invalid_decision_status');
  }
  const replaces = m.replaces === undefined || m.replaces === null ? null : m.replaces;
  if (replaces !== null && (typeof replaces !== 'string' || !REV_ID_RE.test(replaces))) {
    throw new Error('invalid_replaces');
  }
  const reason = m.reason === undefined || m.reason === null ? null : m.reason;
  if (reason !== null && typeof reason !== 'string') throw new Error('invalid_reason');
  const pin = m.pin === 'startup' ? 'startup' : null;
  const appRaw = (m.applicability ?? {}) as Record<string, unknown>;
  const target = appRaw.target === undefined || appRaw.target === null ? null : String(appRaw.target);
  const task = appRaw.task === undefined || appRaw.task === null ? null : String(appRaw.task);
  const effective_at = appRaw.effective_at === undefined || appRaw.effective_at === null ? null : String(appRaw.effective_at);
  const expires_at = appRaw.expires_at === undefined || appRaw.expires_at === null ? null : String(appRaw.expires_at);
  if (effective_at !== null && !isStrictIsoTimestamp(effective_at)) throw new Error('invalid_effective_at');
  if (expires_at !== null && !isStrictIsoTimestamp(expires_at)) throw new Error('invalid_expires_at');
  if (typeof m.origin_verified !== 'boolean') throw new Error('invalid_origin_verified');
  if (typeof m.updated_at !== 'string' || !isStrictIsoTimestamp(m.updated_at)) {
    throw new Error('invalid_updated_at');
  }
  return {
    meta: {
      id: m.id,
      decision_key: m.decision_key,
      rev_id: m.rev_id,
      status: m.status as DecisionStatus,
      replaces,
      reason,
      pin,
      applicability: { target, task, effective_at, expires_at },
      scope: parseScope(m.scope),
      origin_verified: m.origin_verified,
      refs: parseStringArray(m.refs, 'refs'),
      derived_from: parseStringArray(m.derived_from, 'derived_from'),
      updated_at: m.updated_at,
    },
    body,
  };
}

export function parseHandoffNote(markdown: string): ParsedNote<HandoffNoteMeta> {
  const { meta: m, body } = parseRawFrontmatter(markdown);
  if (typeof m.id !== 'string' || !OPAQUE_ID_RE.test(m.id)) throw new Error('invalid_handoff_id');
  if (typeof m.slot !== 'string' || m.slot === '') throw new Error('invalid_handoff_slot');
  const task = m.task === undefined || m.task === null ? null : String(m.task);
  const target = m.target === undefined || m.target === null ? null : String(m.target);
  const client = typeof m.client === 'string' && m.client !== '' ? m.client : 'unknown';
  const session_hash = m.session_hash === undefined || m.session_hash === null ? null : String(m.session_hash);
  const rawRefs = Array.isArray(m.observed_decision_refs) ? m.observed_decision_refs : [];
  const observed_decision_refs: ObservedDecisionRef[] = [];
  for (const item of rawRefs) {
    if (item !== null && typeof item === 'object') {
      const r = item as Record<string, unknown>;
      if (typeof r.key === 'string' && typeof r.rev_id === 'string') {
        observed_decision_refs.push({ key: r.key, rev_id: r.rev_id });
      }
    }
  }
  if (typeof m.updated_at !== 'string' || !isStrictIsoTimestamp(m.updated_at)) {
    throw new Error('invalid_updated_at');
  }
  return {
    meta: {
      id: m.id,
      slot: m.slot,
      task,
      target,
      client,
      session_hash,
      observed_decision_refs,
      updated_at: m.updated_at,
    },
    body,
  };
}

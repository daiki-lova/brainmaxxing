/**
 * Security Scope & Disclosure Boundary（AGENTS §4・§5、要件 §9）。
 *
 * 認可は構造化 exact-match policy のみで決定する。
 * 自然言語・類似度・confidence・過去承認回数で境界を広げない。暗黙の global を認めない。
 */

export const CONFIDENTIALITY_LEVELS = ['public', 'internal', 'restricted'] as const;
export type ConfidentialityLevel = (typeof CONFIDENTIALITY_LEVELS)[number];

const CONFIDENTIALITY_RANK: Readonly<Record<ConfidentialityLevel, number>> = {
  public: 0,
  internal: 1,
  restricted: 2,
};

export interface SecurityScope {
  /** 必須の案件識別子（12hex projectId）。空文字・空集合は禁止。 */
  readonly case: string;
  readonly confidentiality: ConfidentialityLevel;
  readonly target: string | null;
  readonly task: string | null;
}

export interface ScopeCallerContext {
  readonly case: string;
  readonly maxConfidentiality: ConfidentialityLevel;
  readonly target: string | null;
  readonly task: string | null;
}

export type ScopeVerdict =
  | { readonly allowed: true }
  | {
      readonly allowed: false;
      readonly reason:
        | 'empty_case_forbidden'
        | 'case_mismatch'
        | 'confidentiality_exceeded'
        | 'target_mismatch'
        | 'task_mismatch';
    };

const IDENT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;

export function isValidScopeIdent(v: string): boolean {
  return IDENT_RE.test(v);
}

/**
 * 決定論的 exact-match 事前フィルタ（スコア計算や一覧生成の**前**に適用する）。
 * - `case` 空集合は fail-closed で拒否
 * - `item.case !== caller.case` は拒否（案件越境 0）
 * - `item.confidentiality > caller.maxConfidentiality` は拒否
 * - `item.target !== null` のとき、呼び手が同じ `target` を完全一致で明示しない限り拒否（条件不明の呼び手へ出さない）
 * - `item.task !== null` のとき、呼び手が同じ `task` を完全一致で明示しない限り拒否
 */
export function evaluateScope(item: SecurityScope, caller: ScopeCallerContext): ScopeVerdict {
  if (item.case.trim() === '' || caller.case.trim() === '') {
    return { allowed: false, reason: 'empty_case_forbidden' };
  }
  if (item.case !== caller.case) {
    return { allowed: false, reason: 'case_mismatch' };
  }
  if (CONFIDENTIALITY_RANK[item.confidentiality] > CONFIDENTIALITY_RANK[caller.maxConfidentiality]) {
    return { allowed: false, reason: 'confidentiality_exceeded' };
  }
  if (item.target !== null && caller.target !== item.target) {
    return { allowed: false, reason: 'target_mismatch' };
  }
  if (item.task !== null && caller.task !== item.task) {
    return { allowed: false, reason: 'task_mismatch' };
  }
  return { allowed: true };
}

/**
 * 半開区間 `[effectiveAt, expiresAt)` での決定論的な時刻有効性判定。
 * 不正な ISO 文字列は fail-closed で無効扱い。
 */
export function isWithinApplicabilityWindow(
  effectiveAt: string | null,
  expiresAt: string | null,
  nowMs: number,
): { readonly active: boolean; readonly reason: 'ok' | 'not_yet_effective' | 'expired' | 'invalid_timestamp' } {
  if (effectiveAt !== null) {
    const start = Date.parse(effectiveAt);
    if (!Number.isFinite(start)) return { active: false, reason: 'invalid_timestamp' };
    if (nowMs < start) return { active: false, reason: 'not_yet_effective' };
  }
  if (expiresAt !== null) {
    const end = Date.parse(expiresAt);
    if (!Number.isFinite(end)) return { active: false, reason: 'invalid_timestamp' };
    if (nowMs >= end) return { active: false, reason: 'expired' };
  }
  return { active: true, reason: 'ok' };
}

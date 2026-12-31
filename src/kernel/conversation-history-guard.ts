import crypto from 'node:crypto';

/**
 * 会話履歴分離ガード（ConversationHistoryGuard）。
 * セッション識別子の厳密検証と、ドメイン分離済み内容非保持ハッシュにより、
 * 同一スレッド内での宛先切替や不可視文字すり抜けを検知・拒否する。
 */

const MAX_SESSION_ID_LENGTH = 256;
const FORBIDDEN_RE =
  /[\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}\p{Cs}\u2028\u2029\u2800\u3164\u115F\u1160\uFFA0\uFE00-\uFE0F\u0000-\u001F\u007F-\u009F]/u;

export function isStrictSessionId(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  if (value.length === 0 || value.length > MAX_SESSION_ID_LENGTH) return false;
  if (!value.isWellFormed()) return false;
  if (/\s/u.test(value)) return false;
  if (FORBIDDEN_RE.test(value)) return false;
  return true;
}

export function hashSessionId(sessionId: string): string {
  if (!isStrictSessionId(sessionId)) {
    throw new TypeError('invalid_session_id');
  }
  return crypto
    .createHash('sha256')
    .update(`lcm.vault.session.v1\0${sessionId}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
}

export interface ContextBinding {
  readonly caseId: string;
  readonly target: string | null;
  readonly task: string | null;
  readonly client: string;
}

export function hashContextBinding(binding: ContextBinding): string {
  const payload = JSON.stringify([binding.caseId, binding.target ?? '', binding.task ?? '', binding.client]);
  return crypto
    .createHash('sha256')
    .update(`lcm.vault.context_binding.v1\0${payload}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
}

/** 同一セッション内で別宛先へ切り替わったかを検知する（切替時は会話履歴の混線を遮断）。 */
export function isTargetSwitch(prevTarget: string | null, nextTarget: string | null): boolean {
  return prevTarget !== null && nextTarget !== null && prevTarget !== nextTarget;
}

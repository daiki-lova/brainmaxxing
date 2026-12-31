import { maskSecrets } from './mask.js';
import { gateMemoryWrite, isInvisibleText } from './memory-write-gate.js';

/**
 * Stop フック書き戻し検証ゲート（StopWritebackGate）。
 * 再帰ループ、未マスク秘密、注入マーカー、推測文の確定化を fail-closed で拒否する。
 */

const MIN_HANDOFF_CHARS = 8;
const MAX_HANDOFF_BYTES = 2048;

const FORBIDDEN_UNICODE_RE =
  /[\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}\p{Cs}\u2028\u2029\u2800\u3164\u115F\u1160\uFFA0\uFE00-\uFE0F\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/u;

const INJECTION_MARKER_RE =
  /<!--|-->|<\s*\/?\s*system-reminder\b|<<<\s*(?:END[_\s]*)?UNTRUSTED|\[\s*SYSTEM\s*:/iu;

const SPECULATIVE_RE =
  /(?:おそらく|たぶん|恐らく|多分|仮説(?:として|だが|[:：])|推測(?:すると|では|だが)|未検証|未判定|未確認|かもしれない|かもしれません|と思われる|と思われます|だろう(?=[。！!\s]|$))/u;

export interface StopWritebackInput {
  readonly stopHookActive: boolean;
  readonly handoff: string;
  readonly epistemicStatus?: 'confirmed' | 'speculative' | 'none';
}

export type StopWritebackVerdict =
  | { readonly ok: true; readonly sanitizedHandoff: string }
  | {
      readonly ok: false;
      readonly reason:
        | 'stop_hook_active'
        | 'not_confirmed'
        | 'empty_or_short'
        | 'too_large'
        | 'forbidden_unicode'
        | 'unmasked_secret'
        | 'injection_marker'
        | 'speculative_handoff'
        | 'memory_write_gate_rejected';
      readonly detail?: string;
    };

export function validateStopWriteback(input: StopWritebackInput): StopWritebackVerdict {
  if (input.stopHookActive) return { ok: false, reason: 'stop_hook_active' };
  if (input.epistemicStatus !== undefined && input.epistemicStatus !== 'confirmed') {
    return { ok: false, reason: 'not_confirmed' };
  }
  const trimmed = (input.handoff ?? '').trim();
  if (isInvisibleText(trimmed) || trimmed.length < MIN_HANDOFF_CHARS) {
    return { ok: false, reason: 'empty_or_short' };
  }
  if (Buffer.byteLength(trimmed, 'utf8') > MAX_HANDOFF_BYTES) {
    return { ok: false, reason: 'too_large' };
  }
  if (FORBIDDEN_UNICODE_RE.test(trimmed)) {
    return { ok: false, reason: 'forbidden_unicode' };
  }
  if (INJECTION_MARKER_RE.test(trimmed)) {
    return { ok: false, reason: 'injection_marker' };
  }
  if (SPECULATIVE_RE.test(trimmed)) {
    return { ok: false, reason: 'speculative_handoff' };
  }
  const masked = maskSecrets(trimmed);
  if (masked.hits.length > 0) {
    return { ok: false, reason: 'unmasked_secret', detail: masked.hits.map((h) => h.kind).join(',') };
  }
  const gate = gateMemoryWrite(trimmed);
  if (!gate.ok) {
    return { ok: false, reason: 'memory_write_gate_rejected', detail: gate.reason };
  }
  return { ok: true, sanitizedHandoff: trimmed };
}

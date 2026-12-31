/**
 * Codex rollout JSONL 構造パーサ（lcm_project_v8/apps/capture/src/codex-transcript.ts を継承）。
 * 1 行目のみの `session_meta`（subagent の親 meta 化け防止）、注入ブロック除外、wait 系ツール除外、
 * sandbox 書き込み可否の構造判定を行う。
 */

export interface CodexSessionSignals {
  readonly isCodexRollout: boolean;
  readonly cwd: string | null;
  readonly userTurnCount: number;
  readonly toolUseCount: number;
  readonly threadSource: string | null;
  readonly nonInteractive: boolean;
  readonly sandboxType: string | null;
  readonly writableRoots: readonly string[];
}

export type CodexBlockReason =
  | 'not_codex_transcript'
  | 'not_user_session'
  | 'non_interactive'
  | 'sandbox_blocks_write';

const RE_INJECTED = /^\s*(<[a-z_][a-z0-9_-]*|# AGENTS\.md instructions|\[LCM Vault|Brain vault index)/i;
const TOOL_TYPES = new Set(['function_call', 'custom_tool_call', 'local_shell_call']);
const WAIT_TOOLS = new Set(['sleep', 'wait', 'wait_agent']);

function asObj(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function isInjectedContent(content: unknown): boolean {
  if (!Array.isArray(content)) return false;
  for (const c of content) {
    const b = asObj(c);
    if (b === null || b.type !== 'input_text') continue;
    return typeof b.text === 'string' && RE_INJECTED.test(b.text);
  }
  return false;
}

export function extractCodexSessionSignals(jsonlLines: readonly string[]): CodexSessionSignals {
  let first = true;
  let isCodexRollout = false;
  let metaSeen = false;
  let cwd: string | null = null;
  let threadSource: string | null = null;
  let nonInteractive = false;
  let sandboxType: string | null = null;
  let writableRoots: string[] = [];
  let userTurnCount = 0;
  let toolUseCount = 0;

  for (const raw of jsonlLines) {
    const trimmed = raw.trim();
    if (trimmed === '') continue;
    let entry: Record<string, unknown>;
    try {
      entry = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      first = false;
      continue;
    }
    const payload = asObj(entry.payload) ?? {};
    if (first) {
      isCodexRollout = entry.type === 'session_meta';
      first = false;
    }
    if (entry.type === 'session_meta') {
      if (metaSeen) continue;
      metaSeen = true;
      cwd = typeof payload.cwd === 'string' ? payload.cwd : null;
      threadSource = typeof payload.thread_source === 'string' ? payload.thread_source : null;
      nonInteractive = payload.originator === 'codex_exec' || payload.source === 'exec';
      continue;
    }
    if (entry.type === 'turn_context') {
      const sp = asObj(payload.sandbox_policy);
      sandboxType = sp !== null && typeof sp.type === 'string' ? sp.type : null;
      writableRoots = sp !== null && Array.isArray(sp.writable_roots)
        ? sp.writable_roots.filter((r): r is string => typeof r === 'string' && r.startsWith('/'))
        : [];
      continue;
    }
    if (entry.type !== 'response_item') continue;
    if (payload.type === 'message' && payload.role === 'user') {
      if (!isInjectedContent(payload.content)) userTurnCount += 1;
    } else if (typeof payload.type === 'string' && TOOL_TYPES.has(payload.type)) {
      if (!(typeof payload.name === 'string' && WAIT_TOOLS.has(payload.name))) toolUseCount += 1;
    }
  }

  return {
    isCodexRollout,
    cwd,
    userTurnCount,
    toolUseCount,
    threadSource,
    nonInteractive,
    sandboxType,
    writableRoots,
  };
}

function covers(root: string, target: string): boolean {
  const r = root.replace(/\/+$/, '');
  return target === r || target.startsWith(`${r}/`);
}

export function codexBlockReason(signals: CodexSessionSignals, lcmHome: string): CodexBlockReason | null {
  if (!signals.isCodexRollout) return 'not_codex_transcript';
  if (signals.threadSource !== 'user') return 'not_user_session';
  if (signals.nonInteractive) return 'non_interactive';
  if (signals.sandboxType === 'danger-full-access') return null;
  if (signals.sandboxType === 'workspace-write' && signals.writableRoots.some((r) => covers(r, lcmHome))) {
    return null;
  }
  return 'sandbox_blocks_write';
}

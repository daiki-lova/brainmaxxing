import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { writeFileAtomic } from '../kernel/atomic-file.js';
import { LCM_HOOK_MARKER } from './hook-bodies.js';

/**
 * Codex CLI 向け trust 保持結線（`~/.codex/hooks.json`）。
 * Codex の trust は位置とハッシュに紐づくため、既に同一設定が載っていれば 1 バイトも書かない。
 */

export const CODEX_SESSION_START_MATCHER = 'startup|resume|clear';

interface HookEntry {
  readonly type: 'command';
  readonly command: string;
}

interface HookGroup {
  readonly matcher?: string;
  readonly hooks: readonly HookEntry[];
  readonly [k: string]: unknown;
}

export function codexHooksPath(homeDir: string = os.homedir(), env: NodeJS.ProcessEnv = process.env): string {
  if (env.LCM_CODEX_HOOKS !== undefined && env.LCM_CODEX_HOOKS !== '') return env.LCM_CODEX_HOOKS;
  return path.join(homeDir, '.codex', 'hooks.json');
}

function isMarked(entry: unknown): boolean {
  return entry !== null
    && typeof entry === 'object'
    && typeof (entry as HookEntry).command === 'string'
    && (entry as HookEntry).command.includes(LCM_HOOK_MARKER);
}

function stripMarked(list: unknown): HookGroup[] {
  if (!Array.isArray(list)) return [];
  const out: HookGroup[] = [];
  for (const g of list) {
    if (g === null || typeof g !== 'object' || !Array.isArray((g as HookGroup).hooks)) continue;
    const kept = (g as HookGroup).hooks.filter((h) => !isMarked(h));
    if (kept.length > 0) out.push({ ...(g as HookGroup), hooks: kept });
  }
  return out;
}

function alreadyWired(list: unknown, command: string, matcher: string | undefined): boolean {
  if (!Array.isArray(list)) return false;
  let hits = 0;
  let exact = false;
  for (const g of list) {
    if (g === null || typeof g !== 'object' || !Array.isArray((g as HookGroup).hooks)) continue;
    for (const h of (g as HookGroup).hooks) {
      if (!isMarked(h)) continue;
      hits += 1;
      if (h.command === command && (g as HookGroup).matcher === matcher) exact = true;
    }
  }
  return hits === 1 && exact;
}

export function wireCodexHooks(hooksFile: string, sessionStartCmd: string, stopCmd: string): { readonly changed: boolean } {
  let doc: Record<string, unknown> = {};
  if (fs.existsSync(hooksFile)) {
    doc = JSON.parse(fs.readFileSync(hooksFile, 'utf8')) as Record<string, unknown>;
  }
  const hooks = (doc.hooks !== null && typeof doc.hooks === 'object' && !Array.isArray(doc.hooks))
    ? { ...(doc.hooks as Record<string, unknown>) }
    : {};

  if (
    alreadyWired(hooks.SessionStart, sessionStartCmd, CODEX_SESSION_START_MATCHER)
    && alreadyWired(hooks.Stop, stopCmd, undefined)
  ) {
    return { changed: false };
  }

  hooks.SessionStart = [
    ...stripMarked(hooks.SessionStart),
    { matcher: CODEX_SESSION_START_MATCHER, hooks: [{ type: 'command', command: sessionStartCmd }] },
  ];
  hooks.Stop = [
    ...stripMarked(hooks.Stop),
    { hooks: [{ type: 'command', command: stopCmd }] },
  ];
  writeFileAtomic(hooksFile, `${JSON.stringify({ ...doc, hooks }, null, 2)}\n`, { mode: 0o600 });
  return { changed: true };
}

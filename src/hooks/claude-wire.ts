import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { writeFileAtomic } from '../kernel/atomic-file.js';
import { LCM_HOOK_MARKER } from './hook-bodies.js';

interface HookEntry {
  readonly type: 'command';
  readonly command: string;
}

interface HookGroup {
  readonly matcher?: string;
  readonly hooks: readonly HookEntry[];
  readonly [k: string]: unknown;
}

export function claudeSettingsPath(homeDir: string = os.homedir(), env: NodeJS.ProcessEnv = process.env): string {
  if (env.LCM_CLAUDE_SETTINGS !== undefined && env.LCM_CLAUDE_SETTINGS !== '') return env.LCM_CLAUDE_SETTINGS;
  return path.join(homeDir, '.claude', 'settings.json');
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

function hasExact(list: unknown, command: string, matcher: string | undefined): boolean {
  if (!Array.isArray(list)) return false;
  let hits = 0;
  let matched = false;
  for (const g of list) {
    if (g === null || typeof g !== 'object' || !Array.isArray((g as HookGroup).hooks)) continue;
    for (const h of (g as HookGroup).hooks) {
      if (!isMarked(h)) continue;
      hits += 1;
      if (h.command === command && (g as HookGroup).matcher === matcher) matched = true;
    }
  }
  return hits === 1 && matched;
}

/**
 * `~/.claude/settings.json` へ SessionStart / Stop のみを追記する（PostToolUse "brain/" は設置しない）。
 * 他ツールのフックを壊さず、同一設定なら 1 バイトも書き換えない。
 */
export function wireClaudeHooks(settingsFile: string, sessionStartCmd: string, stopCmd: string): { readonly changed: boolean } {
  let doc: Record<string, unknown> = {};
  if (fs.existsSync(settingsFile)) {
    doc = JSON.parse(fs.readFileSync(settingsFile, 'utf8')) as Record<string, unknown>;
  }
  const hooks = (doc.hooks !== null && typeof doc.hooks === 'object' && !Array.isArray(doc.hooks))
    ? { ...(doc.hooks as Record<string, unknown>) }
    : {};

  const ssAlready = hasExact(hooks.SessionStart, sessionStartCmd, 'startup|resume');
  const stopAlready = hasExact(hooks.Stop, stopCmd, undefined);
  if (ssAlready && stopAlready) return { changed: false };

  hooks.SessionStart = [
    ...stripMarked(hooks.SessionStart),
    { matcher: 'startup|resume', hooks: [{ type: 'command', command: sessionStartCmd }] },
  ];
  hooks.Stop = [
    ...stripMarked(hooks.Stop),
    { hooks: [{ type: 'command', command: stopCmd }] },
  ];
  writeFileAtomic(settingsFile, `${JSON.stringify({ ...doc, hooks }, null, 2)}\n`, { mode: 0o600 });
  return { changed: true };
}

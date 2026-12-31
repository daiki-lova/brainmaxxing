/**
 * マルチクライアント薄層フック生成（lcm_project_v8 の絶対パス焼込み・enrollment gate・exit 0 原則を継承）。
 * `.claude/hooks/inject-brain.sh` と `.claude/hooks/auto-index-brain.sh` を完全置換する。
 */

export const LCM_HOOK_MARKER = 'lcm-vault-managed';

export interface HookBodyVars {
  readonly nodePath: string;
  readonly cliJs: string;
  readonly home: string;
}

function preamble(v: HookBodyVars, event: string): string {
  return [
    '#!/usr/bin/env bash',
    `# ${LCM_HOOK_MARKER}`,
    'set -u',
    `NODE=${JSON.stringify(v.nodePath)}`,
    `CLI=${JSON.stringify(v.cliJs)}`,
    `LCM_HOME=${JSON.stringify(v.home)}`,
    'export LCM_HOME',
    'LOG="$LCM_HOME/log/hook-$(date +%Y-%m-%d).jsonl"',
    'mkdir -p "$LCM_HOME/log" 2>/dev/null || true',
    `lcm_log() { printf '{"ts":"%s","event":"%s","ok":%s,"reason":"%s"}\\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${event}" "$1" "$2" >> "$LOG" 2>/dev/null || true; }`,
  ].join('\n');
}

/** `roots.ts` の `resolveIdentity` と 1 対 1 で対応する shell 実装（worktree を本体へ畳む）。 */
export function enrollmentGateBody(): string {
  return [
    'LCM_IDENT="$REPO"',
    'LCM_COMMON="$(git -C "$REPO" rev-parse --git-common-dir 2>/dev/null || printf %s "")"',
    'if [ -n "$LCM_COMMON" ] && [ "$LCM_COMMON" != ".git" ]; then',
    '  case "$LCM_COMMON" in /*) ;; *) LCM_COMMON="$REPO/$LCM_COMMON" ;; esac',
    '  if [ "$(basename "$LCM_COMMON")" = ".git" ]; then',
    '    LCM_GITDIR="$(git -C "$REPO" rev-parse --git-dir 2>/dev/null || printf %s "")"',
    '    case "$LCM_GITDIR" in /*) ;; *) LCM_GITDIR="$REPO/$LCM_GITDIR" ;; esac',
    '    if [ -n "$LCM_GITDIR" ] && [ "$LCM_GITDIR" != "$LCM_COMMON" ]; then',
    '      case "$LCM_GITDIR" in "$LCM_COMMON"/worktrees/*)',
    '        LCM_BACK="$(cat "$LCM_GITDIR/gitdir" 2>/dev/null || printf %s "")"',
    '        if [ -n "$LCM_BACK" ] && [ "$(dirname "$LCM_BACK")" = "$REPO" ]; then',
    '          LCM_MAIN="$(git -C "$(dirname "$LCM_COMMON")" rev-parse --show-toplevel 2>/dev/null || printf %s "")"',
    '          if [ -n "$LCM_MAIN" ]; then LCM_IDENT="$LCM_MAIN"; fi',
    '        fi',
    '      ;; esac',
    '    fi',
    '  fi',
    'fi',
    'PROJECT_ID="$(printf %s "$LCM_IDENT" | shasum -a 256 2>/dev/null | cut -c1-12)"',
  ].join('\n');
}

export function buildSessionStartHook(v: HookBodyVars, client: 'claude' | 'codex'): string {
  return [
    preamble(v, `session_start_${client}`),
    'INPUT="$(cat 2>/dev/null || printf %s "")"',
    'CWD="$("$NODE" -e \'try{const d=JSON.parse(process.argv[1]||"{}");process.stdout.write(String(d.cwd||""))}catch{}\' "$INPUT" 2>/dev/null || printf %s "")"',
    'if [ -z "$CWD" ]; then CWD="$PWD"; fi',
    'REPO="$(git -C "$CWD" rev-parse --show-toplevel 2>/dev/null || printf %s "$CWD")"',
    enrollmentGateBody(),
    'if [ ! -d "$LCM_HOME/vaults/$PROJECT_ID" ]; then lcm_log false not_enrolled; exit 0; fi',
    `OUT="$("$NODE" "$CLI" context --repo "$REPO" --client ${client} 2>>"$LOG" || true)"`,
    'if [ -n "$OUT" ]; then',
    '  "$NODE" -e \'process.stdout.write(JSON.stringify({hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:process.argv[1]}}))\' "$OUT" 2>/dev/null || true',
    '  lcm_log true delivered',
    'else',
    '  lcm_log true empty',
    'fi',
    'exit 0',
    '',
  ].join('\n');
}

export function buildStopHook(v: HookBodyVars, client: 'claude' | 'codex'): string {
  return [
    preamble(v, `stop_${client}`),
    'INPUT="$(cat 2>/dev/null || printf %s "")"',
    'ACTIVE="$("$NODE" -e \'try{const d=JSON.parse(process.argv[1]||"{}");process.stdout.write(d.stop_hook_active?"1":"0")}catch{process.stdout.write("0")}\' "$INPUT" 2>/dev/null || printf %s "0")"',
    'if [ "$ACTIVE" = "1" ]; then lcm_log true stop_hook_active_skip; exit 0; fi',
    'lcm_log true stop_observed',
    'exit 0',
    '',
  ].join('\n');
}

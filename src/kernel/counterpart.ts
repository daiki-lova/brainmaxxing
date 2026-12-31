import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { cleanGitEnv } from './roots.js';

/**
 * MY-CONTEXT 案内行（lcm_project_v8/apps/capture/src/counterpart.ts の安全契約をそのまま継承）。
 *
 * - MY-CONTEXT のファイルは 1 バイトも開かない（`clients/`・`employee/` 直下の名前一覧と lstat のみ）
 * - MY-CONTEXT の実パスは案内に含めない
 * - 許可リスト（ASCII 64 文字）＋確定済み対応表＋許可済みリポジトリ持ち主（`allowedOwners`）の完全一致のみ
 */

export const COUNTERPART_TABLE_VERSION = 1;
export const COUNTERPART_TABLE_FILE = 'counterparts.json';
export const MY_CONTEXT_DIR_NAME = 'MY-CONTEXT';
export const MAX_TABLE_BYTES = 256 * 1024;
export const MAX_ROOT_CHARS = 512;
export const MAX_ALLOWED_OWNERS = 16;
export const MAX_ORIGIN_URL_CHARS = 512;
export const GIT_ORIGIN_TIMEOUT_MS = 2000;

export type DestinationKind = 'clients' | 'employee';

const DESTINATION_RE = /^(clients|employee)\/([A-Za-z0-9][A-Za-z0-9._-]{0,63})$/;
const PROJECT_ID_RE = /^[0-9a-f]{12}$/;
const OWNER_ENTRY_RE = /^[a-z0-9][a-z0-9.-]{0,252}\/[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const HOST_RE = /^[a-z0-9][a-z0-9.-]{0,252}$/;
const OWNER_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const REPO_NAME_RE = /^[A-Za-z0-9._-]{1,100}$/;

export type DestinationCheck =
  | { readonly ok: true; readonly kind: DestinationKind; readonly name: string }
  | { readonly ok: false; readonly reason: 'not_string' | 'not_allowed' };

export function checkDestination(value: unknown): DestinationCheck {
  if (typeof value !== 'string') return { ok: false, reason: 'not_string' };
  const m = DESTINATION_RE.exec(value);
  if (m === null) return { ok: false, reason: 'not_allowed' };
  return { ok: true, kind: m[1] === 'clients' ? 'clients' : 'employee', name: m[2]! };
}

export function defaultMyContextRoot(homeDir: string = os.homedir()): string {
  return path.join(homeDir, 'Development', 'active', MY_CONTEXT_DIR_NAME);
}

export interface RepoOwner {
  readonly host: string;
  readonly owner: string;
  readonly entry: string;
}

export function parseOriginOwner(url: unknown): RepoOwner | null {
  if (typeof url !== 'string' || url.length === 0 || url.length > MAX_ORIGIN_URL_CHARS) return null;
  if (!/^[\x21-\x7e]+$/.test(url)) return null;
  const m = /^https:\/\/([^/@:?#]+)\/([^/]+)\/([^/]+)$/.exec(url)
    ?? /^git@([^/@:?#]+):([^/:]+)\/([^/]+)$/.exec(url)
    ?? /^ssh:\/\/git@([^/@:?#]+)\/([^/]+)\/([^/]+)$/.exec(url);
  if (m === null) return null;
  const host = m[1]!.toLowerCase();
  const owner = m[2]!;
  const repo = m[3]!.endsWith('.git') ? m[3]!.slice(0, -4) : m[3]!;
  if (!HOST_RE.test(host) || !OWNER_NAME_RE.test(owner) || !REPO_NAME_RE.test(repo) || repo === '.' || repo === '..') {
    return null;
  }
  const entry = `${host}/${owner}`;
  return OWNER_ENTRY_RE.test(entry) ? { host, owner, entry } : null;
}

export type OriginReader = (repoRoot: string) => readonly string[] | null;

export function gitOriginUrls(repoRoot: string): readonly string[] | null {
  try {
    const out = execFileSync(
      'git',
      ['-C', repoRoot, 'config', '--get-regexp', '^remote\\.origin\\.(?:url|pushurl)$'],
      { env: cleanGitEnv(), timeout: GIT_ORIGIN_TIMEOUT_MS, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
    );
    return out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== '')
      .map((line) => line.replace(/^remote\.origin\.(?:url|pushurl)\s+/, ''));
  } catch (err) {
    if (typeof err === 'object' && err !== null && 'status' in err && (err as { status?: number }).status === 1) {
      return [];
    }
    return null;
  }
}

export interface CounterpartRow {
  readonly projectId: string;
  readonly destination: string;
  readonly confirmedAt: number;
}

export interface CounterpartTable {
  readonly version: 1;
  readonly myContextRoot: string;
  readonly allowedOwners: readonly string[];
  readonly rows: readonly CounterpartRow[];
}

export type TableRead =
  | { readonly state: 'absent' }
  | { readonly state: 'broken'; readonly reason: string }
  | { readonly state: 'ok'; readonly table: CounterpartTable };

function lstatOrNull(p: string): fs.Stats | null {
  try {
    return fs.lstatSync(p);
  } catch {
    return null;
  }
}

export function readCounterpartTable(home: string, defaultRoot: string = defaultMyContextRoot()): TableRead {
  const file = path.join(home, COUNTERPART_TABLE_FILE);
  const st = lstatOrNull(file);
  if (st === null) return { state: 'absent' };
  if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_TABLE_BYTES) {
    return { state: 'broken', reason: 'invalid_table_file' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return { state: 'broken', reason: 'invalid_json' };
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return { state: 'broken', reason: 'not_object' };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== COUNTERPART_TABLE_VERSION) return { state: 'broken', reason: 'bad_version' };
  if (typeof obj.myContextRoot !== 'string' || obj.myContextRoot !== defaultRoot || obj.myContextRoot.length > MAX_ROOT_CHARS) {
    return { state: 'broken', reason: 'my_context_root_mismatch' };
  }
  if (!Array.isArray(obj.allowedOwners) || obj.allowedOwners.length > MAX_ALLOWED_OWNERS) {
    return { state: 'broken', reason: 'bad_allowed_owners' };
  }
  const allowedOwners: string[] = [];
  for (const item of obj.allowedOwners) {
    if (typeof item !== 'string' || !OWNER_ENTRY_RE.test(item)) {
      return { state: 'broken', reason: 'bad_owner_entry' };
    }
    allowedOwners.push(item);
  }
  if (!Array.isArray(obj.rows)) return { state: 'broken', reason: 'bad_rows' };
  const rows: CounterpartRow[] = [];
  for (const r of obj.rows) {
    if (typeof r !== 'object' || r === null) return { state: 'broken', reason: 'bad_row' };
    const row = r as Record<string, unknown>;
    if (typeof row.projectId !== 'string' || !PROJECT_ID_RE.test(row.projectId)) {
      return { state: 'broken', reason: 'bad_project_id' };
    }
    if (!checkDestination(row.destination).ok) return { state: 'broken', reason: 'bad_destination' };
    if (typeof row.confirmedAt !== 'number' || !Number.isFinite(row.confirmedAt)) {
      return { state: 'broken', reason: 'bad_confirmed_at' };
    }
    rows.push({
      projectId: row.projectId,
      destination: row.destination as string,
      confirmedAt: row.confirmedAt,
    });
  }
  return {
    state: 'ok',
    table: { version: 1, myContextRoot: obj.myContextRoot, allowedOwners, rows },
  };
}

function destinationExistsExact(myContextRoot: string, destination: string): boolean {
  const shape = checkDestination(destination);
  if (!shape.ok) return false;
  const rootSt = lstatOrNull(myContextRoot);
  if (rootSt === null || rootSt.isSymbolicLink() || !rootSt.isDirectory()) return false;
  const agentsSt = lstatOrNull(path.join(myContextRoot, 'AGENTS.md'));
  if (agentsSt === null || agentsSt.isSymbolicLink() || !agentsSt.isFile()) return false;
  const kindDir = path.join(myContextRoot, shape.kind);
  const kindSt = lstatOrNull(kindDir);
  if (kindSt === null || kindSt.isSymbolicLink() || !kindSt.isDirectory()) return false;
  let names: string[];
  try {
    names = fs.readdirSync(kindDir);
  } catch {
    return false;
  }
  if (!names.includes(shape.name)) return false;
  const targetSt = lstatOrNull(path.join(kindDir, shape.name));
  return targetSt !== null && !targetSt.isSymbolicLink() && targetSt.isDirectory();
}

export function buildCounterpartLine(destination: string): string | null {
  if (!checkDestination(destination).ok) return null;
  return `相手の判断: この案件の相手の記録は MY-CONTEXT の ${destination} にある（自動では読んでいない）。`
    + '相手に関わる判断が要るときだけ、MY-CONTEXT の AGENTS.md の手順で取り出す。';
}

export type CounterpartOutcome =
  | 'no_table'
  | 'no_row'
  | 'added'
  | 'table_broken'
  | 'destination_missing'
  | 'owner_list_empty'
  | 'owner_unknown'
  | 'owner_not_allowed'
  | 'error';

export interface CounterpartLineResult {
  readonly line: string | null;
  readonly outcome: CounterpartOutcome;
}

export function counterpartLineFor(
  home: string,
  projectId: string,
  defaultRoot: string = defaultMyContextRoot(),
  projectRoot: string | null = null,
  readOrigin: OriginReader = gitOriginUrls,
): CounterpartLineResult {
  try {
    const read = readCounterpartTable(home, defaultRoot);
    if (read.state === 'absent') return { line: null, outcome: 'no_table' };
    if (read.state === 'broken') return { line: null, outcome: 'table_broken' };
    const row = read.table.rows.find((r) => r.projectId === projectId) ?? null;
    if (row === null) return { line: null, outcome: 'no_row' };
    if (read.table.allowedOwners.length === 0) return { line: null, outcome: 'owner_list_empty' };
    if (!destinationExistsExact(read.table.myContextRoot, row.destination)) {
      return { line: null, outcome: 'destination_missing' };
    }
    if (projectRoot === null) return { line: null, outcome: 'owner_unknown' };
    const urls = readOrigin(projectRoot);
    if (urls === null || urls.length === 0) return { line: null, outcome: 'owner_unknown' };
    const allowedSet = new Set(read.table.allowedOwners.map((o) => o.toLowerCase()));
    for (const u of urls) {
      const parsed = parseOriginOwner(u);
      if (parsed === null) return { line: null, outcome: 'owner_unknown' };
      if (!allowedSet.has(parsed.entry.toLowerCase())) {
        return { line: null, outcome: 'owner_not_allowed' };
      }
    }
    const line = buildCounterpartLine(row.destination);
    return line === null ? { line: null, outcome: 'error' } : { line, outcome: 'added' };
  } catch {
    return { line: null, outcome: 'error' };
  }
}

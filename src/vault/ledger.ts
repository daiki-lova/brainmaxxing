import fs from 'node:fs';
import path from 'node:path';

/**
 * 追記専用台帳（AGENTS §7）。
 * - `ledger/audit.jsonl`: 内容非保持（本文や秘密を絶対に書かない）の監査・Receipt・UX 分母ログ
 * - `ledger/derived_links.jsonl`: `sourceId -> derivedId` の有向辺（`purge --apply` 推移伝播用）
 */

export type AuditEventType =
  | 'vault_init'
  | 'note_write'
  | 'note_archive'
  | 'read_receipt'
  | 'decision_set'
  | 'decision_replace'
  | 'decision_check'
  | 'handoff_write'
  | 'purge_tombstone'
  | 'context_opportunity'
  | 'context_delivered'
  | 'context_degraded';

export interface AuditEntry {
  readonly ts: string;
  readonly event: AuditEventType;
  readonly id?: string;
  readonly slug?: string;
  readonly decisionKey?: string;
  readonly revId?: string;
  readonly replaces?: string;
  readonly client?: string;
  readonly outcome?: string;
  readonly reason?: string;
  readonly propagatedFrom?: readonly string[];
}

export interface DerivedLinkEntry {
  readonly ts: string;
  readonly sourceId: string;
  readonly derivedId: string;
  readonly relation: 'derived_from' | 'supersedes' | 'distilled_principle';
}

function ledgerDir(vaultDir: string): string {
  const dir = path.join(vaultDir, 'ledger');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function appendJsonLine(filePath: string, obj: object): void {
  fs.appendFileSync(filePath, `${JSON.stringify(obj)}\n`, { encoding: 'utf8', mode: 0o600 });
}

export function appendAudit(vaultDir: string, entry: Omit<AuditEntry, 'ts'> & { readonly ts?: string }): void {
  const record: AuditEntry = {
    ts: entry.ts ?? new Date().toISOString(),
    ...entry,
  };
  appendJsonLine(path.join(ledgerDir(vaultDir), 'audit.jsonl'), record);
}

export function readAuditEntries(vaultDir: string): readonly AuditEntry[] {
  const filePath = path.join(vaultDir, 'ledger', 'audit.jsonl');
  if (!fs.existsSync(filePath)) return [];
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/).filter((l) => l.trim() !== '');
  const out: AuditEntry[] = [];
  for (const line of lines) {
    try {
      out.push(JSON.parse(line) as AuditEntry);
    } catch {
      // 壊れた末尾行は無視せず audit 破損として doctor が検知する
    }
  }
  return out;
}

export function appendDerivedLinks(
  vaultDir: string,
  derivedId: string,
  sourceIds: readonly string[],
  relation: DerivedLinkEntry['relation'] = 'derived_from',
): void {
  if (sourceIds.length === 0) return;
  const filePath = path.join(ledgerDir(vaultDir), 'derived_links.jsonl');
  const ts = new Date().toISOString();
  for (const sourceId of sourceIds) {
    const entry: DerivedLinkEntry = { ts, sourceId, derivedId, relation };
    appendJsonLine(filePath, entry);
  }
}

export function readDerivedLinks(vaultDir: string): readonly DerivedLinkEntry[] {
  const filePath = path.join(vaultDir, 'ledger', 'derived_links.jsonl');
  if (!fs.existsSync(filePath)) return [];
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/).filter((l) => l.trim() !== '');
  const out: DerivedLinkEntry[] = [];
  for (const line of lines) {
    try {
      out.push(JSON.parse(line) as DerivedLinkEntry);
    } catch {
      // skip malformed line
    }
  }
  return out;
}

/**
 * `rootIds` から到達可能な全派生 ID を推移閉包（BFS）で収集する（A → B → C を漏れなく拾う）。
 */
export function computeTransitiveDerivedIds(
  vaultDir: string,
  rootIds: readonly string[],
): ReadonlySet<string> {
  const links = readDerivedLinks(vaultDir);
  const adj = new Map<string, string[]>();
  for (const link of links) {
    const list = adj.get(link.sourceId) ?? [];
    list.push(link.derivedId);
    adj.set(link.sourceId, list);
  }
  const visited = new Set<string>(rootIds);
  const queue = [...rootIds];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    for (const next of adj.get(cur) ?? []) {
      if (!visited.has(next)) {
        visited.add(next);
        queue.push(next);
      }
    }
  }
  return visited;
}

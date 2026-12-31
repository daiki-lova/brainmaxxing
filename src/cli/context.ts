import { counterpartLineFor, defaultMyContextRoot, type OriginReader } from '../kernel/counterpart.js';
import type { ScopeCallerContext } from '../kernel/scope-policy.js';
import { StoreSealedError, type KeySource } from '../kernel/store-crypto.js';
import { listActiveDecisions } from '../vault/decision.js';
import { readHandoffWithDrift } from '../vault/handoff.js';
import { buildBoundedIndexLines, collectIndexEntries } from '../vault/index-builder.js';
import { appendAudit } from '../vault/ledger.js';
import { readVaultMeta } from '../vault/lock.js';
import { listAllowedSlugs } from '../vault/notes.js';

/**
 * `SessionStart` 起動注入ビルダー（Hybrid Push + Bounded Pull）。
 *
 * 1. `context_opportunity` を必ず追記（AGENTS §3: UX 分母を隠さない）
 * 2. Tier 1 (Push): `hot/handoff.md` + `recheckRequired` 警告 + 対象一致/`pin: startup` 現行決定要約
 * 3. Tier 2 (Pull Map): 予算上限つき裸の `[[slug]]` 索引（実ファイルパスは一切出力しない）
 * 4. Plane 1: 確定済み MY-CONTEXT 案内行（条件不成立時は 1 バイトも出さない）
 * 5. 異常・鍵ロック時は `context_degraded` を記録し、silent degradation（空出力・exit 0）へ倒す
 */

export const DEFAULT_MAX_PINNED_DECISIONS = 6;
export const DEFAULT_MAX_INDEX_LINKS = 40;

export interface BuildContextInput {
  readonly homeRoot: string;
  readonly vaultDir: string;
  readonly projectId: string;
  readonly projectRoot: string | null;
  readonly client: string;
  readonly caller: ScopeCallerContext;
  readonly maxPinnedDecisions?: number;
  readonly maxIndexLinks?: number;
  readonly nowMs?: number;
  readonly keySource?: KeySource;
  readonly myContextDefaultRoot?: string;
  readonly originReader?: OriginReader;
}

export interface BuildContextResult {
  readonly text: string;
  readonly degraded: boolean;
  readonly degradeReason: string | null;
  readonly recheckRequired: boolean;
  readonly counterpartAdded: boolean;
}

function firstSummaryLine(body: string): string {
  for (const raw of body.split(/\r?\n/)) {
    const t = raw.trim();
    if (t === '' || t.startsWith('#')) continue;
    return t.length > 160 ? `${t.slice(0, 157)}...` : t;
  }
  return '';
}

export function buildSessionContext(input: BuildContextInput): BuildContextResult {
  const meta = readVaultMeta(input.vaultDir);
  if (meta === null) {
    return { text: '', degraded: false, degradeReason: null, recheckRequired: false, counterpartAdded: false };
  }

  appendAudit(input.vaultDir, {
    event: 'context_opportunity',
    client: input.client,
  });

  try {
    const nowMs = input.nowMs ?? Date.now();
    const handoffRes = readHandoffWithDrift({
      vaultDir: input.vaultDir,
      projectId: input.projectId,
      caller: input.caller,
      nowMs,
      ...(input.keySource !== undefined ? { keySource: input.keySource } : {}),
    });

    const activeDecisions = listActiveDecisions({
      vaultDir: input.vaultDir,
      projectId: input.projectId,
      caller: input.caller,
      nowMs,
      ...(input.keySource !== undefined ? { keySource: input.keySource } : {}),
    });

    const maxPinned = input.maxPinnedDecisions ?? DEFAULT_MAX_PINNED_DECISIONS;
    const pinnedDecisions = activeDecisions
      .filter((d) => {
        if (d.meta.pin === 'startup') return true;
        if (input.caller.task !== null && d.meta.applicability.task === input.caller.task) return true;
        if (input.caller.target !== null && d.meta.applicability.target === input.caller.target) return true;
        return activeDecisions.length <= maxPinned;
      })
      .slice(0, maxPinned);

    const allowedSlugs = listAllowedSlugs({
      vaultDir: input.vaultDir,
      projectId: input.projectId,
      caller: input.caller,
      nowMs,
      ...(input.keySource !== undefined ? { keySource: input.keySource } : {}),
    });
    const allEntries = collectIndexEntries(input.vaultDir, meta.securityTier);
    const bounded = buildBoundedIndexLines(allEntries, allowedSlugs, input.maxIndexLinks ?? DEFAULT_MAX_INDEX_LINKS);

    const cp = counterpartLineFor(
      input.homeRoot,
      input.projectId,
      input.myContextDefaultRoot ?? defaultMyContextRoot(),
      input.projectRoot,
      input.originReader,
    );

    const lines: string[] = [
      `[LCM Vault — project:${input.projectId} | tier:${meta.securityTier}]`,
    ];

    if (handoffRes.handoff !== null) {
      const h = handoffRes.handoff;
      lines.push('', `## 1. 前回の続き (${h.meta.updated_at}, from:${h.meta.client})`);
      lines.push(h.body);
      if (handoffRes.recheckRequired) {
        for (const d of handoffRes.driftedDecisions) {
          lines.push(
            `- ⚠️ 再確認必要 (recheckRequired): \`${d.key}\` が ${d.observedRevId} → ${d.currentRevId ?? 'none'} (${d.currentStatus}) に変更済み (\`lcm decision check --key ${d.key}\`)`,
          );
        }
      }
    }

    if (pinnedDecisions.length > 0) {
      lines.push('', '## 2. 有効な決定（現行版 — 外部操作前は `lcm decision check --key <k> --expect-id <rev>`）');
      for (const d of pinnedDecisions) {
        const sum = firstSummaryLine(d.body);
        lines.push(`- \`decisions/${d.meta.decision_key}\` [${d.meta.rev_id}, ${d.meta.status}]: ${sum}`);
      }
    }

    if (bounded.lines.length > 0) {
      lines.push('', '## 3. Vault Index（関連トピックだけ `lcm vault read <slug>` で読む）');
      lines.push(...bounded.lines);
      if (bounded.omitted > 0) {
        lines.push(`- (+${bounded.omitted} 件は省略。全体一覧は \`lcm vault list\`)`);
      }
    }

    if (cp.line !== null) {
      lines.push('', '## 4. 相手別の判断', cp.line);
    }

    appendAudit(input.vaultDir, {
      event: 'context_delivered',
      client: input.client,
      outcome: handoffRes.recheckRequired ? 'recheck_required' : 'ok',
    });

    return {
      text: `${lines.join('\n')}\n`,
      degraded: false,
      degradeReason: null,
      recheckRequired: handoffRes.recheckRequired,
      counterpartAdded: cp.line !== null,
    };
  } catch (err) {
    const reason = err instanceof StoreSealedError ? `sealed_${err.reason}` : 'context_error';
    appendAudit(input.vaultDir, {
      event: 'context_degraded',
      client: input.client,
      reason,
    });
    return {
      text: '',
      degraded: true,
      degradeReason: reason,
      recheckRequired: false,
      counterpartAdded: false,
    };
  }
}

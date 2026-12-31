import type { KeySource } from '../kernel/store-crypto.js';
import { rebuildVaultIndex } from './index-builder.js';
import { appendAudit, computeTransitiveDerivedIds } from './ledger.js';
import { bumpCasVersion, readVaultMeta, withVaultLock } from './lock.js';
import {
  OPAQUE_ID_RE,
  parseRawFrontmatter,
  serializeNoteMarkdown,
} from './schema.js';
import { listVaultRelMdFiles, readVaultText, shredVaultFile, writeVaultText } from './store.js';

/**
 * 選択的パージ（AGENTS §7: 鍵消去・内容完全除去と `derived_links` 全伝播）。
 * - 既定は読み取り専用の `planPurge`（dry-run）
 * - `applyPurge` は推移閉包（A → B → C）の全ファイルを物理消去（Tier B は DEK 封筒ごと破棄）し、
 *   生き残るノートの `derived_from` 参照も除去し、`index.md` を再生成して内容なし tombstone を追記する。
 */

const SCAN_DIRS = ['codebase', 'principles', 'plans', 'decisions', 'hot', 'archive/decisions', 'archive/notes'] as const;

export interface PurgeTargetFile {
  readonly id: string;
  readonly relPath: string;
  readonly reason: 'direct' | 'derived';
}

export interface PurgePlan {
  readonly directIds: readonly string[];
  readonly derivedIds: readonly string[];
  readonly files: readonly PurgeTargetFile[];
}

function scanAllVaultNotes(
  vaultDir: string,
  projectId: string,
  tier: 'plain_v1' | 'sealed_v1',
  keySource?: KeySource,
): { readonly id: string; readonly relPath: string; readonly meta: Record<string, unknown>; readonly body: string }[] {
  const cryptoOpts = {
    securityTier: tier,
    projectId,
    ...(keySource !== undefined ? { keySource } : {}),
  };
  const out: { readonly id: string; readonly relPath: string; readonly meta: Record<string, unknown>; readonly body: string }[] = [];
  for (const dir of SCAN_DIRS) {
    for (const rel of listVaultRelMdFiles(vaultDir, dir, tier)) {
      const raw = readVaultText(vaultDir, rel, cryptoOpts);
      if (raw === null) continue;
      try {
        const parsed = parseRawFrontmatter(raw);
        const id = typeof parsed.meta.id === 'string' ? parsed.meta.id : '';
        if (id !== '') out.push({ id, relPath: rel, meta: parsed.meta, body: parsed.body });
      } catch {
        // non-frontmatter file like plans/index.md
      }
    }
  }
  return out;
}

export function planPurge(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly targetIds: readonly string[];
  readonly keySource?: KeySource;
}): PurgePlan {
  const validTargets = opts.targetIds.filter((id) => OPAQUE_ID_RE.test(id));
  const meta = readVaultMeta(opts.vaultDir);
  if (meta === null || validTargets.length === 0) {
    return { directIds: validTargets, derivedIds: [], files: [] };
  }

  const allNotes = scanAllVaultNotes(opts.vaultDir, opts.projectId, meta.securityTier, opts.keySource);
  // 1) ledger/derived_links.jsonl の推移閉包
  const closure = new Set<string>(computeTransitiveDerivedIds(opts.vaultDir, validTargets));
  // 2) 各ノートの frontmatter.derived_from からも推移閉包を補完（台帳との二重防御）
  let grew = true;
  while (grew) {
    grew = false;
    for (const note of allNotes) {
      if (closure.has(note.id)) continue;
      const df = Array.isArray(note.meta.derived_from) ? note.meta.derived_from : [];
      if (df.some((src) => typeof src === 'string' && closure.has(src))) {
        closure.add(note.id);
        grew = true;
      }
    }
  }

  const directSet = new Set(validTargets);
  const derivedIds = [...closure].filter((id) => !directSet.has(id)).sort();
  const files: PurgeTargetFile[] = [];
  for (const note of allNotes) {
    if (!closure.has(note.id)) continue;
    files.push({
      id: note.id,
      relPath: note.relPath,
      reason: directSet.has(note.id) ? 'direct' : 'derived',
    });
  }
  return { directIds: [...directSet].sort(), derivedIds, files };
}

export interface PurgeApplyResult {
  readonly purgedCount: number;
  readonly directIds: readonly string[];
  readonly derivedIds: readonly string[];
  readonly removedFiles: readonly string[];
}

export function applyPurge(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly targetIds: readonly string[];
  readonly keySource?: KeySource;
}): PurgeApplyResult {
  return withVaultLock(opts.vaultDir, () => {
    const meta = readVaultMeta(opts.vaultDir);
    if (meta === null) {
      return { purgedCount: 0, directIds: [], derivedIds: [], removedFiles: [] };
    }
    const plan = planPurge(opts);
    const purgedSet = new Set<string>([...plan.directIds, ...plan.derivedIds]);
    const removedFiles: string[] = [];

    for (const f of plan.files) {
      if (shredVaultFile(opts.vaultDir, f.relPath, meta.securityTier)) {
        removedFiles.push(f.relPath);
      }
    }

    // 生き残るノートに purged ID の参照が残っていれば取り除く
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: opts.projectId,
      ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
    };
    const survivors = scanAllVaultNotes(opts.vaultDir, opts.projectId, meta.securityTier, opts.keySource);
    for (const note of survivors) {
      const refs = Array.isArray(note.meta.refs) ? (note.meta.refs as unknown[]) : [];
      const cleanedRefs = refs.filter((r) => !(typeof r === 'string' && r.startsWith('note:') && purgedSet.has(r.slice(5))));
      if (cleanedRefs.length !== refs.length) {
        const updatedMeta = { ...note.meta, refs: cleanedRefs };
        writeVaultText(opts.vaultDir, note.relPath, serializeNoteMarkdown(updatedMeta, note.body), cryptoOpts);
      }
    }

    if (removedFiles.length > 0) {
      bumpCasVersion(opts.vaultDir, meta.casVersion);
      rebuildVaultIndex(opts.vaultDir, meta.securityTier);
      for (const id of purgedSet) {
        appendAudit(opts.vaultDir, {
          event: 'purge_tombstone',
          id,
          ...(plan.derivedIds.includes(id) ? { propagatedFrom: plan.directIds } : {}),
        });
      }
    }

    return {
      purgedCount: removedFiles.length,
      directIds: plan.directIds,
      derivedIds: plan.derivedIds,
      removedFiles,
    };
  });
}

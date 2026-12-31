import fs from 'node:fs';
import path from 'node:path';
import { writeFileAtomic } from '../kernel/atomic-file.js';
import { validateSlug } from '../kernel/memory-write-gate.js';
import type { SecurityTier } from './schema.js';
import { listVaultRelMdFiles } from './store.js';

/**
 * Node.js 製 `index.md` 生成器（`.claude/hooks/auto-index-brain.sh` を完全置換）。
 *
 * 原型の 5 つの欠陥を構造で解消:
 *  1. `! -name "index.md"` が `plans/index.md` まで消していたバグ → ルート `index.md` のみ除外し `plans/index` を保持
 *  2. macOS BSD `sed 's/./\U&/'` の `## Ucodebase` バグ → 純 JS の見出し変換
 *  3. サブディレクトリ 0 件で `grep '/'` が `pipefail` 終了するバグ → 純 JS 配列処理
 *  4. `sed` デリミタ衝突 → 文字列操作不使用
 *  5. 任意ファイル名の注入（A1） → 全エントリに `validateSlug` を強制
 */

const PUBLIC_SECTIONS = ['decisions', 'principles', 'codebase', 'plans'] as const;

function capitalizeSection(section: string): string {
  if (section === '') return 'Other';
  return section.charAt(0).toUpperCase() + section.slice(1);
}

export interface IndexEntry {
  readonly slug: string;
  readonly section: string;
  readonly mtimeMs: number;
}

export function collectIndexEntries(vaultDir: string, tier: SecurityTier): IndexEntry[] {
  const entries: IndexEntry[] = [];
  const ext = tier === 'sealed_v1' ? '.md.sealed' : '.md';

  for (const section of PUBLIC_SECTIONS) {
    const relFiles = listVaultRelMdFiles(vaultDir, section, tier);
    for (const rel of relFiles) {
      const slug = rel.slice(0, -'.md'.length);
      if (!validateSlug(slug).ok) continue;
      let mtimeMs = 0;
      try {
        mtimeMs = fs.lstatSync(path.join(vaultDir, tier === 'sealed_v1' ? `${rel}.sealed` : rel)).mtimeMs;
      } catch {
        mtimeMs = 0;
      }
      entries.push({ slug, section, mtimeMs });
    }
  }

  // トップレベルの単体 .md（index.md / meta.json を除く）
  if (fs.existsSync(vaultDir)) {
    for (const ent of fs.readdirSync(vaultDir, { withFileTypes: true })) {
      if (!ent.isFile() || ent.isSymbolicLink()) continue;
      if (!ent.name.endsWith(ext)) continue;
      const base = ent.name.slice(0, -ext.length);
      if (base === 'index' || !validateSlug(base).ok) continue;
      let mtimeMs = 0;
      try {
        mtimeMs = fs.lstatSync(path.join(vaultDir, ent.name)).mtimeMs;
      } catch {
        mtimeMs = 0;
      }
      entries.push({ slug: base, section: 'other', mtimeMs });
    }
  }

  return entries.sort((a, b) => a.slug.localeCompare(b.slug));
}

export function renderIndexMarkdown(entries: readonly IndexEntry[]): string {
  const lines: string[] = ['# Brain'];
  const grouped = new Map<string, IndexEntry[]>();
  for (const e of entries) {
    const list = grouped.get(e.section) ?? [];
    list.push(e);
    grouped.set(e.section, list);
  }
  const orderedSections = [
    ...PUBLIC_SECTIONS.filter((s) => grouped.has(s)),
    ...[...grouped.keys()].filter((s) => !(PUBLIC_SECTIONS as readonly string[]).includes(s)).sort(),
  ];
  for (const section of orderedSections) {
    const items = grouped.get(section)!;
    lines.push('', `## ${capitalizeSection(section)}`);
    for (const item of items) {
      lines.push(`- [[${item.slug}]]`);
    }
  }
  lines.push('');
  return `${lines.join('\n')}`;
}

export function rebuildVaultIndex(vaultDir: string, tier: SecurityTier): { readonly markdown: string; readonly count: number } {
  const entries = collectIndexEntries(vaultDir, tier);
  const markdown = renderIndexMarkdown(entries);
  writeFileAtomic(path.join(vaultDir, 'index.md'), markdown, { mode: 0o600 });
  return { markdown, count: entries.length };
}

/**
 * 起動注入向けの予算制御付き索引（guard-the-context-window）。
 * `allowedSlugs` は Scope exact-match 事前フィルタ通過済みの slug 集合のみを渡す。
 */
export function buildBoundedIndexLines(
  entries: readonly IndexEntry[],
  allowedSlugs: ReadonlySet<string>,
  maxLinks: number,
): { readonly lines: readonly string[]; readonly omitted: number } {
  const filtered = entries.filter((e) => allowedSlugs.has(e.slug));
  if (filtered.length <= maxLinks) {
    return {
      lines: filtered.map((e) => `- [[${e.slug}]]`),
      omitted: 0,
    };
  }
  // 優先順: decisions → plans → principles → 直近更新の codebase
  const priority = (section: string): number => {
    if (section === 'decisions') return 0;
    if (section === 'plans') return 1;
    if (section === 'principles') return 2;
    return 3;
  };
  const ranked = [...filtered].sort((a, b) => {
    const pDiff = priority(a.section) - priority(b.section);
    if (pDiff !== 0) return pDiff;
    return b.mtimeMs - a.mtimeMs;
  });
  const selected = ranked.slice(0, maxLinks).sort((a, b) => a.slug.localeCompare(b.slug));
  return {
    lines: selected.map((e) => `- [[${e.slug}]]`),
    omitted: filtered.length - selected.length,
  };
}

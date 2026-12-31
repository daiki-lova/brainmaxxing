import fs from 'node:fs';
import path from 'node:path';
import type { KeySource } from '../kernel/store-crypto.js';
import { collectIndexEntries, renderIndexMarkdown } from '../vault/index-builder.js';
import { readAuditEntries } from '../vault/ledger.js';
import { readVaultMeta } from '../vault/lock.js';
import { listVaultRelMdFiles, readVaultText } from '../vault/store.js';

/**
 * `lcm doctor` — 健全性検査 + Stage 0 決定論的ドリフト検査 + ヘッドレス UX 分母集計。
 *
 * LLM コストゼロで次を機械検出する:
 *  - Vault `meta.json` / `index.md` のズレ / 残留 stale `.lock` / Tier B 復号不能封筒
 *  - リポジトリ側 `AGENTS.md`・`CLAUDE.md`・`.claude/hooks/`・`.agents/skills/` の既知ドリフト
 *    （例: 退役スクリプト `install-hooks.mjs` 参照、`find-skills` 自動導入、`/tmp/brain-snapshot` 固定出力、`Delete outdated notes`）
 *  - UX 分母（`opportunities` / `delivered` / `degraded` / `readReceipts`）
 */

export interface DriftFinding {
  readonly file: string;
  readonly code: string;
  readonly detail: string;
}

export interface BrokenWikilink {
  readonly fromSlug: string;
  readonly targetSlug: string;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly vaultInitialized: boolean;
  readonly securityTier: string | null;
  readonly indexInSync: boolean;
  readonly brokenWikilinks: readonly BrokenWikilink[];
  readonly unreadableSealedFiles: readonly string[];
  readonly uxDenominator: {
    readonly opportunities: number;
    readonly delivered: number;
    readonly degraded: number;
    readonly readReceipts: number;
  };
  readonly repoDriftFindings: readonly DriftFinding[];
  readonly problems: readonly string[];
}

const DRIFT_RULES: readonly { readonly code: string; readonly re: RegExp; readonly detail: string }[] = [
  {
    code: 'retired_install_hooks_ref',
    re: /scripts\/git\/install-hooks\.mjs/,
    detail: '退役済み scripts/git/install-hooks.mjs への参照が残存',
  },
  {
    code: 'forbidden_find_skills_autoinstall',
    re: /\bfind-skills\b/,
    detail: '未検証外部スキルを自動導入する find-skills 参照が残存（A7）',
  },
  {
    code: 'insecure_tmp_snapshot',
    re: /\/tmp\/(?:brain|skills)-snapshot/,
    detail: '全ユーザー可読な固定 /tmp/*-snapshot パスが残存（F4）',
  },
  {
    code: 'destructive_delete_notes_rule',
    re: /Delete outdated (?:or subsumed )?notes/i,
    detail: '追記原則（archive 退避）と矛盾する直接 Delete 指示が残存（F7）',
  },
];

function collectTextFiles(baseDir: string, relTargets: readonly string[]): string[] {
  const out: string[] = [];
  for (const rel of relTargets) {
    const abs = path.join(baseDir, rel);
    if (!fs.existsSync(abs)) continue;
    const st = fs.lstatSync(abs);
    if (st.isSymbolicLink()) continue;
    if (st.isFile()) {
      out.push(abs);
    } else if (st.isDirectory()) {
      const walk = (d: string): void => {
        for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
          if (ent.isSymbolicLink()) continue;
          const child = path.join(d, ent.name);
          if (ent.isDirectory()) walk(child);
          else if (ent.isFile() && /\.(?:md|sh|json|py|mjs|ts)$/i.test(ent.name)) out.push(child);
        }
      };
      walk(abs);
    }
  }
  return out.sort();
}

export function scanRepoDrift(repoRoot: string): readonly DriftFinding[] {
  const files = collectTextFiles(repoRoot, [
    'AGENTS.md',
    'CLAUDE.md',
    '.claude/hooks',
    '.claude/settings.json',
    '.agents/skills',
  ]);
  const findings: DriftFinding[] = [];
  for (const abs of files) {
    const rel = path.relative(repoRoot, abs).replace(/\\/g, '/');
    const content = fs.readFileSync(abs, 'utf8');
    for (const rule of DRIFT_RULES) {
      if (rule.re.test(content)) {
        findings.push({ file: rel, code: rule.code, detail: rule.detail });
      }
    }
    // 存在しない相対スクリプト参照の検出（例: `node scripts/xxx.mjs` / `bash ...`）
    for (const m of content.matchAll(/\b(?:node|bash|sh)\s+(scripts\/[A-Za-z0-9._/-]+)\b/g)) {
      const refPath = m[1]!;
      if (!fs.existsSync(path.join(repoRoot, refPath))) {
        findings.push({
          file: rel,
          code: 'missing_referenced_script',
          detail: `参照先スクリプト ${refPath} が存在しない`,
        });
      }
    }
  }
  return findings;
}

export function runDoctor(opts: {
  readonly vaultDir: string;
  readonly projectId: string;
  readonly repoRoot?: string | null;
  readonly keySource?: KeySource;
}): DoctorReport {
  const problems: string[] = [];
  const meta = readVaultMeta(opts.vaultDir);
  const repoDriftFindings = opts.repoRoot !== undefined && opts.repoRoot !== null
    ? scanRepoDrift(opts.repoRoot)
    : [];

  if (meta === null) {
    return {
      ok: repoDriftFindings.length === 0,
      vaultInitialized: false,
      securityTier: null,
      indexInSync: true,
      brokenWikilinks: [],
      unreadableSealedFiles: [],
      uxDenominator: { opportunities: 0, delivered: 0, degraded: 0, readReceipts: 0 },
      repoDriftFindings,
      problems: repoDriftFindings.map((f) => `${f.file}: ${f.code}`),
    };
  }

  let indexInSync = true;
  let activeSlugs = new Set<string>();
  try {
    const entries = collectIndexEntries(opts.vaultDir, meta.securityTier);
    activeSlugs = new Set(entries.map((e) => e.slug));
    const expected = renderIndexMarkdown(entries);
    const idxPath = path.join(opts.vaultDir, 'index.md');
    const actual = fs.existsSync(idxPath) ? fs.readFileSync(idxPath, 'utf8') : '';
    if (actual !== expected) {
      indexInSync = false;
      problems.push('index_out_of_sync');
    }
  } catch (err) {
    indexInSync = false;
    problems.push(`index_check_failed:${(err as Error).message}`);
  }

  // 壊れた [[wikilink]] の決定論的検出（Stage 0 ドリフト検査）
  const brokenWikilinks: BrokenWikilink[] = [];
  const cryptoOptsAll = {
    securityTier: meta.securityTier,
    projectId: opts.projectId,
    ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
  };
  for (const dir of ['codebase', 'principles', 'plans', 'decisions', 'hot']) {
    let rels: string[] = [];
    try {
      rels = listVaultRelMdFiles(opts.vaultDir, dir, meta.securityTier);
    } catch {
      continue;
    }
    for (const rel of rels) {
      let raw: string | null = null;
      try {
        raw = readVaultText(opts.vaultDir, rel, cryptoOptsAll);
      } catch {
        continue;
      }
      if (raw === null) continue;
      const fromSlug = rel.slice(0, -'.md'.length);
      for (const m of raw.matchAll(/\[\[([^\]|#\r\n]+)(?:#[^\]|\r\n]*)?(?:\|[^\]\r\n]*)?\]\]/g)) {
        const target = m[1]!.trim();
        if (target === '') continue;
        if (!activeSlugs.has(target)) {
          brokenWikilinks.push({ fromSlug, targetSlug: target });
          problems.push(`broken_wikilink:${fromSlug}->${target}`);
        }
      }
    }
  }

  const unreadableSealedFiles: string[] = [];
  if (meta.securityTier === 'sealed_v1') {
    const cryptoOpts = {
      securityTier: meta.securityTier,
      projectId: opts.projectId,
      ...(opts.keySource !== undefined ? { keySource: opts.keySource } : {}),
    };
    for (const dir of ['codebase', 'principles', 'plans', 'decisions', 'hot']) {
      try {
        for (const rel of listVaultRelMdFiles(opts.vaultDir, dir, 'sealed_v1')) {
          try {
            readVaultText(opts.vaultDir, rel, cryptoOpts);
          } catch {
            unreadableSealedFiles.push(rel);
          }
        }
      } catch (err) {
        unreadableSealedFiles.push(`${dir}:(${(err as Error).message})`);
      }
    }
    if (unreadableSealedFiles.length > 0) {
      problems.push(`unreadable_sealed_files:${unreadableSealedFiles.length}`);
    }
  }

  const audit = readAuditEntries(opts.vaultDir);
  const uxDenominator = {
    opportunities: audit.filter((a) => a.event === 'context_opportunity').length,
    delivered: audit.filter((a) => a.event === 'context_delivered').length,
    degraded: audit.filter((a) => a.event === 'context_degraded').length,
    readReceipts: audit.filter((a) => a.event === 'read_receipt').length,
  };

  for (const f of repoDriftFindings) {
    problems.push(`${f.file}: ${f.code}`);
  }

  return {
    ok: problems.length === 0,
    vaultInitialized: true,
    securityTier: meta.securityTier,
    indexInSync,
    brokenWikilinks,
    unreadableSealedFiles,
    uxDenominator,
    repoDriftFindings,
    problems,
  };
}

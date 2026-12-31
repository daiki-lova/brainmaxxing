import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { maskSecrets, redactHomePaths } from '../kernel/mask.js';
import { resolveIdentitySync } from '../kernel/roots.js';

/**
 * 統合 `/ruminate` 会話抽出器（原型 `extract-conversations.py` を完全置換）。
 *
 * 原型からの改善（PR #1 + LCM 固有要件）:
 *  1. `--batches < 1` 拒否（ZeroDivisionError 解消）
 *  2. 再帰探索（`glob.glob` メタ文字バグ解消＋Codex の日付階層 `YYYY/MM/DD/rollout-*.jsonl` 対応）
 *  3. 厳密 UTF-8・`.jsonl` 末尾除去
 *  4. 注入ブロック全種除外（`<system-reminder>`, `<hook_prompt>`, `# AGENTS.md instructions`, `[LCM Vault`, `Brain vault index`）→ 自己採掘ループ防止
 *  5. モデル投入前のローカル `maskSecrets` + `redactHomePaths`
 *  6. `expectedProjectId` による repo 隔離（他案件の会話を絶対に混ぜない）
 *  7. Destination Firewall: 相手・口調・私的立場・メール返信に関わる発話を `myContextCandidates` へ自動分離（LCM Vault 書込を遮断）
 *  8. 出力は `0700` 一時ディレクトリ・`0600` ファイル＋`cleanup()` 提供
 */

const RE_INJECTED_BLOCK =
  /^\s*(?:<system-reminder\b|<hook_prompt\b|<[a-z_][a-z0-9_-]*(?:\s|>)|# AGENTS\.md instructions|\[LCM Vault|Brain vault index|相手の判断:\s*この案件の相手の記録は\s*MY-CONTEXT)/i;

const RE_MY_CONTEXT_BOUNDARY =
  /(?:MY-CONTEXT|clients\/|employee\/|取引先(?:宛|向け|への?)|敬語|口調|トーン|私的(?:な|判断)|メール(?:返信|文面|の書き方)|上司(?:に|への?報告)|先方(?:へ|に|の)|相手(?:別|向け|先)|返信(?:文|案|は|の)|[一-龥]{1,6}(?:館長|社長|部長|課長|担当|様|さん)(?:宛|向け|への?|には?|へは|から|と|の|は|が)|(?:丁寧|柔らか|砕け|かしこまっ)(?:な|い|た)(?:文面|言い回し|口調|トーン|表現|返信))/u;

export interface ExtractedMessage {
  readonly role: 'user' | 'assistant';
  readonly text: string;
  readonly secretsMasked: number;
  readonly myContextCandidate: boolean;
}

export interface ExtractConversationsOptions {
  readonly sourceDirs: readonly string[];
  readonly batches?: number;
  readonly minSizeBytes?: number;
  readonly fromDate?: string | null;
  readonly toDate?: string | null;
  readonly expectedProjectId?: string | null;
  readonly resolveCwdToProjectId?: (cwd: string) => string | null;
  readonly homeDir?: string;
}

export interface ExtractConversationsResult {
  readonly outputDir: string;
  readonly filesScanned: number;
  readonly filesExtracted: number;
  readonly filesSkippedByScope: number;
  readonly totalSecretsMasked: number;
  readonly myContextCandidateCount: number;
  readonly batchManifests: readonly string[];
  readonly extractedFiles: readonly string[];
  readonly myContextReportFile: string;
  readonly cleanup: () => void;
}

function collectJsonlFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const out: string[] = [];
  const walk = (cur: string): void => {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      if (ent.isSymbolicLink()) continue;
      const abs = path.join(cur, ent.name);
      if (ent.isDirectory()) walk(abs);
      else if (ent.isFile() && ent.name.endsWith('.jsonl')) out.push(abs);
    }
  };
  walk(dir);
  return out;
}

function stripInjectedInline(text: string): string {
  return text
    .replace(/<system-reminder\b[^>]*>[\s\S]*?(?:<\/system-reminder>|$)/gi, '')
    .replace(/<hook_prompt\b[^>]*>[\s\S]*?(?:<\/hook_prompt>|$)/gi, '')
    .replace(/\[LCM Vault\b[^\n]*(?:\n(?:##\s+[1-4]\.[^\n]*|- [^\n]*|\s*))*$/gim, '')
    .replace(/^# AGENTS\.md instructions[\s\S]*$/gim, '')
    .replace(/^Brain vault index[\s\S]*$/gim, '')
    .trim();
}

export function extractMessagesFromJsonl(
  rawLines: readonly string[],
  opts: {
    readonly expectedProjectId?: string | null;
    readonly resolveCwdToProjectId?: (cwd: string) => string | null;
    readonly homeDir?: string;
  } = {},
): {
  readonly matchedScope: boolean;
  readonly messages: readonly ExtractedMessage[];
  readonly secretsMasked: number;
} {
  let detectedCwd: string | null = null;
  let codexMetaSeen = false;
  let codexExcludedByRole = false;
  const rawMsgs: { readonly role: 'user' | 'assistant'; readonly text: string }[] = [];

  for (const line of rawLines) {
    const trimmed = line.trim();
    if (trimmed === '') continue;
    let d: Record<string, unknown>;
    try {
      d = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }

    // 1) Codex rollout 形式（1 行目のみの session_meta で subagent / exec を除外）
    if (d.type === 'session_meta' && d.payload !== null && typeof d.payload === 'object') {
      if (codexMetaSeen) continue;
      codexMetaSeen = true;
      const p = d.payload as Record<string, unknown>;
      if (typeof p.cwd === 'string') detectedCwd = p.cwd;
      const threadSource = typeof p.thread_source === 'string' ? p.thread_source : null;
      const nonInteractive = p.originator === 'codex_exec' || p.source === 'exec';
      if ((threadSource !== null && threadSource !== 'user') || nonInteractive) {
        codexExcludedByRole = true;
      }
      continue;
    }
    if (d.type === 'response_item' && d.payload !== null && typeof d.payload === 'object') {
      const p = d.payload as Record<string, unknown>;
      if (p.type === 'message' && (p.role === 'user' || p.role === 'assistant') && Array.isArray(p.content)) {
        for (const block of p.content) {
          if (block === null || typeof block !== 'object') continue;
          const b = block as Record<string, unknown>;
          if ((b.type === 'input_text' || b.type === 'output_text' || b.type === 'text') && typeof b.text === 'string') {
            rawMsgs.push({ role: p.role, text: b.text });
          }
        }
      }
      continue;
    }

    // 2) Claude Code JSONL 形式
    if (detectedCwd === null && typeof d.cwd === 'string') detectedCwd = d.cwd;
    const msgType = typeof d.type === 'string' ? d.type : '';
    if ((msgType !== 'user' && msgType !== 'assistant') || d.isMeta === true) continue;
    const msg = d.message;
    if (msg === null || typeof msg !== 'object') continue;
    const content = (msg as Record<string, unknown>).content;
    if (typeof content === 'string') {
      rawMsgs.push({ role: msgType, text: content });
    } else if (Array.isArray(content)) {
      for (const c of content) {
        if (c !== null && typeof c === 'object' && (c as Record<string, unknown>).type === 'text') {
          const t = (c as Record<string, unknown>).text;
          if (typeof t === 'string') rawMsgs.push({ role: msgType, text: t });
        }
      }
    }
  }

  if (codexExcludedByRole) {
    return { matchedScope: false, messages: [], secretsMasked: 0 };
  }

  // Scope 隔離チェック: expectedProjectId がある場合、--git-common-dir 統合済みの projectId で照合する
  if (opts.expectedProjectId !== undefined && opts.expectedProjectId !== null) {
    if (detectedCwd === null) return { matchedScope: false, messages: [], secretsMasked: 0 };
    const resolver = opts.resolveCwdToProjectId ?? ((c: string) => resolveIdentitySync(c).projectId);
    const actualId = resolver(detectedCwd);
    if (actualId !== opts.expectedProjectId) {
      return { matchedScope: false, messages: [], secretsMasked: 0 };
    }
  }

  const messages: ExtractedMessage[] = [];
  let totalMasked = 0;
  for (const m of rawMsgs) {
    if (RE_INJECTED_BLOCK.test(m.text)) continue;
    const cleaned = stripInjectedInline(m.text);
    if (cleaned.length <= 10) continue;
    if (RE_INJECTED_BLOCK.test(cleaned)) continue;
    const limit = m.role === 'user' ? 3000 : 800;
    const clipped = cleaned.slice(0, limit);
    const maskRes = maskSecrets(clipped);
    totalMasked += maskRes.hits.length;
    const safeText = redactHomePaths(maskRes.masked, opts.homeDir ?? os.homedir());
    const myContextCandidate = RE_MY_CONTEXT_BOUNDARY.test(safeText);
    messages.push({
      role: m.role,
      text: safeText,
      secretsMasked: maskRes.hits.length,
      myContextCandidate,
    });
  }

  return { matchedScope: true, messages, secretsMasked: totalMasked };
}

export function extractConversations(opts: ExtractConversationsOptions): ExtractConversationsResult {
  const batches = opts.batches ?? 5;
  if (!Number.isInteger(batches) || batches < 1) {
    throw new RangeError('--batches must be an integer >= 1');
  }
  const minSize = opts.minSizeBytes ?? 50;
  const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lcm-ruminate-'));
  fs.chmodSync(outputDir, 0o700);
  const cleanup = (): void => {
    try {
      fs.rmSync(outputDir, { recursive: true, force: true });
    } catch {
      // noop
    }
  };

  const fromMs = opts.fromDate !== undefined && opts.fromDate !== null ? Date.parse(`${opts.fromDate}T00:00:00Z`) : null;
  const toMs = opts.toDate !== undefined && opts.toDate !== null ? Date.parse(`${opts.toDate}T23:59:59.999Z`) : null;

  const candidates: string[] = [];
  for (const dir of opts.sourceDirs) {
    for (const f of collectJsonlFiles(dir)) {
      const st = fs.lstatSync(f);
      if (st.size < minSize) continue;
      if (fromMs !== null && st.mtimeMs < fromMs) continue;
      if (toMs !== null && st.mtimeMs > toMs) continue;
      candidates.push(f);
    }
  }
  candidates.sort((a, b) => fs.lstatSync(b).mtimeMs - fs.lstatSync(a).mtimeMs);

  const extractedFiles: string[] = [];
  const myContextLines: string[] = ['# MY-CONTEXT 検討候補（未保存・LCM Vault へは書込禁止）', ''];
  let filesSkippedByScope = 0;
  let totalSecretsMasked = 0;
  let myContextCandidateCount = 0;

  for (let i = 0; i < candidates.length; i += 1) {
    const fpath = candidates[i]!;
    const rawLines = fs.readFileSync(fpath, 'utf8').split(/\r?\n/);
    const res = extractMessagesFromJsonl(rawLines, {
      ...(opts.expectedProjectId !== undefined ? { expectedProjectId: opts.expectedProjectId } : {}),
      ...(opts.resolveCwdToProjectId !== undefined ? { resolveCwdToProjectId: opts.resolveCwdToProjectId } : {}),
      ...(opts.homeDir !== undefined ? { homeDir: opts.homeDir } : {}),
    });
    if (!res.matchedScope) {
      filesSkippedByScope += 1;
      continue;
    }
    totalSecretsMasked += res.secretsMasked;
    const codingLines: string[] = [];
    for (const m of res.messages) {
      const tag = m.role === 'user' ? '[USER]' : '[ASSISTANT]';
      if (m.myContextCandidate) {
        myContextCandidateCount += 1;
        myContextLines.push(`- (${path.basename(fpath)}) ${tag}: ${m.text.replace(/\r?\n/g, ' ').slice(0, 240)}`);
      } else {
        codingLines.push(`${tag}: ${m.text}`);
      }
    }
    if (codingLines.length === 0) continue;
    const stem = path.basename(fpath).slice(0, -'.jsonl'.length).replace(/[^A-Za-z0-9._-]/g, '_');
    const outFile = path.join(outputDir, `${String(i).padStart(3, '0')}_${stem}.txt`);
    fs.writeFileSync(outFile, `${codingLines.join('\n\n')}\n`, { encoding: 'utf8', mode: 0o600 });
    extractedFiles.push(outFile);
  }

  const myContextReportFile = path.join(outputDir, 'my-context-candidates.md');
  fs.writeFileSync(myContextReportFile, `${myContextLines.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });

  const batchDir = path.join(outputDir, 'batches');
  fs.mkdirSync(batchDir, { recursive: true, mode: 0o700 });
  const batchManifests: string[] = [];
  const batchSize = Math.max(1, Math.ceil(extractedFiles.length / batches));
  for (let b = 0; b < batches; b += 1) {
    const slice = extractedFiles.slice(b * batchSize, (b + 1) * batchSize);
    if (slice.length === 0) continue;
    const mf = path.join(batchDir, `batch_${b}.txt`);
    fs.writeFileSync(mf, `${slice.join('\n')}\n`, { encoding: 'utf8', mode: 0o600 });
    batchManifests.push(mf);
  }

  return {
    outputDir,
    filesScanned: candidates.length,
    filesExtracted: extractedFiles.length,
    filesSkippedByScope,
    totalSecretsMasked,
    myContextCandidateCount,
    batchManifests,
    extractedFiles,
    myContextReportFile,
    cleanup,
  };
}

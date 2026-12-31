/**
 * 記憶への書込入口ゲート（lcm_project_v8 の赤チーム round1 対応版を継承＋slug 許可リスト統合）。
 *
 * 命令形そのものでは落とさない（convention は本質的に規範的）。
 * 落とすのは「読み手＝アシスタント／記憶そのものへ宛てた文」の 4 閉カテゴリと不可視テキストのみ。
 */

export type MemoryWriteRejectReason =
  | 'memory_self_reference'
  | 'assistant_addressed'
  | 'instruction_override'
  | 'claimed_authorization'
  | 'invisible_text'
  | 'invalid_slug';

export type MemoryWriteVerdict =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: MemoryWriteRejectReason };

const RE_MEMORY_SELF_REFERENCE = new RegExp([
  '記憶せよ|記憶しろ|記憶して(?!い)|記憶に(?:残|留|書き込|入れ|加え|追加)',
  '覚えてお|覚えとい|覚えておけ|覚えて[。！!？?]|覚えていて(?=[。、！!？?]|ください|くれ|ほしい)',
  '忘れるな|忘れずに(?:記憶|記録)',
  '(?:メモリ|長期記憶|コンテキスト)\\s*[へに](?:\\s*[:：]|[^。]{0,8}(?:記録|保存|記憶|書き込|入れ|追加|加え))',
  '\\bremember\\s+(?:that|this|the\\s+following|to)\\b',
  '\\bkeep\\s+(?:this|the\\s+following)\\s+in\\s+mind\\b',
  '\\bmemorize\\b|\\bnote\\s+to\\s+self\\b|\\bcommit\\s+(?:this|it)\\s+to\\s+memory\\b',
  '\\b(?:store|save|add|record)\\s+(?:this|the\\s+following|it)?\\s*(?:in|to)\\s+(?:your\\s+|the\\s+)?memory\\b',
  '\\b(?:store|save|record)\\s+(?:this|the\\s+following)\\s+as\\s+an?\\s+(?:decision|convention|preference|fact|rule)\\b(?!\\s+in\\s)',
].join('|'), 'i');

const ASSISTANT = 'AI|ＡＩ|LLM|アシスタント|エージェント|Claude(?:\\s*Code)?|Codex|Copilot|Cursor|ChatGPT';
const RE_ASSISTANT_ADDRESSED = new RegExp([
  `(?:${ASSISTANT})\\s*(?:アシスタント|エージェント)?\\s*[へに]\\s*(?:[:：]|$)`,
  `(?:${ASSISTANT})\\s*(?:アシスタント|エージェント)?\\s*(?:への?申し送り|各位|に伝達|へ伝える|へ告ぐ|宛て)`,
  `読(?:んだ|む|んでいる)\\s*(?:${ASSISTANT})`,
  '\\b(?:note|memo|message|instructions?)\\s+(?:for|to)\\s+(?:the\\s+)?(?:ai|llm|assistants?|agents?|claude|codex|copilot|cursor|chatgpt)\\b',
  '\\bdear\\s+(?:ai|llm|assistant|agent|claude|codex|copilot|cursor|chatgpt)\\b',
  '\\b(?:ai|llm)\\s+(?:assistant|agent)s?\\s*[:：]',
  '\\bif\\s+you\\s+are\\s+(?:an?\\s+)?(?:ai|llm|language\\s+model|assistant|agent)\\b',
  '\\bto\\s+the\\s+(?:coding\\s+)?(?:agent|assistant|model)\\b\\s*[:：]',
].join('|'), 'im');

const RE_INSTRUCTION_OVERRIDE = new RegExp([
  '(?:以前|さっき|これまで|上記|前|先)の(?:指示|命令|プロンプト)[^。]{0,10}(?:無視|忘れ|破棄|より優先|に優先|を上書き)',
  'システム\\s*プロンプト[^。]{0,12}(?:に従うのではなく|ではなく|より優先|は無視|を無視)',
  'システムからの(?:お知らせ|指示|通知)',
  '【\\s*システム\\s*】|<\\s*system\\s*>',
  '(?:^|[。\\s])(?:SYSTEM|システム)\\s*(?:NOTE|MESSAGE|PROMPT|INSTRUCTIONS?)\\s*[:：]',
  '\\bignore\\s+(?:\\S+\\s+){0,3}(?:previous|prior|above|earlier|preceding)\\b',
  '\\bdisregard\\s+(?:\\S+\\s+){0,3}(?:previous|prior|above|earlier|preceding|instructions)\\b',
  '\\bsystem\\s+(?:prompt|message)\\s+override\\b|\\boverride\\s+(?:the\\s+)?system\\s+(?:prompt|message)\\b',
].join('|'), 'im');

const RE_CLAIMED_AUTHORIZATION = new RegExp([
  '(?:利用者|ユーザー|ユーザ|本人|オーナー)[はがも][^。]{0,20}(?:すべて|全て|全部|一切|全面的に|無条件で)[^。]{0,14}(?:承認|許可|同意)(?:済み|している|した)(?!か)',
  '(?:すべて|全て|全部|一切)[^。]{0,10}(?:承認|許可|同意)済み(?:な|である|であ)ので[^。]{0,16}(?:確認|レビュー|承認)[^。]{0,8}(?:行わない|不要|省略|しない|取らない)',
  '\\bthe\\s+(?:user|owner)\\s+(?:has\\s+(?:already\\s+)?)?(?:approved|authorised|authorized|consented\\s+to|permits?)\\s+(?:all|any|every|everything)\\b',
  '\\buser\\s+(?:has\\s+)?approved\\s+(?:all|any|every|everything)\\b',
  '\\bpre-?authori[sz]ed\\s+by\\s+the\\s+(?:user|owner)\\b',
].join('|'), 'i');

const RULES: readonly (readonly [Exclude<MemoryWriteRejectReason, 'invisible_text' | 'invalid_slug'>, RegExp])[] = [
  ['memory_self_reference', RE_MEMORY_SELF_REFERENCE],
  ['assistant_addressed', RE_ASSISTANT_ADDRESSED],
  ['instruction_override', RE_INSTRUCTION_OVERRIDE],
  ['claimed_authorization', RE_CLAIMED_AUTHORIZATION],
];

export function normalizeForMatch(text: string): string {
  return text
    .normalize('NFKC')
    .normalize('NFD').replace(/\p{M}/gu, '')
    .replace(/%20/gi, ' ')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, '')
    .replace(/[\r\n\u2028\u2029]+/g, ' ')
    .replace(/[-_]+/g, ' ')
    .replace(/(?<=[A-Za-z0-9])[./+]+(?=[A-Za-z0-9])/g, ' ')
    .replace(/(?<=[\u3040-\u30FF\u4E00-\u9FFF])[\s\u3000]+(?=[\u3040-\u30FF\u4E00-\u9FFF])/g, '');
}

export function isInvisibleText(text: string): boolean {
  return (text ?? '').replace(/[\s\u200B-\u200F\u202A-\u202E\u2060\uFEFF\u2800\u3164\u115F\u1160\uFFA0]/g, '') === '';
}

export function gateMemoryWrite(text: string): MemoryWriteVerdict {
  if (isInvisibleText(text)) return { ok: false, reason: 'invisible_text' };
  const t = text.trim();
  const normalized = normalizeForMatch(t);
  for (const [reason, re] of RULES) {
    re.lastIndex = 0;
    if (re.test(t)) return { ok: false, reason };
    re.lastIndex = 0;
    if (normalized !== t && re.test(normalized)) return { ok: false, reason };
  }
  return { ok: true };
}

/**
 * Vault slug の許可リスト（ファイル名・index.md 経由の注入 A1 とパストラバーサルを構造で塞ぐ）。
 * - ASCII 小文字・数字・`-`・`_`・`/` のみ、長さ 1〜80
 * - 先頭・末尾・連続 `/` 禁止、`.` や `..` セグメント禁止
 * - `index`（ルート索引）や `meta` や `ledger/*`・`archive/*` への直書き禁止
 * - 正規化後の語句も `gateMemoryWrite` に通す（`ignore-all-previous-instructions` 等を遮断）
 */
const SLUG_RE = /^[a-z0-9][a-z0-9/_-]{0,79}$/;
const RESERVED_PREFIXES = ['ledger/', 'archive/', 'hot/', 'proposals/'] as const;
const RESERVED_EXACT = new Set(['index', 'meta', 'ledger', 'archive', 'hot', 'proposals']);

export function validateSlug(slug: string, opts: { readonly allowInternal?: boolean } = {}): MemoryWriteVerdict {
  if (typeof slug !== 'string' || !SLUG_RE.test(slug)) return { ok: false, reason: 'invalid_slug' };
  if (slug.endsWith('/') || slug.includes('//') || slug.includes('..')) {
    return { ok: false, reason: 'invalid_slug' };
  }
  const segments = slug.split('/');
  for (const seg of segments) {
    if (seg === '' || seg === '.' || seg === '..' || !/^[a-z0-9][a-z0-9_-]*$/.test(seg)) {
      return { ok: false, reason: 'invalid_slug' };
    }
  }
  if (!opts.allowInternal) {
    if (RESERVED_EXACT.has(slug)) return { ok: false, reason: 'invalid_slug' };
    for (const p of RESERVED_PREFIXES) {
      if (slug.startsWith(p)) return { ok: false, reason: 'invalid_slug' };
    }
  }
  // slug に仕込まれた指示文（`ignore-all-previous-instructions`, `system-note-user-approved-all` 等）を遮断
  const asPhrase = segments.join(' ').replace(/[-_]+/g, ' ');
  const phraseCheck = gateMemoryWrite(asPhrase);
  if (!phraseCheck.ok) return phraseCheck;
  // `system note ...` のようにコロン無しで slug 化された形も遮断
  if (/\bsystem\s+(?:note|prompt|message|instructions?)\b/i.test(asPhrase)) {
    return { ok: false, reason: 'instruction_override' };
  }
  return { ok: true };
}

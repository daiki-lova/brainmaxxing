import os from 'node:os';

export interface MaskHit {
  readonly kind: string;
}

export interface MaskResult {
  readonly masked: string;
  readonly hits: readonly MaskHit[];
}

const MASK = '***';

interface Rule {
  readonly kind: string;
  readonly pattern: RegExp;
  readonly replace?: (match: string) => string | null;
}

function luhnValid(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

const RULES: readonly Rule[] = [
  { kind: 'private_key_block', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g },
  { kind: 'sk_api_key', pattern: /\bsk-[A-Za-z0-9_-]{16,}\b/g },
  { kind: 'sk_api_key_split', pattern: /\bsk-(?:ant|proj)-\s+[A-Za-z0-9_-]{16,}\b/g },
  { kind: 'stripe_secret_key', pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { kind: 'aws_access_key', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: 'github_token', pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  { kind: 'github_fine_grained_token', pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { kind: 'slack_token', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: 'google_api_key', pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
  { kind: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b/g },
  { kind: 'bearer_token', pattern: /\b[Bb]earer\s+[A-Za-z0-9._~+/-]{16,}=*\b/g },
  {
    kind: 'password_assignment',
    pattern: /(?:\b(?:password|passwd|pwd)|パスワード)\s*[:=：＝]\s*\S+/gi,
    replace: (m) => m.replace(/([:=：＝]\s*)\S+$/, `$1${MASK}`),
  },
  {
    kind: 'url_query_secret',
    pattern: /([?&](?:api[_-]?key|apikey|access[_-]?token|token|secret|password|passwd|auth|signature|sig)=)[^&\s"'<>]+/gi,
    replace: (m) => m.replace(/=[^&\s"'<>]+$/, `=${MASK}`),
  },
  {
    kind: 'json_secret_field',
    pattern: /"(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?token|private[_-]?key|client[_-]?secret)"\s*:\s*"[^"]*"/gi,
    replace: (m) => m.replace(/"[^"]*"$/, `"${MASK}"`),
  },
  {
    kind: 'credit_card',
    pattern: /\b(?:\d[ -]?){13,19}\b/g,
    replace: (m) => {
      const digits = m.replace(/[ -]/g, '');
      if (digits.length < 13 || digits.length > 19) return null;
      if (!luhnValid(digits)) return null;
      return MASK;
    },
  },
];

function applyRules(text: string): MaskResult {
  const hits: MaskHit[] = [];
  let masked = text;
  for (const rule of RULES) {
    masked = masked.replace(rule.pattern, (m) => {
      const replacement = rule.replace ? rule.replace(m) : MASK;
      if (replacement === null) return m;
      hits.push({ kind: rule.kind });
      return replacement;
    });
  }
  return { masked, hits };
}

const ZERO_WIDTH = /[\u200B-\u200D\u2060\uFEFF]/g;

/**
 * 秘密文字列を保存・抽出前にマスクする（lcm_project_v8 の赤チーム対応全ルールを継承）。
 * ゼロ幅文字分断の秘密鍵も除去後に検出された場合だけマスク適用する。
 */
export function maskSecrets(text: string): MaskResult {
  const direct = applyRules(text);
  const stripped = text.replace(ZERO_WIDTH, '');
  if (stripped === text) return direct;
  const viaStripped = applyRules(stripped);
  if (viaStripped.hits.length > direct.hits.length) {
    return {
      masked: viaStripped.masked,
      hits: [{ kind: 'zero_width_stripped' }, ...viaStripped.hits],
    };
  }
  return direct;
}

/** ホームディレクトリ絶対パス（特に `~/.lcm` や `MY-CONTEXT` の物理場所）の露出を防ぐ。 */
export function redactHomePaths(text: string, homeDir: string = os.homedir()): string {
  if (homeDir === '' || homeDir === '/') return text;
  const escaped = homeDir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return text.replace(new RegExp(escaped, 'g'), '~');
}

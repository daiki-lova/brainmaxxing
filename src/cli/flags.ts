/**
 * 厳格 CLI フラグ解析（`.claude/rules/cli-surface.md` を継承）。
 * - 未知のフラグは実行前に 1 バイトも書かずに拒否する
 * - 数値パース失敗を 0 や全件へ倒さない
 */

export interface FlagSpec {
  readonly valueFlags: ReadonlySet<string>;
  readonly boolFlags: ReadonlySet<string>;
}

export type ParsedFlagsResult =
  | {
      readonly ok: true;
      readonly values: ReadonlyMap<string, string>;
      readonly multiValues: ReadonlyMap<string, readonly string[]>;
      readonly bools: ReadonlySet<string>;
      readonly positionals: readonly string[];
    }
  | {
      readonly ok: false;
      readonly reason: 'unknown_flag' | 'missing_flag_value';
      readonly flag: string;
      readonly accepted: readonly string[];
    };

export function parseStrictFlags(argv: readonly string[], spec: FlagSpec): ParsedFlagsResult {
  const values = new Map<string, string>();
  const multi = new Map<string, string[]>();
  const bools = new Set<string>();
  const positionals: string[] = [];
  const accepted = [...spec.valueFlags, ...spec.boolFlags].sort();

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }
    if (spec.boolFlags.has(arg)) {
      bools.add(arg);
      continue;
    }
    if (spec.valueFlags.has(arg)) {
      if (i + 1 >= argv.length) {
        return { ok: false, reason: 'missing_flag_value', flag: arg, accepted };
      }
      const val = argv[i + 1]!;
      i += 1;
      values.set(arg, val);
      const list = multi.get(arg) ?? [];
      list.push(val);
      multi.set(arg, list);
      continue;
    }
    return { ok: false, reason: 'unknown_flag', flag: arg, accepted };
  }

  return { ok: true, values, multiValues: multi, bools, positionals };
}

export function parseStrictPositiveInt(raw: string | undefined, defaultVal: number): number | null {
  if (raw === undefined) return defaultVal;
  if (!/^\d+$/.test(raw)) return null;
  const n = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(n) || n < 1) return null;
  return n;
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/** これより古い一時ファイルは書きかけではなく孤児とみなす（1 回の書き込みは数 ms）。 */
export const ORPHAN_TMP_AGE_MS = 10 * 60 * 1000;

const TMP_NAME = /^(.+)\.(\d+)-([0-9a-f]{8})((?:\.[^.]+)?)\.tmp$/;

function stemAndExt(target: string): { readonly stem: string; readonly ext: string } {
  const base = path.basename(target);
  const ext = path.extname(base);
  return { stem: ext === '' ? base : base.slice(0, -ext.length), ext };
}

export function uniqueTmpPath(target: string): string {
  const { stem, ext } = stemAndExt(target);
  return path.join(path.dirname(target), `${stem}.${process.pid}-${crypto.randomBytes(4).toString('hex')}${ext}.tmp`);
}

export function isAtomicTmpName(name: string): boolean {
  return TMP_NAME.test(name);
}

export function isOrphanTmp(file: string, now: number): boolean {
  try {
    return now - fs.lstatSync(file).mtimeMs > ORPHAN_TMP_AGE_MS;
  } catch {
    return false;
  }
}

function sweepOrphans(target: string, now: number): void {
  const { stem, ext } = stemAndExt(target);
  const dir = path.dirname(target);
  let names: string[];
  try {
    names = fs.readdirSync(dir);
  } catch {
    return;
  }
  for (const name of names) {
    const m = TMP_NAME.exec(name);
    if (m === null || m[1] !== stem || m[4] !== ext) continue;
    const file = path.join(dir, name);
    if (!isOrphanTmp(file, now)) continue;
    try {
      fs.unlinkSync(file);
    } catch {
      // 他の書き手が先に消していても問題ない
    }
  }
}

/**
 * `body` を `target` へ原子的に書き込む。一時ファイルは排他作成（`wx`）し、rename 前に明示 chmod する。
 */
export function writeFileAtomic(target: string, body: string, opts: { readonly mode?: number } = {}): void {
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const tmp = uniqueTmpPath(target);
  try {
    fs.writeFileSync(tmp, body, opts.mode === undefined ? { flag: 'wx' } : { flag: 'wx', mode: opts.mode });
    if (opts.mode !== undefined) fs.chmodSync(tmp, opts.mode);
    fs.renameSync(tmp, target);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {
      // noop
    }
    throw err;
  }
  sweepOrphans(target, Date.now());
}

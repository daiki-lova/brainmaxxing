import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const GIT_LOCAL_ENV = [
  'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_CONFIG', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT',
  'GIT_OBJECT_DIRECTORY', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_IMPLICIT_WORK_TREE', 'GIT_GRAFT_FILE',
  'GIT_INDEX_FILE', 'GIT_NO_REPLACE_OBJECTS', 'GIT_REPLACE_REF_BASE', 'GIT_PREFIX', 'GIT_SHALLOW_FILE',
  'GIT_COMMON_DIR',
] as const;

export function cleanGitEnv(baseEnv: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = { ...baseEnv };
  for (const k of GIT_LOCAL_ENV) delete out[k];
  for (const k of Object.keys(out)) {
    if (/^GIT_CONFIG_(KEY|VALUE)_\d+$/.test(k)) delete out[k];
  }
  out.GIT_TERMINAL_PROMPT = '0';
  return out;
}

export type GitRun = (args: readonly string[]) => Promise<string>;

export function defaultGitRun(timeoutMs = 3000): GitRun {
  return async (args: readonly string[]): Promise<string> => {
    const { stdout } = await execFileAsync('git', [...args], {
      env: cleanGitEnv(),
      timeout: timeoutMs,
      encoding: 'utf8',
    });
    return stdout;
  };
}

export interface ResolveHomeOptions {
  readonly root?: string;
  readonly env?: NodeJS.ProcessEnv;
}

/** 記憶の保存先。`LCM_HOME` > `~/.lcm`。対象 repo の外に置く。 */
export function resolveHomeRoot(opts: ResolveHomeOptions = {}): string {
  const env = opts.env ?? process.env;
  const explicit = opts.root ?? env.LCM_HOME;
  if (explicit !== undefined && explicit !== '') return path.resolve(explicit);
  return path.join(os.homedir(), '.lcm');
}

export const vaultsRootOf = (homeRoot: string): string => path.join(homeRoot, 'vaults');
export const vaultDirOf = (homeRoot: string, projectId: string): string => path.join(homeRoot, 'vaults', projectId);
export const logDirOf = (homeRoot: string): string => path.join(homeRoot, 'log');
export const projectsDirOf = (homeRoot: string): string => path.join(homeRoot, 'projects');
export const sharedPrinciplesDirOf = (homeRoot: string): string => path.join(homeRoot, 'shared', 'principles');

/** 12 hex の決定論的 projectId。`lcm_project_v8` と完全互換。 */
export function projectIdFor(identityRoot: string): string {
  return crypto.createHash('sha256').update(identityRoot, 'utf8').digest('hex').slice(0, 12);
}

export type IdentityKind = 'main' | 'linked_worktree' | 'non_git' | 'bare' | 'unverified';

export interface IdentityResolution {
  readonly root: string;
  readonly kind: IdentityKind;
  readonly projectId: string;
}

function samePath(a: string, b: string): boolean {
  if (path.resolve(a) === path.resolve(b)) return true;
  try {
    return fs.realpathSync(a) === fs.realpathSync(b);
  } catch {
    return false;
  }
}

export async function resolveTargetRoot(opts: {
  readonly flag?: string | null;
  readonly cwd?: string;
  readonly git?: GitRun;
}): Promise<string> {
  const git = opts.git ?? defaultGitRun();
  const candidate = (opts.flag !== undefined && opts.flag !== null && opts.flag !== '')
    ? opts.flag
    : (opts.cwd ?? process.cwd());
  const top = (await git(['-C', candidate, 'rev-parse', '--show-toplevel']).catch(() => '')).trim();
  if (top !== '') return top;
  try {
    return fs.realpathSync(candidate);
  } catch {
    return path.resolve(candidate);
  }
}

function canonicalPath(p: string): string {
  try {
    return fs.realpathSync.native(p);
  } catch {
    return path.resolve(p);
  }
}

/**
 * `--git-common-dir` と往復検証により、linked worktree を本体リポジトリの単一 projectId へ統合する。
 * macOS の `/var` → `/private/var` 等の親 symlink 差異も `realpathSync.native` で正準化し、
 * `.git` symlink / 偽装 `gitdir:` による他プロジェクトへの成りすましは `unverified` として隔離する。
 */
export async function resolveIdentity(targetRoot: string, git: GitRun = defaultGitRun()): Promise<IdentityResolution> {
  const canonTarget = canonicalPath(targetRoot);
  const failToSelf = (kind: IdentityKind): IdentityResolution => ({
    root: canonTarget,
    kind,
    projectId: projectIdFor(canonTarget),
  });

  const commonRaw = (await git(['-C', canonTarget, 'rev-parse', '--git-common-dir']).catch(() => '')).trim();
  if (commonRaw === '') return failToSelf('non_git');

  if (commonRaw === '.git') {
    try {
      const dotGit = path.join(canonTarget, '.git');
      const st = fs.lstatSync(dotGit);
      if (st.isSymbolicLink() || !st.isDirectory()) return failToSelf('unverified');
      if (!samePath(path.dirname(fs.realpathSync.native(dotGit)), canonTarget)) {
        return failToSelf('unverified');
      }
    } catch {
      return failToSelf('unverified');
    }
    return failToSelf('main');
  }

  const commonDir = path.resolve(canonTarget, commonRaw);
  if (path.basename(commonDir) !== '.git') return failToSelf('bare');

  const gitDirRaw = (await git(['-C', canonTarget, 'rev-parse', '--git-dir']).catch(() => '')).trim();
  if (gitDirRaw === '') return failToSelf('unverified');
  const gitDir = path.resolve(canonTarget, gitDirRaw);

  if (samePath(gitDir, commonDir)) {
    try {
      const st = fs.lstatSync(commonDir);
      if (st.isSymbolicLink() || !st.isDirectory()) return failToSelf('unverified');
    } catch {
      return failToSelf('unverified');
    }
    return samePath(path.dirname(commonDir), canonTarget) ? failToSelf('main') : failToSelf('unverified');
  }

  // linked worktree 往復検証: `<common>/worktrees/*` の `gitdir` が自分を指し返すこと
  if (!path.resolve(gitDir).startsWith(path.join(commonDir, 'worktrees') + path.sep)) {
    return failToSelf('unverified');
  }
  let back = '';
  try {
    back = fs.readFileSync(path.join(gitDir, 'gitdir'), 'utf8').trim();
  } catch {
    back = '';
  }
  if (back === '' || !samePath(path.dirname(back), canonTarget)) {
    return failToSelf('unverified');
  }

  const mainRootRaw = (await git(['-C', path.dirname(commonDir), 'rev-parse', '--show-toplevel']).catch(() => '')).trim();
  if (mainRootRaw === '') return failToSelf('unverified');
  const mainRoot = canonicalPath(mainRootRaw);
  return { root: mainRoot, kind: 'linked_worktree', projectId: projectIdFor(mainRoot) };
}

function gitRunSync(args: readonly string[], timeoutMs = 2000): string {
  try {
    return execFileSync('git', [...args], {
      env: cleanGitEnv(),
      timeout: timeoutMs,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return '';
  }
}

/** 同期版 `resolveIdentity`（`ruminate` 抽出器等で linked worktree と親 symlink を本体 ID へ畳む）。 */
export function resolveIdentitySync(targetRoot: string): IdentityResolution {
  const canonTarget = canonicalPath(targetRoot);
  const failToSelf = (kind: IdentityKind): IdentityResolution => ({
    root: canonTarget,
    kind,
    projectId: projectIdFor(canonTarget),
  });
  if (!fs.existsSync(canonTarget)) return failToSelf('non_git');

  const top = gitRunSync(['-C', canonTarget, 'rev-parse', '--show-toplevel']);
  const root = top === '' ? canonTarget : canonicalPath(top);
  const commonRaw = gitRunSync(['-C', root, 'rev-parse', '--git-common-dir']);
  if (commonRaw === '') return { root, kind: 'non_git', projectId: projectIdFor(root) };

  if (commonRaw === '.git') {
    try {
      const dotGit = path.join(root, '.git');
      const st = fs.lstatSync(dotGit);
      if (st.isSymbolicLink() || !st.isDirectory()) return { root, kind: 'unverified', projectId: projectIdFor(root) };
      if (!samePath(path.dirname(fs.realpathSync.native(dotGit)), root)) {
        return { root, kind: 'unverified', projectId: projectIdFor(root) };
      }
    } catch {
      return { root, kind: 'unverified', projectId: projectIdFor(root) };
    }
    return { root, kind: 'main', projectId: projectIdFor(root) };
  }

  const commonDir = path.resolve(root, commonRaw);
  if (path.basename(commonDir) !== '.git') return { root, kind: 'bare', projectId: projectIdFor(root) };

  const gitDirRaw = gitRunSync(['-C', root, 'rev-parse', '--git-dir']);
  if (gitDirRaw === '') return { root, kind: 'unverified', projectId: projectIdFor(root) };
  const gitDir = path.resolve(root, gitDirRaw);

  if (samePath(gitDir, commonDir)) {
    try {
      const st = fs.lstatSync(commonDir);
      if (st.isSymbolicLink() || !st.isDirectory()) return { root, kind: 'unverified', projectId: projectIdFor(root) };
    } catch {
      return { root, kind: 'unverified', projectId: projectIdFor(root) };
    }
    return samePath(path.dirname(commonDir), root)
      ? { root, kind: 'main', projectId: projectIdFor(root) }
      : { root, kind: 'unverified', projectId: projectIdFor(root) };
  }

  if (!path.resolve(gitDir).startsWith(path.join(commonDir, 'worktrees') + path.sep)) {
    return { root, kind: 'unverified', projectId: projectIdFor(root) };
  }
  let back = '';
  try {
    back = fs.readFileSync(path.join(gitDir, 'gitdir'), 'utf8').trim();
  } catch {
    back = '';
  }
  if (back === '' || !samePath(path.dirname(back), root)) {
    return { root, kind: 'unverified', projectId: projectIdFor(root) };
  }
  const mainRootRaw = gitRunSync(['-C', path.dirname(commonDir), 'rev-parse', '--show-toplevel']);
  if (mainRootRaw === '') return { root, kind: 'unverified', projectId: projectIdFor(root) };
  const mainRoot = canonicalPath(mainRootRaw);
  return { root: mainRoot, kind: 'linked_worktree', projectId: projectIdFor(mainRoot) };
}

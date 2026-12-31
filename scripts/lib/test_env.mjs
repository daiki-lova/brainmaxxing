// テスト子プロセス用環境分離（lcm_project_v8 の 2026-09-25 事故防止を継承）。
// linked worktree からの git hook 実行時に export される GIT_DIR 等のリポジトリ局所変数を除去し、
// 一時 repo を扱うテストが実 repo の共有 .git/config を汚染する事故を構造で塞ぐ。
const GIT_LOCAL_ENV = [
  'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_CONFIG', 'GIT_CONFIG_PARAMETERS', 'GIT_CONFIG_COUNT',
  'GIT_OBJECT_DIRECTORY', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_IMPLICIT_WORK_TREE', 'GIT_GRAFT_FILE',
  'GIT_INDEX_FILE', 'GIT_NO_REPLACE_OBJECTS', 'GIT_REPLACE_REF_BASE', 'GIT_PREFIX', 'GIT_SHALLOW_FILE',
  'GIT_COMMON_DIR',
];

export function isolatedEnv(env = process.env) {
  const out = { ...env };
  for (const k of GIT_LOCAL_ENV) delete out[k];
  for (const k of Object.keys(out)) {
    if (/^GIT_CONFIG_(KEY|VALUE)_\d+$/.test(k)) delete out[k];
  }
  delete out.CODEX_THREAD_ID;
  delete out.CODEX_SESSION_ID;
  delete out.T3CODE_THREAD_ID;
  return out;
}

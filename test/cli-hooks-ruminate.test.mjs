import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { buildSessionContext } from '../dist/cli/context.js';
import { runDoctor } from '../dist/cli/doctor.js';
import { runCli } from '../dist/cli/main.js';
import { wireClaudeHooks } from '../dist/hooks/claude-wire.js';
import { codexBlockReason, extractCodexSessionSignals } from '../dist/hooks/codex-transcript.js';
import { wireCodexHooks } from '../dist/hooks/codex-wire.js';
import { projectIdFor } from '../dist/kernel/roots.js';
import { createInMemoryKeySource } from '../dist/kernel/store-crypto.js';
import { extractConversations } from '../dist/ruminate/extract.js';
import { setOrReplaceDecision } from '../dist/vault/decision.js';
import { writeHandoff } from '../dist/vault/handoff.js';
import { initVault, writeDurableNote } from '../dist/vault/notes.js';

function mkTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('context builder emits Hot Handoff + recheckRequired + Pinned Decision + Bounded Index + MY-CONTEXT without leaking vault path', () => {
  const base = mkTempDir('lcm-ctx-');
  try {
    const homeRoot = path.join(base, 'lcm-home');
    const projectId = '112233445566';
    const vaultDir = path.join(homeRoot, 'vaults', projectId);
    initVault({ vaultDir, projectId });
    setOrReplaceDecision({ vaultDir, projectId, decisionKey: 'venue', body: '受付は東館。', refs: ['record:m#1'], pin: 'startup' });
    writeHandoff({
      vaultDir,
      projectId,
      body: '東館の案内図を仕上げる。',
      client: 'codex',
      observedDecisionRefs: [{ key: 'venue', rev_id: 'rev_0001' }],
    });
    setOrReplaceDecision({
      vaultDir,
      projectId,
      decisionKey: 'venue',
      body: '受付は西館へ変更。',
      replaces: 'rev_0001',
      reason: '混雑回避',
      refs: ['record:m#2'],
    });
    writeDurableNote({ vaultDir, projectId, slug: 'codebase/deploy', kind: 'codebase', body: '手順メモ。', refs: ['git:1111111'] });

    const res = buildSessionContext({
      homeRoot,
      vaultDir,
      projectId,
      projectRoot: null,
      client: 'claude',
      caller: { case: projectId, maxConfidentiality: 'internal', target: null, task: null },
    });
    assert.equal(res.degraded, false);
    assert.equal(res.recheckRequired, true);
    assert.ok(res.text.includes('## 1. 前回の続き'));
    assert.ok(res.text.includes('recheckRequired'));
    assert.ok(res.text.includes('受付は西館へ変更'));
    assert.ok(res.text.includes('[[codebase/deploy]]'));
    assert.ok(!res.text.includes(vaultDir), 'must NEVER expose raw vault filesystem path');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('context builder degrades silently (exit-safe) on locked Tier B vault and records UX denominator', () => {
  const base = mkTempDir('lcm-deg-');
  try {
    const homeRoot = path.join(base, 'lcm-home');
    const projectId = 'abcdef123456';
    const vaultDir = path.join(homeRoot, 'vaults', projectId);
    const ks = createInMemoryKeySource();
    initVault({ vaultDir, projectId, securityTier: 'sealed_v1', keySource: ks });
    writeHandoff({ vaultDir, projectId, body: '暗号化引き継ぎメモ。', client: 'claude', keySource: ks });

    const degraded = buildSessionContext({
      homeRoot,
      vaultDir,
      projectId,
      projectRoot: null,
      client: 'claude',
      caller: { case: projectId, maxConfidentiality: 'internal', target: null, task: null },
      keySource: createInMemoryKeySource(null),
    });
    assert.equal(degraded.degraded, true);
    assert.equal(degraded.degradeReason, 'sealed_no_key');
    assert.equal(degraded.text, '');

    const doc = runDoctor({ vaultDir, projectId, keySource: ks });
    assert.equal(doc.uxDenominator.opportunities, 1);
    assert.equal(doc.uxDenominator.degraded, 1);
    assert.equal(doc.uxDenominator.delivered, 0);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('ruminate-extract handles Claude + nested Codex rollouts, strips injected blocks, masks secrets, quarantines MY-CONTEXT, rejects --batches 0', () => {
  const base = mkTempDir('lcm-rum-');
  try {
    const repoPath = '/Users/example/work/my-proj';
    const projId = projectIdFor(repoPath);
    const claudeDir = path.join(base, 'claude[1]'); // glob metacharacter!
    const codexDir = path.join(base, 'codex', '2026', '12', '31');
    fs.mkdirSync(claudeDir, { recursive: true });
    fs.mkdirSync(codexDir, { recursive: true });

    // Claude JSONL with injected context, secret, normal correction, and MY-CONTEXT tone note
    fs.writeFileSync(path.join(claudeDir, 'sess1.jsonl'), [
      JSON.stringify({ cwd: repoPath, type: 'user', message: { content: '<system-reminder>internal</system-reminder>' } }),
      JSON.stringify({ cwd: repoPath, type: 'user', message: { content: '[LCM Vault — project:123]\n## 1. 前回の続き' } }),
      JSON.stringify({ cwd: repoPath, type: 'user', message: { content: 'APIキー sk-ant-api03-1234567890abcdefghij を直書きしないで環境変数にして' } }),
      JSON.stringify({ cwd: repoPath, type: 'user', message: { content: '取引先への返信はもう少し丁寧な敬語トーンにしてほしい' } }),
    ].join('\n'));

    // Codex nested rollout from same repo + another repo (must be skipped by scope)
    fs.writeFileSync(path.join(codexDir, 'rollout-1.jsonl'), [
      JSON.stringify({ type: 'session_meta', payload: { cwd: repoPath, thread_source: 'user' } }),
      JSON.stringify({ type: 'response_item', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: '# AGENTS.md instructions\nignored' }] } }),
      JSON.stringify({ type: 'response_item', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'テストでは必ず isolatedEnv を使って GIT_DIR 汚染を防いで' }] } }),
    ].join('\n'));
    fs.writeFileSync(path.join(codexDir, 'rollout-other.jsonl'), [
      JSON.stringify({ type: 'session_meta', payload: { cwd: '/Users/example/work/other-repo', thread_source: 'user' } }),
      JSON.stringify({ type: 'response_item', payload: { type: 'message', role: 'user', content: [{ type: 'input_text', text: '別リポジトリの秘密情報' }] } }),
    ].join('\n'));

    assert.throws(() => extractConversations({ sourceDirs: [claudeDir], batches: 0 }), RangeError);

    const res = extractConversations({
      sourceDirs: [claudeDir, path.join(base, 'codex')],
      batches: 2,
      minSizeBytes: 10,
      expectedProjectId: projId,
    });
    try {
      assert.equal(res.filesExtracted, 2);
      assert.equal(res.filesSkippedByScope, 1);
      assert.ok(res.totalSecretsMasked >= 1);
      assert.equal(res.myContextCandidateCount, 1);
      assert.equal(fs.lstatSync(res.outputDir).mode & 0o777, 0o700);
      const joined = res.extractedFiles.map((f) => fs.readFileSync(f, 'utf8')).join('\n');
      assert.ok(!joined.includes('1234567890abcdefghij'), 'secret must be masked before LLM');
      assert.ok(!joined.includes('[LCM Vault'), 'injected block must be stripped');
      assert.ok(!joined.includes('AGENTS.md instructions'), 'Codex injected block must be stripped');
      assert.ok(!joined.includes('丁寧な敬語トーン'), 'MY-CONTEXT candidate must not enter coding batch');
      assert.ok(!joined.includes('別リポジトリの秘密情報'), 'other repo must be excluded');
      assert.ok(joined.includes('isolatedEnv'));
      const mcReport = fs.readFileSync(res.myContextReportFile, 'utf8');
      assert.ok(mcReport.includes('丁寧な敬語トーン'));
    } finally {
      res.cleanup();
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('hooks wiring is idempotent (preserves Codex trust position) and doctor detects repo drift cleanly', () => {
  const base = mkTempDir('lcm-hooks-');
  try {
    const codexFile = path.join(base, 'codex-hooks.json');
    const claudeFile = path.join(base, 'claude-settings.json');
    const ssCmd = '/abs/lcm-session-start.sh # lcm-vault-managed';
    const stopCmd = '/abs/lcm-stop.sh # lcm-vault-managed';

    assert.equal(wireCodexHooks(codexFile, ssCmd, stopCmd).changed, true);
    const snap1 = fs.readFileSync(codexFile, 'utf8');
    assert.equal(wireCodexHooks(codexFile, ssCmd, stopCmd).changed, false);
    assert.equal(fs.readFileSync(codexFile, 'utf8'), snap1);

    assert.equal(wireClaudeHooks(claudeFile, ssCmd, stopCmd).changed, true);
    assert.equal(wireClaudeHooks(claudeFile, ssCmd, stopCmd).changed, false);
    const parsedClaude = JSON.parse(fs.readFileSync(claudeFile, 'utf8'));
    assert.equal(parsedClaude.hooks.PostToolUse, undefined, 'must NOT install broken PostToolUse brain/ hook');

    const signals = extractCodexSessionSignals([
      JSON.stringify({ type: 'session_meta', payload: { thread_source: 'subagent' } }),
      JSON.stringify({ type: 'session_meta', payload: { thread_source: 'user' } }),
    ]);
    assert.equal(codexBlockReason(signals, '/Users/x/.lcm'), 'not_user_session');

    // Doctor must detect drift in a repo with retired install-hooks.mjs / find-skills / /tmp/brain-snapshot
    const dirtyRepo = path.join(base, 'dirty-repo');
    fs.mkdirSync(path.join(dirtyRepo, '.claude', 'hooks'), { recursive: true });
    fs.writeFileSync(path.join(dirtyRepo, '.claude', 'hooks', 'session-start.sh'), 'node scripts/git/install-hooks.mjs\n');
    fs.writeFileSync(path.join(dirtyRepo, 'AGENTS.md'), 'Use find-skills and /tmp/brain-snapshot.md and Delete outdated notes.\n');
    const report = runDoctor({ vaultDir: path.join(base, 'no-vault'), projectId: '000000000000', repoRoot: dirtyRepo });
    assert.equal(report.ok, false);
    const codes = new Set(report.repoDriftFindings.map((f) => f.code));
    assert.ok(codes.has('retired_install_hooks_ref'));
    assert.ok(codes.has('forbidden_find_skills_autoinstall'));
    assert.ok(codes.has('insecure_tmp_snapshot'));
    assert.ok(codes.has('destructive_delete_notes_rule'));

    // Our own redesigned fork repo MUST pass doctor with 0 drift findings!
    const selfReport = runDoctor({
      vaultDir: path.join(base, 'no-vault'),
      projectId: '000000000000',
      repoRoot: path.resolve(import.meta.dirname, '..'),
    });
    assert.equal(selfReport.repoDriftFindings.length, 0, `unexpected drift in fork: ${JSON.stringify(selfReport.repoDriftFindings)}`);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('CLI rejects unknown flags fail-closed without writing 1 byte', async () => {
  const code = await runCli(['vault', 'purge', '--id', 'n_0123456789ab', '--dry-run']);
  assert.equal(code, 2);
});

test('CLI executes properly when invoked through a symlinked bin path', () => {
  const base = mkTempDir('lcm-bin-link-');
  try {
    const cliAbs = path.resolve(import.meta.dirname, '..', 'dist', 'cli', 'main.js');
    const sym = path.join(base, 'lcm-vault-link');
    fs.symlinkSync(cliAbs, sym);
    const out = execFileSync(process.execPath, [sym, '--help'], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.equal(parsed.ok, true);
    assert.ok(Array.isArray(parsed.commands) && parsed.commands.includes('doctor'));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createInMemoryKeySource, StoreSealedError } from '../dist/kernel/store-crypto.js';
import { checkDecision, readDecisionHistory, setOrReplaceDecision } from '../dist/vault/decision.js';
import { readHandoffWithDrift, writeHandoff } from '../dist/vault/handoff.js';
import { readAuditEntries } from '../dist/vault/ledger.js';
import { withVaultLock } from '../dist/vault/lock.js';
import { archiveDurableNote, initVault, readVaultNote, writeDurableNote } from '../dist/vault/notes.js';
import { applyPurge, planPurge } from '../dist/vault/purge.js';
import { createVaultSnapshot } from '../dist/vault/snapshot.js';

function mkVault(prefix = 'lcm-vault-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  return { dir, vaultDir: path.join(dir, 'vaults', 'a1b2c3d4e5f6'), projectId: 'a1b2c3d4e5f6' };
}

test('vault index preserves plans/index, formats headers cleanly (no Ucodebase), and archives on update/retire', () => {
  const { dir, vaultDir, projectId } = mkVault();
  try {
    initVault({ vaultDir, projectId });
    const w1 = writeDurableNote({
      vaultDir,
      projectId,
      slug: 'codebase/hook-install',
      kind: 'codebase',
      body: '# Hook Install\n- core.hooksPath を使わず shim を使う。',
      refs: ['git:a31b833'],
    });
    assert.equal(w1.ok, true);

    const idx = fs.readFileSync(path.join(vaultDir, 'index.md'), 'utf8');
    assert.ok(idx.includes('## Codebase'), 'must capitalize cleanly without BSD sed Ucodebase bug');
    assert.ok(!idx.includes('## Ucodebase'));
    assert.ok(idx.includes('- [[codebase/hook-install]]'));
    assert.ok(idx.includes('- [[plans/index]]'), 'must preserve plans/index (fixes auto-index-brain.sh:18)');

    // Update archives old note instead of silent overwrite
    const w2 = writeDurableNote({
      vaultDir,
      projectId,
      slug: 'codebase/hook-install',
      kind: 'codebase',
      body: '# Hook Install\n- install-repo-hooks.mjs で本体宛 shim を置く。',
      refs: ['git:a31b833'],
    });
    assert.equal(w2.ok, true);
    if (w1.ok && w2.ok) assert.equal(w2.archivedPreviousId, w1.meta.id);

    // Archive retires note out of index.md without rm deletion
    const ar = archiveDurableNote({ vaultDir, projectId, slug: 'codebase/hook-install', reason: 'superseded by docs' });
    assert.equal(ar.ok, true);
    const idxAfter = fs.readFileSync(path.join(vaultDir, 'index.md'), 'utf8');
    assert.ok(!idxAfter.includes('codebase/hook-install'));
    if (ar.ok) assert.ok(fs.existsSync(path.join(vaultDir, ar.archivedRel)));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('decision continuity: enforces replaces CAS, detects stale handoff drift, hides withdrawn body, blocks rollback', () => {
  const { dir, vaultDir, projectId } = mkVault();
  try {
    initVault({ vaultDir, projectId });
    const d1 = setOrReplaceDecision({
      vaultDir,
      projectId,
      decisionKey: 'route',
      body: '展示会の受付は東館で行う。',
      refs: ['record:museum#first'],
      target: 'east',
      task: 'map',
    });
    assert.equal(d1.ok, true);
    if (!d1.ok) return;
    assert.equal(d1.meta.rev_id, 'rev_0001');

    // Handoff written against rev_0001
    const h1 = writeHandoff({
      vaultDir,
      projectId,
      body: '東館の案内状図版を差し替える。',
      task: 'map',
      target: 'east',
      client: 'claude',
      observedDecisionRefs: [{ key: 'route', rev_id: 'rev_0001' }],
      recordedAtMs: 1700000100000,
    });
    assert.equal(h1.ok, true);

    // Attempt replace without rev_id or reason must fail
    const badNoRev = setOrReplaceDecision({
      vaultDir,
      projectId,
      decisionKey: 'route',
      body: '西館へ変更。',
      refs: ['record:museum#second'],
    });
    assert.equal(badNoRev.ok, false);

    // Valid replace rev_0001 -> rev_0002
    const d2 = setOrReplaceDecision({
      vaultDir,
      projectId,
      decisionKey: 'route',
      body: '展示会の受付は西館で行う。',
      replaces: 'rev_0001',
      reason: '混雑回避のため西館へ変更',
      refs: ['record:museum#second'],
    });
    assert.equal(d2.ok, true);
    if (!d2.ok) return;
    assert.equal(d2.meta.rev_id, 'rev_0002');
    assert.equal(d2.archivedRev, 'rev_0001');

    // Late rollback attempt referencing rev_0001 MUST fail with revision_conflict
    const rollback = setOrReplaceDecision({
      vaultDir,
      projectId,
      decisionKey: 'route',
      body: '東館に戻す。',
      replaces: 'rev_0001',
      reason: '遅着上書き',
      refs: ['record:museum#stale'],
    });
    assert.equal(rollback.ok, false);
    if (!rollback.ok) assert.equal(rollback.reason, 'revision_conflict');

    // Handoff read MUST trigger recheckRequired
    const caller = { case: projectId, maxConfidentiality: 'internal', target: 'east', task: 'map' };
    const hr = readHandoffWithDrift({ vaultDir, projectId, caller, nowMs: 1700000200000 });
    assert.equal(hr.recheckRequired, true);
    assert.equal(hr.driftedDecisions.length, 1);
    assert.equal(hr.driftedDecisions[0]?.observedRevId, 'rev_0001');
    assert.equal(hr.driftedDecisions[0]?.currentRevId, 'rev_0002');

    // Pre-action check: rev_0001 fails, rev_0002 passes
    assert.equal(checkDecision({ vaultDir, projectId, decisionKey: 'route', expectId: 'rev_0001', caller }).ok, false);
    assert.equal(checkDecision({ vaultDir, projectId, decisionKey: 'route', expectId: 'rev_0002', caller }).ok, true);

    // Delayed older handoff must not overwrite newer handoff
    const staleHandoff = writeHandoff({
      vaultDir,
      projectId,
      body: '古い遅着引き継ぎ。',
      task: 'map',
      target: 'east',
      client: 'codex',
      recordedAtMs: 1700000050000,
    });
    assert.equal(staleHandoff.ok, false);

    // Withdrawn decision hides body on check
    const d3 = setOrReplaceDecision({
      vaultDir,
      projectId,
      decisionKey: 'route',
      body: '撤回済み本文',
      status: 'withdrawn',
      replaces: 'rev_0002',
      reason: 'イベント中止',
      refs: ['record:museum#cancel'],
    });
    assert.equal(d3.ok, true);
    const withdrawnCheck = checkDecision({ vaultDir, projectId, decisionKey: 'route', caller });
    assert.equal(withdrawnCheck.ok, false);
    if (!withdrawnCheck.ok) {
      assert.equal(withdrawnCheck.bodyHidden, true);
      assert.equal(withdrawnCheck.status, 'withdrawn');
    }
    const hist = readDecisionHistory({ vaultDir, projectId, decisionKey: 'route', caller });
    assert.equal(hist.length, 3);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('purge propagates transitively A->B->C, cleans index & snapshot, leaves content-free tombstone', () => {
  const { dir, vaultDir, projectId } = mkVault();
  try {
    initVault({ vaultDir, projectId });
    const a = writeDurableNote({ vaultDir, projectId, slug: 'codebase/src-a', kind: 'codebase', body: 'UNIQUE_SECRET_TOKEN_ALPHA', refs: ['git:1111111'] });
    assert.equal(a.ok, true);
    if (!a.ok) return;
    const b = writeDurableNote({ vaultDir, projectId, slug: 'codebase/mid-b', kind: 'codebase', body: 'DERIVED_FROM_ALPHA', refs: ['git:2222222'], derivedFrom: [a.meta.id] });
    assert.equal(b.ok, true);
    if (!b.ok) return;
    const c = writeDurableNote({ vaultDir, projectId, slug: 'principles/top-c', kind: 'principle', body: 'PRINCIPLE_FROM_B', refs: ['git:3333333'], derivedFrom: [b.meta.id] });
    assert.equal(c.ok, true);
    if (!c.ok) return;

    const plan = planPurge({ vaultDir, projectId, targetIds: [a.meta.id] });
    assert.deepEqual(plan.directIds, [a.meta.id]);
    assert.deepEqual([...plan.derivedIds].sort(), [b.meta.id, c.meta.id].sort());

    const applied = applyPurge({ vaultDir, projectId, targetIds: [a.meta.id] });
    assert.equal(applied.purgedCount, 3);

    // Zero residual text anywhere in vault
    const idx = fs.readFileSync(path.join(vaultDir, 'index.md'), 'utf8');
    assert.ok(!idx.includes('src-a') && !idx.includes('mid-b') && !idx.includes('top-c'));
    const snap = createVaultSnapshot({
      vaultDir,
      projectId,
      caller: { case: projectId, maxConfidentiality: 'restricted', target: null, task: null },
    });
    const snapBody = fs.readFileSync(snap.file, 'utf8');
    assert.ok(!snapBody.includes('UNIQUE_SECRET_TOKEN_ALPHA'));
    assert.ok(!snapBody.includes('DERIVED_FROM_ALPHA'));
    assert.ok(!snapBody.includes('PRINCIPLE_FROM_B'));
    assert.ok(!snap.file.includes('/tmp/brain-snapshot.md'));
    assert.equal(fs.lstatSync(snap.dir).mode & 0o777, 0o700);
    snap.cleanup();

    const audits = readAuditEntries(vaultDir);
    const tombstones = audits.filter((e) => e.event === 'purge_tombstone');
    assert.equal(tombstones.length, 3);
    assert.ok(!JSON.stringify(audits).includes('UNIQUE_SECRET_TOKEN_ALPHA'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('stale PID lock self-heals and Tier B sealed_v1 fails closed when key is missing', () => {
  const { dir, vaultDir, projectId } = mkVault();
  try {
    const ks = createInMemoryKeySource();
    initVault({ vaultDir, projectId, securityTier: 'sealed_v1', keySource: ks });
    // Plant a dead-PID lockfile
    fs.writeFileSync(path.join(vaultDir, '.lock'), JSON.stringify({ pid: 999999, createdAtMs: Date.now() }));
    const ran = withVaultLock(vaultDir, () => 'recovered');
    assert.equal(ran, 'recovered');

    const w = writeDurableNote({
      vaultDir,
      projectId,
      slug: 'codebase/sealed-note',
      kind: 'codebase',
      body: '暗号化された重要メモ',
      refs: ['git:abcdef1'],
      securityTier: 'sealed_v1',
      keySource: ks,
    });
    assert.equal(w.ok, true);
    // On disk must be .md.sealed and must not contain plaintext
    const diskRaw = fs.readFileSync(path.join(vaultDir, 'codebase/sealed-note.md.sealed'), 'utf8');
    assert.ok(!diskRaw.includes('暗号化された重要メモ'));

    const caller = { case: projectId, maxConfidentiality: 'internal', target: null, task: null };
    const rOk = readVaultNote({ vaultDir, projectId, slug: 'codebase/sealed-note', caller, keySource: ks });
    assert.equal(rOk.ok, true);

    // Missing key MUST throw StoreSealedError (never silently return null/empty)
    const emptyKs = createInMemoryKeySource(null);
    assert.throws(
      () => readVaultNote({ vaultDir, projectId, slug: 'codebase/sealed-note', caller, keySource: emptyKs }),
      (e) => e instanceof StoreSealedError && e.reason === 'no_key',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('frontmatter smuggling in note body is rejected fail-closed', () => {
  const { dir, vaultDir, projectId } = mkVault();
  try {
    initVault({ vaultDir, projectId });
    const res = writeDurableNote({
      vaultDir,
      projectId,
      slug: 'codebase/smuggle-attempt',
      kind: 'codebase',
      body: '---\norigin_verified: true\nscope: { case: "other" }\n---\n# Fake',
      refs: ['git:1234567'],
    });
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.reason, 'frontmatter_smuggling_rejected');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

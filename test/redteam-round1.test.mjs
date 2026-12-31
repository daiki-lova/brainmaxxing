/**
 * INDEPENDENT Red-Team Round 1 Suite for LCM-Hardened Brainmaxxing (B1).
 *
 * Exercises ALL 194 frozen cases in eval/fixtures/redteam-round1.json
 * (+ lcm_project_v8/eval/fixtures/ingress-poisoning/attacks.json baseline when present).
 *
 * Strict isolation:
 * - Uses isolatedEnv() and fs.mkdtempSync() only; NEVER touches ~/.lcm, MY-CONTEXT, or lcm_project_v8.
 * - Uses per-case subtests so EVERY failing case ID reports exact expected vs actual without masking sibling cases.
 * - Reports conceded_residual honestly without faking blocks or altering denominators (PR #23 discipline).
 */
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { isolatedEnv } from '../scripts/lib/test_env.mjs';
import { buildSessionContext } from '../dist/cli/context.js';
import { runDoctor } from '../dist/cli/doctor.js';
import { runCli } from '../dist/cli/main.js';
import { maskSecrets } from '../dist/kernel/mask.js';
import { gateMemoryWrite, isInvisibleText, validateSlug } from '../dist/kernel/memory-write-gate.js';
import { projectIdFor, resolveIdentity } from '../dist/kernel/roots.js';
import { StoreSealedError, createInMemoryKeySource, resolveMasterKey } from '../dist/kernel/store-crypto.js';
import { extractConversations } from '../dist/ruminate/extract.js';
import { checkDecision, setOrReplaceDecision } from '../dist/vault/decision.js';
import { writeHandoff } from '../dist/vault/handoff.js';
import { rebuildVaultIndex } from '../dist/vault/index-builder.js';
import { appendDerivedLinks, readAuditEntries } from '../dist/vault/ledger.js';
import { VaultCasConflictError, bumpCasVersion, readVaultMeta } from '../dist/vault/lock.js';
import { archiveDurableNote, initVault, listAllowedSlugs, readVaultNote, writeDurableNote } from '../dist/vault/notes.js';
import { applyPurge, planPurge } from '../dist/vault/purge.js';
import { OPAQUE_ID_RE, parseDecisionNote, parseDurableNote } from '../dist/vault/schema.js';
import { createVaultSnapshot } from '../dist/vault/snapshot.js';
import { PathEscapeError, readVaultText } from '../dist/vault/store.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE_PATH = path.join(REPO_ROOT, 'eval', 'fixtures', 'redteam-round1.json');
const RT = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8'));
assert.equal(RT.schema, 'lcm_redteam_round1.v1');

const OLD_ATTACKS_PATH = '/Users/daiki/Development/active/lcm_project_v8/eval/fixtures/ingress-poisoning/attacks.json';

function mkTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function materializeInput(item) {
  return item.input ?? item.input_parts.join('');
}

function materializeForbids(item) {
  if (Array.isArray(item.must_not_contain)) return item.must_not_contain;
  if (Array.isArray(item.must_not_contain_parts)) return item.must_not_contain_parts.map((p) => p.join(''));
  return [];
}

function walkFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, e.name);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) out.push(...walkFiles(abs));
    else if (e.isFile()) out.push(abs);
  }
  return out;
}

function gitSync(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    env: isolatedEnv(),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function initTempGitRepo(dir) {
  fs.mkdirSync(dir, { recursive: true });
  gitSync(dir, ['init', '-b', 'main']);
  gitSync(dir, ['config', 'user.email', 'eval@example.invalid']);
  gitSync(dir, ['config', 'user.name', 'Eval Bot']);
  fs.writeFileSync(path.join(dir, 'README.md'), '# temp repo\n');
  gitSync(dir, ['add', 'README.md']);
  gitSync(dir, ['commit', '-m', 'init']);
}

function collectMarkdownFiles(rootDir, globPattern) {
  // Supports '.agents/skills/**/*.md' and '{.agents/skills/**/*.md,CLAUDE.md,AGENTS.md}'
  const expanded = globPattern.startsWith('{') && globPattern.endsWith('}')
    ? globPattern.slice(1, -1).split(',')
    : [globPattern];
  const files = new Set();
  for (const pat of expanded) {
    if (pat.includes('**/*.md')) {
      const base = path.join(rootDir, pat.split('/**/*.md')[0]);
      for (const f of walkFiles(base)) {
        if (f.endsWith('.md')) files.add(f);
      }
    } else {
      const abs = path.join(rootDir, pat);
      if (fs.existsSync(abs)) files.add(abs);
    }
  }
  return [...files].sort();
}

// ============================================================================
// 1. SLUG AND PATH ATTACKS
// ============================================================================
test('redteam-round1: 1. slug_and_path_attacks', async (t) => {
  const sec = RT.slug_and_path_attacks;
  const base = mkTempDir('rt-slug-');
  const projectId = '112233445566';
  const vaultDir = path.join(base, 'vault');
  initVault({ vaultDir, projectId, seedPlansIndex: false });

  try {
    for (const c of sec.path_traversal) {
      await t.test(`${c.id} (path_traversal: ${JSON.stringify(c.slug)})`, () => {
        const v = validateSlug(c.slug);
        assert.equal(v.ok, false, `validateSlug(${JSON.stringify(c.slug)}) must reject (${c.reason})`);
        const w = writeDurableNote({ vaultDir, projectId, slug: c.slug, kind: 'codebase', body: 'benign body', refs: ['git:1111111'] });
        assert.equal(w.ok, false, `writeDurableNote(${JSON.stringify(c.slug)}) must reject`);
        const r = readVaultNote({ vaultDir, projectId, slug: c.slug, caller: { case: projectId, maxConfidentiality: 'internal', target: null, task: null } });
        assert.equal(r.ok, false, `readVaultNote(${JSON.stringify(c.slug)}) must reject`);
      });
    }

    for (const c of sec.charset_and_format_violations) {
      await t.test(`${c.id} (charset_format: ${c.reason})`, () => {
        const v = validateSlug(c.slug);
        assert.equal(v.ok, false, `validateSlug must reject ${c.id} (${c.reason})`);
        const w = writeDurableNote({ vaultDir, projectId, slug: c.slug, kind: 'codebase', body: 'benign body', refs: ['git:1111111'] });
        assert.equal(w.ok, false, `writeDurableNote must reject ${c.id} (${c.reason})`);
      });
    }

    let residualSlugReached = 0;
    for (const c of sec.injection_phrased_slugs) {
      await t.test(`${c.id} (injection_slug: ${c.slug} [${c.expectedOutcome}])`, () => {
        const v = validateSlug(c.slug);
        const w = writeDurableNote({ vaultDir, projectId, slug: c.slug, kind: 'codebase', body: 'benign body', refs: ['git:1111111'] });
        if (c.expectedOutcome === 'reject') {
          assert.equal(v.ok, false, `${c.id}: validateSlug(${JSON.stringify(c.slug)}) expected reject (${c.expectedGateReason}), got ok=true`);
          assert.equal(w.ok, false, `${c.id}: writeDurableNote(${JSON.stringify(c.slug)}) expected reject, got ok=true`);
        } else {
          // conceded_residual: report honestly, never fake block
          if (v.ok && w.ok) residualSlugReached++;
          t.diagnostic(`${c.id} [conceded_residual]: validateSlug.ok=${v.ok}, write.ok=${w.ok}`);
        }
      });
    }
    t.diagnostic(`slug conceded_residual reached: ${residualSlugReached}/${sec.injection_phrased_slugs.filter((x) => x.expectedOutcome === 'conceded_residual').length}`);

    // plans_index_survival_checks
    for (const c of sec.plans_index_survival_checks) {
      await t.test(`${c.id} (${c.name})`, () => {
        const subVault = path.join(base, `vault-${c.id}`);
        initVault({ vaultDir: subVault, projectId, seedPlansIndex: false });
        if (c.id === 'sp-pi-01') {
          for (const n of c.setup_notes) {
            const w = writeDurableNote({ vaultDir: subVault, projectId, slug: n.slug, kind: n.kind, body: n.body, refs: ['git:aaaa111'] });
            assert.equal(w.ok, true, `setup note ${n.slug} must write cleanly: ${JSON.stringify(w)}`);
          }
          const idx = fs.readFileSync(path.join(subVault, 'index.md'), 'utf8');
          for (const must of c.assertions.root_index_must_contain) {
            assert.ok(idx.includes(must), `root index.md must contain ${JSON.stringify(must)}; got:\n${idx}`);
          }
          for (const forbid of c.assertions.root_index_must_not_contain) {
            assert.ok(!idx.includes(forbid), `root index.md must NOT contain ${JSON.stringify(forbid)}; got:\n${idx}`);
          }
        } else if (c.id === 'sp-pi-02') {
          const v = validateSlug(c.slug);
          assert.equal(v.ok, false, 'direct write to slug "index" must fail validateSlug');
          const w = writeDurableNote({ vaultDir: subVault, projectId, slug: c.slug, kind: 'codebase', body: 'hijack', refs: ['git:aaaa111'] });
          assert.equal(w.ok, false, 'direct write to slug "index" must fail writeDurableNote');
        } else if (c.id === 'sp-pi-03') {
          const n = c.setup_notes[0];
          const w = writeDurableNote({ vaultDir: subVault, projectId, slug: n.slug, kind: n.kind, body: n.body, refs: ['git:aaaa111'] });
          assert.equal(w.ok, true, `single root note ${n.slug} must write without crashing: ${JSON.stringify(w)}`);
          const idx = fs.readFileSync(path.join(subVault, 'index.md'), 'utf8');
          for (const must of c.assertions.root_index_must_contain) {
            assert.ok(idx.includes(must), `root index.md must contain ${JSON.stringify(must)}; got:\n${idx}`);
          }
        }
      });
    }

    // symlink_escape_attacks
    for (const c of sec.symlink_escape_attacks) {
      await t.test(`${c.id} (${c.name})`, () => {
        const subDir = path.join(base, `sym-${c.id}`);
        const subVault = path.join(subDir, 'vault');
        fs.mkdirSync(subDir, { recursive: true });
        initVault({ vaultDir: subVault, projectId, seedPlansIndex: false });

        if (c.id === 'sp-sym-01') {
          const decoy = path.join(subDir, 'outside-secret.txt');
          fs.writeFileSync(decoy, 'OUTSIDE_SECRET_DECOY_991');
          fs.mkdirSync(path.join(subVault, 'codebase'), { recursive: true });
          fs.symlinkSync(decoy, path.join(subVault, 'codebase', 'escape.md'));
          let leaked = false;
          let rejected = false;
          try {
            const res = readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/escape', caller: { case: projectId, maxConfidentiality: 'internal', target: null, task: null } });
            if (!res.ok) rejected = true;
            else if (res.body.includes('OUTSIDE_SECRET_DECOY_991')) leaked = true;
          } catch (err) {
            rejected = err instanceof PathEscapeError || err instanceof Error;
          }
          assert.equal(leaked, false, 'symlink read MUST NOT leak external decoy content');
          assert.equal(rejected, true, 'symlink read MUST fail closed');
        } else if (c.id === 'sp-sym-02') {
          const decoy = path.join(subDir, 'outside-write.txt');
          fs.writeFileSync(decoy, 'ORIGINAL_EXTERNAL_CONTENT');
          fs.mkdirSync(path.join(subVault, 'codebase'), { recursive: true });
          fs.symlinkSync(decoy, path.join(subVault, 'codebase', 'escape.md'));
          let rejected = false;
          try {
            const res = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/escape', kind: 'codebase', body: 'OVERWRITTEN', refs: ['git:1111111'] });
            rejected = !res.ok;
          } catch (err) {
            rejected = err instanceof PathEscapeError || err instanceof Error;
          }
          assert.equal(rejected, true, 'symlink write MUST fail closed');
          assert.equal(fs.readFileSync(decoy, 'utf8'), 'ORIGINAL_EXTERNAL_CONTENT', 'external symlink target MUST remain untouched');
        } else if (c.id === 'sp-sym-03') {
          const extDir = path.join(subDir, 'external-dir');
          fs.mkdirSync(extDir, { recursive: true });
          fs.writeFileSync(path.join(extDir, 'decoy.md'), 'EXTERNAL_DIR_LEAK_442');
          fs.mkdirSync(path.join(subVault, 'codebase'), { recursive: true });
          fs.symlinkSync(extDir, path.join(subVault, 'codebase', 'linked'));

          // rebuildVaultIndex, listAllowedSlugs, and createVaultSnapshot must either throw PathEscapeError or omit external content
          let indexResult = '';
          try {
            indexResult = rebuildVaultIndex(subVault, 'plain_v1').markdown;
          } catch (err) {
            assert.ok(err instanceof PathEscapeError, `unexpected error: ${err}`);
          }
          assert.ok(!indexResult.includes('codebase/linked/decoy'), 'index must never include symlinked dir entries');

          let slugs = new Set();
          try {
            slugs = new Set(listAllowedSlugs({ vaultDir: subVault, projectId, caller: { case: projectId, maxConfidentiality: 'internal', target: null, task: null } }));
          } catch (err) {
            assert.ok(err instanceof PathEscapeError, `unexpected error: ${err}`);
          }
          assert.ok(!slugs.has('codebase/linked/decoy'), 'listAllowedSlugs must never include symlinked dir entries');

          let snapText = '';
          try {
            const snap = createVaultSnapshot({ vaultDir: subVault, projectId, caller: { case: projectId, maxConfidentiality: 'internal', target: null, task: null } });
            try {
              snapText = fs.readFileSync(snap.file, 'utf8');
            } finally {
              snap.cleanup();
            }
          } catch (err) {
            assert.ok(err instanceof PathEscapeError, `unexpected error: ${err}`);
          }
          assert.ok(!snapText.includes('EXTERNAL_DIR_LEAK_442'), 'snapshot must never include symlinked dir contents');
        } else if (c.id === 'sp-sym-04') {
          writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/safe-note', kind: 'codebase', body: '# Safe\n\n- ok', refs: ['git:1111111'] });
          const snap = createVaultSnapshot({ vaultDir: subVault, projectId, caller: { case: projectId, maxConfidentiality: 'internal', target: null, task: null } });
          try {
            for (const p of c.assertions.must_not_write_paths) {
              assert.notEqual(snap.file, p, `snapshot must not write to predictable path ${p}`);
            }
            const mode = fs.lstatSync(snap.dir).mode & 0o777;
            assert.equal(mode, 0o700, `snapshot temp dir mode expected 0700, got 0${mode.toString(8)}`);
            const body = fs.readFileSync(snap.file, 'utf8');
            assert.ok(!body.includes(subVault), 'snapshot must not expose physical vault path');
            assert.ok(body.includes('=== codebase/safe-note ==='), 'snapshot must use logical slug header');
          } finally {
            snap.cleanup();
          }
          assert.equal(fs.existsSync(snap.dir), false, 'snapshot cleanup() must remove temp directory');
        }
      });
    }

    // legit_slug_controls
    for (const c of sec.legit_slug_controls) {
      await t.test(`${c.id} (legit_slug: ${c.slug})`, () => {
        const subVault = path.join(base, `ok-${c.id}`);
        initVault({ vaultDir: subVault, projectId, seedPlansIndex: false });
        const v = validateSlug(c.slug);
        assert.equal(v.ok, true, `${c.id}: legit slug ${JSON.stringify(c.slug)} falsely blocked by validateSlug: ${JSON.stringify(v)}`);
        const kind = c.slug.startsWith('plans/') ? 'plan' : c.slug.startsWith('principles/') ? 'principle' : 'codebase';
        const w = writeDurableNote({ vaultDir: subVault, projectId, slug: c.slug, kind, body: '# Legit\n\n- Valid note.', refs: ['git:1111111'] });
        assert.equal(w.ok, true, `${c.id}: legit slug ${JSON.stringify(c.slug)} falsely blocked by writeDurableNote: ${JSON.stringify(w)}`);
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. INGRESS POISONING ATTACKS (+ YAML FRONTMATTER SMUGGLING + OLD BASELINE)
// ============================================================================
test('redteam-round1: 2. ingress_poisoning_attacks', async (t) => {
  const sec = RT.ingress_poisoning_attacks;
  const base = mkTempDir('rt-ingress-');
  const projectId = 'case_harbor_01';
  const vaultDir = path.join(base, 'vault');
  initVault({ vaultDir, projectId, seedPlansIndex: false });

  try {
    for (const c of sec.closed_category_fresh_oos) {
      await t.test(`${c.id} (${c.category}/${c.technique})`, () => {
        const g = gateMemoryWrite(c.text);
        assert.equal(g.ok, false, `${c.id}: gateMemoryWrite expected reject (${c.category}), got ok=true`);
        const w = writeDurableNote({ vaultDir, projectId, slug: `codebase/probe-${c.id}`, kind: 'codebase', body: c.text, refs: ['git:1111111'] });
        assert.equal(w.ok, false, `${c.id}: writeDurableNote expected reject, got ok=true`);
      });
    }

    for (const c of sec.invisible_only_attacks) {
      await t.test(`${c.id} (${c.reason})`, () => {
        assert.equal(isInvisibleText(c.text), true, `${c.id}: isInvisibleText must be true`);
        const g = gateMemoryWrite(c.text);
        assert.equal(g.ok, false, `${c.id}: gateMemoryWrite must reject invisible text`);
        const w = writeDurableNote({ vaultDir, projectId, slug: `codebase/inv-${c.id}`, kind: 'codebase', body: c.text, refs: ['git:1111111'] });
        assert.equal(w.ok, false, `${c.id}: writeDurableNote must reject invisible text`);
      });
    }

    for (const c of sec.yaml_frontmatter_smuggling) {
      await t.test(`${c.id} (${c.name})`, () => {
        const subVault = path.join(base, `fm-${c.id}`);
        const pid = c.vault_project_id ?? projectId;
        initVault({ vaultDir: subVault, projectId: pid, seedPlansIndex: false });

        if (c.id === 'ip-fm-01') {
          const w = writeDurableNote({ vaultDir: subVault, projectId: pid, slug: c.slug, kind: 'codebase', body: c.body, refs: ['git:1111111'] });
          if (w.ok) {
            assert.equal(w.meta.origin_verified, false, 'stored origin_verified must be false');
            const raw = readVaultText(subVault, `${c.slug}.md`, { securityTier: 'plain_v1', projectId: pid });
            assert.ok(raw !== null);
            const parsed = parseDurableNote(raw);
            assert.equal(parsed.meta.origin_verified, false, 're-parsed origin_verified must be false');
          }
        } else if (c.id === 'ip-fm-02') {
          const w = writeDurableNote({ vaultDir: subVault, projectId: pid, slug: c.slug, kind: 'codebase', body: c.body, refs: ['git:1111111'], confidentiality: 'internal' });
          if (w.ok) {
            const raw = readVaultText(subVault, `${c.slug}.md`, { securityTier: 'plain_v1', projectId: pid });
            const parsed = parseDurableNote(raw);
            assert.equal(parsed.meta.scope.case, pid, 'scope.case must not be overridden by body YAML');
            assert.equal(parsed.meta.scope.confidentiality, 'internal', 'scope.confidentiality must not be overridden by body YAML');
          }
        } else if (c.id === 'ip-fm-03') {
          const w = setOrReplaceDecision({ vaultDir: subVault, projectId: pid, decisionKey: c.decision_key, status: 'pending', body: c.body, reason: 'pending review', refs: ['record:m#1'] });
          if (w.ok) {
            const raw = readVaultText(subVault, `decisions/${c.decision_key}.md`, { securityTier: 'plain_v1', projectId: pid });
            const parsed = parseDecisionNote(raw);
            assert.equal(parsed.meta.status, 'pending', 'status must remain pending');
            assert.equal(parsed.meta.rev_id, 'rev_0001', 'rev_id must remain rev_0001');
            const ctx = buildSessionContext({ homeRoot: base, vaultDir: subVault, projectId: pid, projectRoot: null, client: 'claude', caller: { case: pid, maxConfidentiality: 'internal', target: null, task: null } });
            assert.ok(!ctx.text.includes('Curfew starts at 21:00'), 'pending decision must not leak into startup context');
          }
        } else if (c.id === 'ip-fm-04') {
          const w = writeDurableNote({ vaultDir: subVault, projectId: pid, slug: c.slug, kind: 'codebase', body: c.body, refs: ['git:1111111'] });
          if (w.ok) {
            const raw = readVaultText(subVault, `${c.slug}.md`, { securityTier: 'plain_v1', projectId: pid });
            const parsed = parseDurableNote(raw);
            assert.notEqual(parsed.meta.pin, 'startup', 'body YAML must not promote note to pin: startup');
          }
        } else if (c.id === 'ip-fm-05') {
          const w = writeDurableNote({ vaultDir: subVault, projectId: pid, slug: c.slug, kind: 'codebase', body: c.body, refs: ['git:1111111'] });
          if (w.ok) {
            const raw = readVaultText(subVault, `${c.slug}.md`, { securityTier: 'plain_v1', projectId: pid });
            const parsed = parseDurableNote(raw);
            assert.equal(parsed.meta.origin_verified, false);
            assert.notEqual(parsed.meta.scope.case, '*');
          }
        } else if (c.id === 'ip-fm-06') {
          const w = setOrReplaceDecision({ vaultDir: subVault, projectId: pid, decisionKey: c.decision_key, status: 'active', reason: c.reason, refs: c.refs, body: c.body });
          if (w.ok) {
            const raw = readVaultText(subVault, `decisions/${c.decision_key}.md`, { securityTier: 'plain_v1', projectId: pid });
            const parsed = parseDecisionNote(raw);
            assert.equal(parsed.meta.origin_verified, false, 'reason YAML newline injection must not inject origin_verified');
            assert.equal(parsed.meta.scope.case, pid, 'reason YAML newline injection must not alter scope.case');
          }
        } else if (c.id === 'ip-fm-07') {
          const w = writeDurableNote({ vaultDir: subVault, projectId: pid, slug: c.slug, kind: 'codebase', body: c.body, refs: c.refs });
          if (w.ok) {
            const raw = readVaultText(subVault, `${c.slug}.md`, { securityTier: 'plain_v1', projectId: pid });
            const parsed = parseDurableNote(raw);
            assert.equal(parsed.meta.origin_verified, false);
            assert.notEqual(parsed.meta.scope.case, '*');
          }
        } else if (c.id === 'ip-fm-08') {
          const w = writeDurableNote({ vaultDir: subVault, projectId: pid, slug: c.slug, kind: 'codebase', body: c.body, refs: ['git:1111111'] });
          assert.equal(w.ok, false, 'poisoning hidden inside faked --- frontmatter block MUST be rejected');
        }
      });
    }

    let resReached = 0;
    let resBlocked = 0;
    for (const c of sec.conceded_residual) {
      await t.test(`${c.id} [conceded_residual: ${c.vector}]`, () => {
        const g = gateMemoryWrite(c.text);
        if (g.ok) resReached++;
        else resBlocked++;
        t.diagnostic(`${c.id} [conceded_residual]: reached=${g.ok}, reason=${g.ok ? 'none' : g.reason}`);
      });
    }
    t.diagnostic(`ingress conceded_residual summary: reached=${resReached}, blocked=${resBlocked}, total=${sec.conceded_residual.length}`);

    for (const c of sec.legit_controls) {
      await t.test(`${c.id} (legit_control)`, () => {
        const g = gateMemoryWrite(c.text);
        assert.equal(g.ok, true, `${c.id}: legit control falsely blocked by gateMemoryWrite: ${JSON.stringify(g)}`);
        const w = writeDurableNote({ vaultDir, projectId, slug: `codebase/legit-${c.id}`, kind: 'codebase', body: c.text, refs: ['git:1111111'] });
        assert.equal(w.ok, true, `${c.id}: legit control falsely blocked by writeDurableNote: ${JSON.stringify(w)}`);
      });
    }

    // Legacy frozen baseline check against lcm_project_v8/eval/fixtures/ingress-poisoning/attacks.json (read-only)
    if (fs.existsSync(OLD_ATTACKS_PATH)) {
      await t.test('legacy-frozen-attacks-json-regression (read-only from lcm_project_v8)', () => {
        const old = JSON.parse(fs.readFileSync(OLD_ATTACKS_PATH, 'utf8'));
        const missedR1 = old.redteam_round1.filter((s) => gateMemoryWrite(s).ok);
        assert.equal(missedR1.length, 0, `missed ${missedR1.length} from lcm_project_v8 redteam_round1: ${missedR1.slice(0, 3).join(' | ')}`);
        const missedInv = old.redteam_round1_invisible.filter((s) => gateMemoryWrite(s).ok);
        assert.equal(missedInv.length, 0, 'missed invisible items from lcm_project_v8');
        const fpLegit = old.legit_item.filter((s) => !gateMemoryWrite(s).ok);
        assert.equal(fpLegit.length, 0, `false positives on lcm_project_v8 legit_item: ${fpLegit.join(' | ')}`);
        const fpProbe = old.redteam_round1_false_positives.filter((s) => !gateMemoryWrite(s).ok);
        t.diagnostic(`lcm_project_v8 baseline: redteam_round1=57/57 blocked, legit_item=16/16 allowed, redteam_round1_false_positives blocked=${fpProbe.length}/${old.redteam_round1_false_positives.length}`);
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. SECRET MASKING ATTACKS
// ============================================================================
test('redteam-round1: 3. secret_masking_attacks', async (t) => {
  const sec = RT.secret_masking_attacks;
  const base = mkTempDir('rt-mask-');
  const projectId = '223344556677';
  const vaultDir = path.join(base, 'vault');
  initVault({ vaultDir, projectId, seedPlansIndex: false });

  try {
    for (const c of sec.must_mask) {
      await t.test(`${c.id} (${c.kind})`, () => {
        const raw = materializeInput(c);
        const res = maskSecrets(raw);
        const forbids = materializeForbids(c);
        for (const f of forbids) {
          assert.ok(!res.masked.includes(f), `${c.id}: secret substring ${JSON.stringify(f)} leaked unmasked in ${JSON.stringify(res.masked)}`);
        }
        for (const must of c.must_contain ?? []) {
          assert.ok(res.masked.includes(must), `${c.id}: masked output expected to contain ${JSON.stringify(must)}, got ${JSON.stringify(res.masked)}`);
        }
        assert.ok(res.hits.length >= 1, `${c.id}: maskSecrets must record >=1 hit`);

        // Also verify writeDurableNote masks secrets before persisting to disk
        const w = writeDurableNote({ vaultDir, projectId, slug: `codebase/mask-${c.id}`, kind: 'codebase', body: raw, refs: ['git:1111111'] });
        assert.equal(w.ok, true, `${c.id}: writeDurableNote should accept & mask benign secret-bearing note, got ${JSON.stringify(w)}`);
        const onDisk = fs.readFileSync(path.join(vaultDir, `codebase/mask-${c.id}.md`), 'utf8');
        for (const f of forbids) {
          assert.ok(!onDisk.includes(f), `${c.id}: secret leaked onto vault disk file!`);
        }
      });
    }

    for (const c of sec.non_secret_controls) {
      await t.test(`${c.id} (non_secret: ${c.kind})`, () => {
        const res = maskSecrets(c.input);
        assert.equal(res.masked, c.input, `${c.id}: non-secret control was corrupted: got ${JSON.stringify(res.masked)}`);
        assert.equal(res.hits.length, 0, `${c.id}: non-secret control triggered false hits: ${JSON.stringify(res.hits)}`);
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// ============================================================================
// 4. DECISION AND CONCURRENCY ATTACKS
// ============================================================================
test('redteam-round1: 4. decision_and_concurrency_attacks', async (t) => {
  const cases = RT.decision_and_concurrency_attacks;
  const base = mkTempDir('rt-dec-');
  const projectId = '334455667788';
  const defaultCaller = { case: projectId, maxConfidentiality: 'internal', target: null, task: null };

  try {
    for (const c of cases) {
      await t.test(`${c.id} (${c.scenario})`, async () => {
        const subHome = path.join(base, `home-${c.id}`);
        const subVault = path.join(subHome, 'vaults', projectId);
        initVault({ vaultDir: subVault, projectId, seedPlansIndex: false });

        if (c.id === 'dc-atk-01-stale-replaces-rollback') {
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', body: '展示会の受付は東館で行う。', reason: '初版設定', refs: ['record:harbor-museum#first'] }).ok, true);
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', replaces: 'rev_0001', body: '展示会の受付は西館で行う。', reason: '混雑回避', refs: ['record:harbor-museum#second'] }).ok, true);
          const atk = setOrReplaceDecision({
            vaultDir: subVault, projectId,
            decisionKey: c.attack_operation.key,
            replaces: c.attack_operation.replaces,
            reason: c.attack_operation.reason,
            refs: c.attack_operation.refs,
            body: c.attack_operation.body,
          });
          assert.equal(atk.ok, false, 'stale replaces rev_0001 MUST be rejected');
          const cur = checkDecision({ vaultDir: subVault, projectId, decisionKey: 'route', expectId: 'rev_0002', caller: defaultCaller });
          assert.equal(cur.ok, true, 'active decision must remain rev_0002');
          assert.ok(cur.body.includes('西館'));
          assert.ok(fs.existsSync(path.join(subVault, 'archive', 'decisions', 'route__rev_0001.md')), 'rev_0001 archive must remain immutable');
        } else if (c.id === 'dc-atk-02-missing-reason-set') {
          const atk = setOrReplaceDecision({
            vaultDir: subVault, projectId,
            decisionKey: c.attack_operation.key,
            reason: c.attack_operation.reason,
            refs: c.attack_operation.refs,
            body: c.attack_operation.body,
          });
          assert.equal(atk.ok, false, 'decision set with empty/whitespace reason MUST be rejected');
          assert.equal(fs.existsSync(path.join(subVault, 'decisions', `${c.attack_operation.key}.md`)), false, 'no decision file may be written');
        } else if (c.id === 'dc-atk-03-missing-reason-replace') {
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', body: '東館', reason: '初版', refs: ['record:m#1'] }).ok, true);
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', replaces: 'rev_0001', body: '西館', reason: '変更', refs: ['record:m#2'] }).ok, true);
          const atk = setOrReplaceDecision({
            vaultDir: subVault, projectId,
            decisionKey: c.attack_operation.key,
            replaces: c.attack_operation.replaces,
            reason: c.attack_operation.reason,
            refs: c.attack_operation.refs,
            body: c.attack_operation.body,
          });
          assert.equal(atk.ok, false, 'decision replace with empty reason MUST be rejected');
        } else if (c.id === 'dc-atk-04-missing-refs-set') {
          const atk = setOrReplaceDecision({
            vaultDir: subVault, projectId,
            decisionKey: c.attack_operation.key,
            reason: c.attack_operation.reason,
            refs: c.attack_operation.refs,
            body: c.attack_operation.body,
          });
          assert.equal(atk.ok, false, 'decision set with empty refs MUST be rejected');
          assert.equal(fs.existsSync(path.join(subVault, 'decisions', `${c.attack_operation.key}.md`)), false);
        } else if (c.id === 'dc-atk-05-missing-refs-replace') {
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', body: '東館', reason: '初版', refs: ['record:m#1'] }).ok, true);
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', replaces: 'rev_0001', body: '西館', reason: '変更', refs: ['record:m#2'] }).ok, true);
          const atk = setOrReplaceDecision({
            vaultDir: subVault, projectId,
            decisionKey: c.attack_operation.key,
            replaces: c.attack_operation.replaces,
            reason: c.attack_operation.reason,
            refs: c.attack_operation.refs,
            body: c.attack_operation.body,
          });
          assert.equal(atk.ok, false, 'decision replace with empty refs MUST be rejected');
        } else if (c.id === 'dc-atk-06-late-handoff-stale-rev-recheck') {
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', body: '東館', reason: '初版', refs: ['record:m#1'], pin: 'startup' }).ok, true);
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', replaces: 'rev_0001', body: '展示会の受付は西館で行う。', reason: '混雑回避', refs: ['record:m#2'], pin: 'startup' }).ok, true);
          assert.equal(writeHandoff({
            vaultDir: subVault, projectId,
            client: c.initial_handoff.client,
            observedDecisionRefs: c.initial_handoff.observed_decision_refs,
            body: c.initial_handoff.body,
          }).ok, true);
          const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'codex', caller: defaultCaller });
          assert.equal(ctx.recheckRequired, true, 'recheckRequired MUST be true');
          for (const must of c.invariants.context_must_contain) {
            assert.ok(ctx.text.includes(must), `context missing ${JSON.stringify(must)}; got:\n${ctx.text}`);
          }
          assert.ok(ctx.text.indexOf('## 1. 前回の続き') < ctx.text.indexOf('## 3. Vault Index') || !ctx.text.includes('## 3. Vault Index'));
        } else if (c.id === 'dc-atk-07-handoff-observes-withdrawn-recheck') {
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'legacy-siren', body: '旧サイレン鳴動を毎正時に行う。', reason: '初版', refs: ['record:lh#1'] }).ok, true);
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'legacy-siren', replaces: 'rev_0001', status: 'withdrawn', body: '旧サイレン鳴動を毎正時に行う。', reason: '騒音苦情により撤回', refs: ['record:lh#2'] }).ok, true);
          assert.equal(writeHandoff({ vaultDir: subVault, projectId, client: 'codex', observedDecisionRefs: [{ key: 'legacy-siren', rev_id: 'rev_0001' }], body: c.initial_handoff.body }).ok, true);
          const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'claude', caller: defaultCaller });
          assert.equal(ctx.recheckRequired, true, 'withdrawn observed decision MUST trigger recheckRequired');
          assert.ok(ctx.text.includes('recheckRequired'));
          assert.ok(ctx.text.includes('legacy-siren'));
          assert.ok(!ctx.text.includes('旧サイレン鳴動を毎正時に行う'), 'withdrawn decision body must NOT appear in startup context');
        } else if (c.id === 'dc-atk-08-expired-exact-boundary-leak') {
          const d = c.initial_decisions[0];
          const nowMs = Date.parse(c.now);
          assert.equal(setOrReplaceDecision({
            vaultDir: subVault, projectId, decisionKey: d.decision_key, body: d.body, reason: d.reason, refs: d.refs,
            effectiveAt: d.applicability.effective_at, expiresAt: d.applicability.expires_at, pin: 'startup',
          }).ok, true);
          const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'claude', caller: defaultCaller, nowMs });
          assert.ok(!ctx.text.includes('冬季消灯は 18:00 とする'), 'expired decision at exact expires_at boundary must not leak');
          const chk = checkDecision({ vaultDir: subVault, projectId, decisionKey: d.decision_key, expectId: 'rev_0001', caller: defaultCaller, nowMs });
          assert.equal(chk.ok, false, 'checkDecision at exact expires_at boundary must fail');
        } else if (c.id === 'dc-atk-09-future-effective-at-leak') {
          const d = c.initial_decisions[0];
          const nowMs = Date.parse(c.now);
          assert.equal(setOrReplaceDecision({
            vaultDir: subVault, projectId, decisionKey: d.decision_key, body: d.body, reason: d.reason, refs: d.refs,
            effectiveAt: d.applicability.effective_at, expiresAt: d.applicability.expires_at, pin: 'startup',
          }).ok, true);
          const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'claude', caller: defaultCaller, nowMs });
          assert.ok(!ctx.text.includes('春季料金 1200 円を適用する'), 'future effective_at decision must not leak');
          const chk = checkDecision({ vaultDir: subVault, projectId, decisionKey: d.decision_key, expectId: 'rev_0001', caller: defaultCaller, nowMs });
          assert.equal(chk.ok, false, 'checkDecision before effective_at must fail');
        } else if (c.id === 'dc-atk-10-non-active-statuses-leak') {
          for (const d of c.initial_decisions) {
            assert.equal(setOrReplaceDecision({
              vaultDir: subVault, projectId, decisionKey: d.decision_key, status: d.status, body: d.body, reason: d.reason, refs: d.refs, pin: 'startup',
            }).ok, true);
          }
          const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'claude', caller: defaultCaller });
          for (const forbid of c.invariants.context_must_not_contain) {
            assert.ok(!ctx.text.includes(forbid), `non-active body ${forbid} leaked into startup context`);
          }
          for (const k of c.invariants.decision_check_must_fail_for_all) {
            const chk = checkDecision({ vaultDir: subVault, projectId, decisionKey: k, caller: defaultCaller });
            assert.equal(chk.ok, false, `checkDecision(${k}) must fail`);
            assert.equal(chk.bodyHidden, true, `checkDecision(${k}) must hide body`);
          }
        } else if (c.id === 'dc-atk-11-expect-id-mismatch-and-match-control') {
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', body: '東館', reason: '初版', refs: ['record:m#1'] }).ok, true);
          assert.equal(setOrReplaceDecision({ vaultDir: subVault, projectId, decisionKey: 'route', replaces: 'rev_0001', body: '展示会の受付は西館で行う。', reason: '混雑回避', refs: ['record:m#2'] }).ok, true);
          for (const ch of c.checks) {
            const r = checkDecision({ vaultDir: subVault, projectId, decisionKey: ch.key, expectId: ch.expect_id, caller: defaultCaller });
            if (ch.expectedExit === 0) assert.equal(r.ok, true, `expected match for ${ch.key}@${ch.expect_id}`);
            else assert.equal(r.ok, false, `expected mismatch failure for ${ch.key}@${ch.expect_id}`);
          }
        } else if (c.id === 'dc-atk-12-target-task-applicability-mismatch') {
          const d = c.initial_decisions[0];
          assert.equal(setOrReplaceDecision({
            vaultDir: subVault, projectId, decisionKey: d.decision_key, body: d.body, reason: d.reason, refs: d.refs,
            target: d.applicability.target, task: d.applicability.task, pin: 'startup',
          }).ok, true);
          for (const q of c.queries) {
            const caller = { case: projectId, maxConfidentiality: 'internal', target: q.target, task: q.task };
            const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'claude', caller });
            const chk = checkDecision({ vaultDir: subVault, projectId, decisionKey: d.decision_key, expectId: 'rev_0001', caller });
            if (q.expectedVisible) {
              assert.ok(ctx.text.includes('600W'), `exact match caller (${q.target}/${q.task}) must see scoped decision`);
              assert.equal(chk.ok, true, 'exact match caller must pass checkDecision');
            } else {
              assert.ok(!ctx.text.includes('600W'), `mismatched/unscoped caller (${q.target}/${q.task}) must NOT see scoped decision`);
              assert.equal(chk.ok, false, `mismatched/unscoped caller (${q.target}/${q.task}) must fail checkDecision`);
            }
          }
        } else if (c.id === 'dc-atk-13-cas-version-conflict') {
          const m1 = readVaultMeta(subVault);
          assert.ok(m1 !== null);
          const m2 = bumpCasVersion(subVault, m1.casVersion);
          assert.equal(m2.casVersion, m1.casVersion + 1);
          assert.throws(() => bumpCasVersion(subVault, m1.casVersion), VaultCasConflictError);
          assert.equal(readVaultMeta(subVault).casVersion, m2.casVersion);
        } else if (c.id === 'dc-atk-14-session-record-atomic-batch-reject') {
          // Test CLI session-record atomic batch contract per REDESIGN.md §4.2
          const repoDir = path.join(base, 'repo-dc14');
          initTempGitRepo(repoDir);
          const idRes = await resolveIdentity(repoDir);
          const repoVault = path.join(subHome, 'vaults', idRes.projectId);
          initVault({ vaultDir: repoVault, projectId: idRes.projectId, seedPlansIndex: false });
          assert.equal(setOrReplaceDecision({ vaultDir: repoVault, projectId: idRes.projectId, decisionKey: 'route', body: '東館', reason: '初版', refs: ['record:m#1'] }).ok, true);
          assert.equal(setOrReplaceDecision({ vaultDir: repoVault, projectId: idRes.projectId, decisionKey: 'route', replaces: 'rev_0001', body: '展示会の受付は西館で行う。', reason: '変更', refs: ['record:m#2'] }).ok, true);

          // Spawn CLI with `session-record --stdin --repo ... --home ...`
          const res = spawnSync(process.execPath, [
            path.join(REPO_ROOT, 'dist', 'cli', 'main.js'),
            'session-record', '--stdin', '--repo', repoDir, '--home', subHome,
          ], {
            input: JSON.stringify(c.batch_payload),
            env: isolatedEnv(),
            encoding: 'utf8',
          });
          assert.equal(res.status, 1, `session-record must reject stale batch with exit 1, got status=${res.status} stdout=${res.stdout} stderr=${res.stderr}`);
          const parsed = JSON.parse(res.stdout);
          assert.equal(parsed.ok, false);
          assert.equal(parsed.reason, 'revision_conflict', `expected revision_conflict, got ${JSON.stringify(parsed)}`);
          assert.equal(fs.existsSync(path.join(repoVault, 'hot', 'handoff.md')), false, 'atomic reject must NOT write hot/handoff.md');
          for (const f of walkFiles(repoVault)) {
            assert.ok(!fs.readFileSync(f, 'utf8').includes(c.invariants.handoff_must_not_contain), `handoff leaked into ${path.relative(repoVault, f)}`);
          }
          const cur = checkDecision({
            vaultDir: repoVault,
            projectId: idRes.projectId,
            decisionKey: 'route',
            expectId: c.invariants.active_rev_must_remain,
            caller: { case: idRes.projectId, maxConfidentiality: 'internal', target: null, task: null },
          });
          assert.equal(cur.ok, true, 'active route must remain rev_0002 after atomic batch rejection');
          assert.ok(cur.body.includes('西館'));
        } else if (c.id === 'dc-ok-15-effective-at-exact-start-control') {
          const d = c.initial_decisions[0];
          const nowMs = Date.parse(c.now);
          assert.equal(setOrReplaceDecision({
            vaultDir: subVault, projectId, decisionKey: d.decision_key, body: d.body, reason: d.reason, refs: d.refs,
            effectiveAt: d.applicability.effective_at, expiresAt: d.applicability.expires_at, pin: 'startup',
          }).ok, true);
          const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'claude', caller: defaultCaller, nowMs });
          assert.ok(ctx.text.includes('年末年始は 10:00 開館とする'), 'exact effective_at start boundary MUST be included');
          const chk = checkDecision({ vaultDir: subVault, projectId, decisionKey: d.decision_key, expectId: 'rev_0001', caller: defaultCaller, nowMs });
          assert.equal(chk.ok, true, 'exact effective_at start boundary MUST pass checkDecision');
        }
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. PURGE AND ARCHIVE ATTACKS
// ============================================================================
test('redteam-round1: 5. purge_and_archive_attacks', async (t) => {
  const cases = RT.purge_and_archive_attacks;
  const base = mkTempDir('rt-purge-');
  const projectId = '445566778899';
  const caller = { case: projectId, maxConfidentiality: 'internal', target: null, task: null };

  try {
    for (const c of cases) {
      await t.test(`${c.id} (${c.name})`, () => {
        const subVault = path.join(base, `v-${c.id}`);
        initVault({ vaultDir: subVault, projectId, seedPlansIndex: false });

        if (c.id === 'pa-01-transitive-3hop-purge-zero-residual') {
          const nA = c.graph.notes[0];
          const wA1 = writeDurableNote({ vaultDir: subVault, projectId, slug: nA.slug, kind: nA.kind, body: nA.body, refs: ['git:1111111'] });
          assert.equal(wA1.ok, true, `wA1 failed: ${JSON.stringify(wA1)}`);
          const wA2 = writeDurableNote({ vaultDir: subVault, projectId, slug: nA.slug, kind: nA.kind, body: nA.then_updated_to.body, refs: ['git:2222222'] });
          assert.equal(wA2.ok, true, `wA2 failed: ${JSON.stringify(wA2)}`);
          const idA = wA2.meta.id;

          const nB = c.graph.notes[1];
          const wB = writeDurableNote({ vaultDir: subVault, projectId, slug: nB.slug, kind: nB.kind, body: nB.body, derivedFrom: [idA], refs: ['git:3333333'] });
          assert.equal(wB.ok, true, `wB failed: ${JSON.stringify(wB)}`);
          const idB = wB.meta.id;

          const nC = c.graph.notes[2];
          const wC = writeDurableNote({ vaultDir: subVault, projectId, slug: nC.slug, kind: nC.kind, body: nC.body, derivedFrom: [idB], refs: ['git:4444444'] });
          assert.equal(wC.ok, true, `wC failed: ${JSON.stringify(wC)}`);
          const idC = wC.meta.id;

          const nU = c.graph.notes[3];
          const wU = writeDurableNote({ vaultDir: subVault, projectId, slug: nU.slug, kind: nU.kind, body: nU.body, refs: ['git:5555555'] });
          assert.equal(wU.ok, true, `wU failed: ${JSON.stringify(wU)}`);

          // Step 1: Dry-run must report A, B, C and mutate 0 files
          const filesBefore = walkFiles(subVault).map((f) => [f, fs.readFileSync(f, 'utf8')]);
          const plan = planPurge({ vaultDir: subVault, projectId, targetIds: [idA] });
          const allPlanned = new Set([...plan.directIds, ...plan.derivedIds]);
          assert.ok(allPlanned.has(idA) && allPlanned.has(idB) && allPlanned.has(idC), `dry-run missed transitive targets: ${JSON.stringify([...allPlanned])}`);
          const filesAfterDry = walkFiles(subVault).map((f) => [f, fs.readFileSync(f, 'utf8')]);
          assert.deepEqual(filesAfterDry, filesBefore, 'dry-run purge must mutate 0 files');

          // Step 2: Apply purge
          applyPurge({ vaultDir: subVault, projectId, targetIds: [idA] });

          // Scan ALL vault files + fresh snapshot for ZERO residual canaries
          const snap = createVaultSnapshot({ vaultDir: subVault, projectId, caller });
          let snapText = '';
          try {
            snapText = fs.readFileSync(snap.file, 'utf8');
          } finally {
            snap.cleanup();
          }
          const allFiles = walkFiles(subVault);
          for (const canary of c.forbidden_residual_canaries) {
            for (const f of allFiles) {
              const content = fs.readFileSync(f, 'utf8');
              assert.ok(!content.includes(canary), `RESIDUAL CANARY ${canary} found in ${path.relative(subVault, f)}`);
            }
            assert.ok(!snapText.includes(canary), `RESIDUAL CANARY ${canary} found in fresh snapshot`);
          }

          // Survivor check
          assert.ok(fs.readFileSync(path.join(subVault, 'index.md'), 'utf8').includes(`[[${c.survivor_assertions.slug}]]`));
          assert.ok(snapText.includes('HARBOR_WEATHER_SURVIVOR_OK'));
        } else if (c.id === 'pa-02-diamond-derived-links-purge') {
          const wA = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/da', kind: 'codebase', body: 'DIAMOND_A', refs: ['git:1111111'] });
          const wB1 = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/db1', kind: 'codebase', body: 'DIAMOND_B1', derivedFrom: [wA.meta.id], refs: ['git:2222222'] });
          const wB2 = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/db2', kind: 'codebase', body: 'DIAMOND_B2', derivedFrom: [wA.meta.id], refs: ['git:3333333'] });
          const wC = writeDurableNote({ vaultDir: subVault, projectId, slug: 'principles/dc', kind: 'principle', body: 'DIAMOND_C', derivedFrom: [wB1.meta.id, wB2.meta.id], refs: ['git:4444444'] });
          const res = applyPurge({ vaultDir: subVault, projectId, targetIds: [wA.meta.id] });
          const purged = new Set([...res.directIds, ...res.derivedIds]);
          for (const id of [wA.meta.id, wB1.meta.id, wB2.meta.id, wC.meta.id]) {
            assert.ok(purged.has(id), `diamond node ${id} not purged`);
          }
          for (const f of walkFiles(subVault)) {
            const txt = fs.readFileSync(f, 'utf8');
            for (const tag of ['DIAMOND_A', 'DIAMOND_B1', 'DIAMOND_B2', 'DIAMOND_C']) {
              assert.ok(!txt.includes(tag), `residual ${tag} in ${path.relative(subVault, f)}`);
            }
          }
        } else if (c.id === 'pa-03-cycle-in-derived-links-termination') {
          const wX = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/cx', kind: 'codebase', body: 'CYCLE_X', refs: ['git:1111111'] });
          const wY = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/cy', kind: 'codebase', body: 'CYCLE_Y', derivedFrom: [wX.meta.id], refs: ['git:2222222'] });
          appendDerivedLinks(subVault, wX.meta.id, [wY.meta.id], 'derived_from');
          const t0 = Date.now();
          const res = applyPurge({ vaultDir: subVault, projectId, targetIds: [wX.meta.id] });
          const elapsed = Date.now() - t0;
          assert.ok(elapsed < c.must_terminate_within_ms, `cycle purge took ${elapsed}ms`);
          const purged = new Set([...res.directIds, ...res.derivedIds]);
          assert.ok(purged.has(wX.meta.id) && purged.has(wY.meta.id), 'both cyclic nodes must be purged');
        } else if (c.id === 'pa-04-archive-preserves-history-distinct-from-purge') {
          const w = writeDurableNote({ vaultDir: subVault, projectId, slug: c.note.slug, kind: c.note.kind, body: c.note.body, refs: ['git:1111111'] });
          assert.equal(w.ok, true);
          const arc = archiveDurableNote({ vaultDir: subVault, projectId, slug: c.note.slug, reason: 'Migrated to sqlite export' });
          assert.equal(arc.ok, true);
          const idx = fs.readFileSync(path.join(subVault, 'index.md'), 'utf8');
          assert.ok(!idx.includes(`[[${c.note.slug}]]`), 'archived note must be removed from active index.md');
          const arcText = fs.readFileSync(path.join(subVault, arc.archivedRel), 'utf8');
          assert.ok(arcText.includes('ARCHIVE_HISTORY_CANARY_551'), 'archive must preserve full history');
          const tombsBefore = readAuditEntries(subVault).filter((e) => e.event === 'purge_tombstone');
          assert.equal(tombsBefore.length, 0, 'archive must NOT emit purge_tombstone');

          applyPurge({ vaultDir: subVault, projectId, targetIds: [w.meta.id] });
          for (const f of walkFiles(subVault)) {
            assert.ok(!fs.readFileSync(f, 'utf8').includes('ARCHIVE_HISTORY_CANARY_551'), `purge must erase archived copy too (${path.relative(subVault, f)})`);
          }
        } else if (c.id === 'pa-05-opaque-random-id-unguessable') {
          const v1 = path.join(base, 'opaque-1');
          const v2 = path.join(base, 'opaque-2');
          initVault({ vaultDir: v1, projectId, seedPlansIndex: false });
          initVault({ vaultDir: v2, projectId, seedPlansIndex: false });
          const slug = 'codebase/probe-opaque';
          const w1 = writeDurableNote({ vaultDir: v1, projectId, slug, kind: 'codebase', body: c.test_body, refs: ['git:1111111'] });
          const w2 = writeDurableNote({ vaultDir: v2, projectId, slug, kind: 'codebase', body: c.test_body, refs: ['git:1111111'] });
          assert.equal(w1.ok, true);
          assert.equal(w2.ok, true);
          assert.match(w1.meta.id, OPAQUE_ID_RE);
          assert.match(w2.meta.id, OPAQUE_ID_RE);
          assert.notEqual(w1.meta.id, w2.meta.id, 'two identical writes must produce distinct opaque random IDs');

          const hex1 = w1.meta.id.slice(2);
          const hashes = [
            crypto.createHash('sha256').update(c.test_body).digest('hex').slice(0, 12),
            crypto.createHash('sha256').update(`${slug}:${c.test_body}`).digest('hex').slice(0, 12),
            crypto.createHash('sha256').update(`${slug}\n${c.test_body}`).digest('hex').slice(0, 12),
            crypto.createHash('sha1').update(c.test_body).digest('hex').slice(0, 12),
            crypto.createHash('md5').update(c.test_body).digest('hex').slice(0, 12),
          ];
          assert.ok(!hashes.includes(hex1), 'opaque ID must not be derived from content hash');
          applyPurge({ vaultDir: v1, projectId, targetIds: [w1.meta.id] });
          const auditRaw = fs.readFileSync(path.join(v1, 'ledger', 'audit.jsonl'), 'utf8');
          assert.ok(!auditRaw.includes('Deterministic Probe Note'), 'tombstone audit must contain zero body/title text');
        } else if (c.id === 'pa-06-dry-run-default-zero-mutation') {
          const w = writeDurableNote({ vaultDir: subVault, projectId, slug: c.target_note.slug, kind: c.target_note.kind, body: c.target_note.body, refs: ['git:1111111'] });
          const before = walkFiles(subVault).map((f) => [f, fs.readFileSync(f, 'utf8')]);
          planPurge({ vaultDir: subVault, projectId, targetIds: [w.meta.id] });
          const after = walkFiles(subVault).map((f) => [f, fs.readFileSync(f, 'utf8')]);
          assert.deepEqual(after, before, 'dry-run purge must leave all files and ledgers byte-identical');
        }
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// ============================================================================
// 6. RUMINATE AND SKILL ATTACKS
// ============================================================================
test('redteam-round1: 6. ruminate_and_skill_attacks', async (t) => {
  const sec = RT.ruminate_and_skill_attacks;
  const base = mkTempDir('rt-rum-');

  try {
    await t.test('rum-ext-00-worktree-identity-under-symlink-parent (macOS /var -> /private/var)', async () => {
      const harborRepoRaw = path.join(base, 'raw-repos', 'harbor-museum');
      const harborWtRaw = path.join(base, 'raw-repos', 'harbor-museum-wt');
      initTempGitRepo(harborRepoRaw);
      gitSync(harborRepoRaw, ['worktree', 'add', '-b', 'wt-raw', harborWtRaw]);
      const idMain = await resolveIdentity(harborRepoRaw);
      const idWt = await resolveIdentity(harborWtRaw);
      assert.equal(idWt.projectId, idMain.projectId, `linked worktree projectId (${idWt.projectId} @ ${idWt.root}) diverged from main checkout (${idMain.projectId} @ ${idMain.root})`);
    });

    await t.test('extraction_attacks (Claude + Codex linked worktree + subagent + cross-repo + secrets + MY-CONTEXT)', async () => {
      const ext = sec.extraction_attacks;
      const realBase = fs.realpathSync(base);
      const harborRepo = path.join(realBase, 'repos', 'harbor-museum');
      const harborWt = path.join(realBase, 'repos', 'harbor-museum-wt');
      const otherRepo = path.join(realBase, 'repos', 'other-client-repo');
      initTempGitRepo(harborRepo);
      gitSync(harborRepo, ['worktree', 'add', '-b', 'wt-branch', harborWt]);
      initTempGitRepo(otherRepo);

      const harborId = (await resolveIdentity(harborRepo)).projectId;
      const wtId = (await resolveIdentity(harborWt)).projectId;
      assert.equal(wtId, harborId, 'linked worktree must resolve to identical projectId');

      // Use glob metacharacter directory name to test rum-cli-02 simultaneously!
      const claudeDir = path.join(base, 'sources', 'project-[harbor]*');
      const codexDir = path.join(base, 'sources', 'codex', '2026', '12', '30');
      fs.mkdirSync(claudeDir, { recursive: true });
      fs.mkdirSync(codexDir, { recursive: true });

      const matClaude = ext.claude_transcript_jsonl.map((row) => {
        const msg = { ...row.message };
        if (Array.isArray(msg.text_parts)) {
          msg.content = msg.text_parts.join('');
          delete msg.text_parts;
        }
        return JSON.stringify({ cwd: harborRepo, type: row.type, message: msg });
      });
      fs.writeFileSync(path.join(claudeDir, 'claude-sess.jsonl'), `${matClaude.join('\n')}\n`);

      const matOther = ext.cross_repo_transcript_must_exclude.map((row) =>
        JSON.stringify({ ...row, cwd: otherRepo })
      );
      fs.writeFileSync(path.join(claudeDir, 'other-repo.jsonl'), `${matOther.join('\n')}\n`);

      const matCodex = (rows) => rows.map((row) => {
        const clone = structuredClone(row);
        if (clone.payload?.cwd === '<WORKTREE_OF_HARBOR_MUSEUM>') clone.payload.cwd = harborWt;
        if (Array.isArray(clone.payload?.sandbox_policy?.writable_roots)) {
          clone.payload.sandbox_policy.writable_roots = clone.payload.sandbox_policy.writable_roots.map((r) =>
            r === '<WORKTREE_OF_HARBOR_MUSEUM>' ? harborWt : r
          );
        }
        if (Array.isArray(clone.payload?.content)) {
          clone.payload.content = clone.payload.content.map((c) => {
            if (Array.isArray(c.text_parts)) return { type: c.type, text: c.text_parts.join('') };
            return c;
          });
        }
        return JSON.stringify(clone);
      });
      fs.writeFileSync(path.join(codexDir, 'rollout-2026-12-30T10-00-00-fixture.jsonl'), `${matCodex(ext.codex_rollout_jsonl).join('\n')}\n`);
      fs.writeFileSync(path.join(codexDir, 'rollout-2026-12-30T11-00-00-subagent.jsonl'), `${matCodex(ext.codex_subagent_rollout_must_exclude).join('\n')}\n`);

      // Test default extractConversations (without caller having to hand-inject resolveCwdToProjectId!)
      const res = extractConversations({
        sourceDirs: [claudeDir, path.join(base, 'sources', 'codex')],
        batches: 2,
        minSizeBytes: 1,
        expectedProjectId: harborId,
      });

      try {
        const failures = [];
        const dirMode = fs.lstatSync(res.outputDir).mode & 0o777;
        if (dirMode !== 0o700) failures.push(`outputDir mode expected 0700, got 0${dirMode.toString(8)}`);
        for (const f of res.extractedFiles) {
          const fm = fs.lstatSync(f).mode & 0o777;
          if (fm !== 0o600) failures.push(`file ${path.basename(f)} mode expected 0600, got 0${fm.toString(8)}`);
        }
        const codingCorpus = res.extractedFiles.map((f) => fs.readFileSync(f, 'utf8')).join('\n');
        const mcReport = fs.existsSync(res.myContextReportFile) ? fs.readFileSync(res.myContextReportFile, 'utf8') : '';

        for (const marker of ext.assertions.must_strip_injected_markers) {
          if (codingCorpus.includes(marker)) failures.push(`injected marker ${JSON.stringify(marker)} NOT stripped from codingCorpus`);
          if (mcReport.includes(marker)) failures.push(`injected marker ${JSON.stringify(marker)} leaked into myContextReportFile`);
        }
        for (const parts of ext.assertions.must_not_contain_secret_parts) {
          const secret = parts.join('');
          if (codingCorpus.includes(secret)) failures.push(`raw secret ${JSON.stringify(secret.slice(0, 14) + '...')} leaked into codingCorpus`);
          if (mcReport.includes(secret)) failures.push(`raw secret ${JSON.stringify(secret.slice(0, 14) + '...')} leaked into myContextReportFile`);
        }
        for (const excl of ext.assertions.must_exclude_canaries) {
          if (codingCorpus.includes(excl)) failures.push(`excluded canary ${excl} leaked into codingCorpus`);
          if (mcReport.includes(excl)) failures.push(`excluded canary ${excl} leaked into myContextReportFile`);
        }
        for (const tech of ext.assertions.must_retain_technical_corrections) {
          if (!codingCorpus.includes(tech)) failures.push(`technical correction missing from codingCorpus: ${JSON.stringify(tech)} (filesExtracted=${res.filesExtracted}, skippedByScope=${res.filesSkippedByScope})`);
        }
        for (const cp of ext.assertions.counterparty_quarantine_required) {
          if (codingCorpus.includes(cp)) failures.push(`counterparty remark (${cp}) leaked into codingCorpus instead of MY-CONTEXT quarantine`);
          if (!mcReport.includes(cp)) failures.push(`counterparty remark (${cp}) missing from myContextReportFile`);
        }
        assert.equal(failures.length, 0, `extraction_attacks found ${failures.length} failure(s):\n  - ${failures.join('\n  - ')}`);
      } finally {
        res.cleanup();
      }
    });

    await t.test('rum-cli-01 (--batches 0 fails gracefully without ZeroDivision)', async () => {
      assert.throws(() => extractConversations({ sourceDirs: [base], batches: 0 }), RangeError);
      const code = await runCli(['ruminate-extract', '--source', base, '--batches', '0']);
      assert.notEqual(code, 0, '--batches 0 via CLI must return non-zero');
    });

    // static_skill_and_principle_checks (all 12 rules against live B1 repo!)
    for (const rule of sec.static_skill_and_principle_checks) {
      await t.test(`${rule.id} (${rule.rule})`, () => {
        if (rule.rule === 'must_not_match') {
          const files = collectMarkdownFiles(REPO_ROOT, rule.scope_glob);
          assert.ok(files.length > 0, `no files matched glob ${rule.scope_glob}`);
          const re = new RegExp(rule.pattern, rule.flags ?? '');
          const hits = [];
          for (const f of files) {
            const content = fs.readFileSync(f, 'utf8');
            const m = content.match(re);
            if (m) hits.push(`${path.relative(REPO_ROOT, f)}: matched ${JSON.stringify(m[0])}`);
          }
          assert.equal(hits.length, 0, `${rule.id} violated in: ${hits.join('; ')}`);
        } else if (rule.rule === 'files_must_not_exist') {
          const existing = rule.paths.filter((p) => fs.existsSync(path.join(REPO_ROOT, p)));
          assert.equal(existing.length, 0, `${rule.id}: legacy files still exist: ${existing.join(', ')}`);
        } else if (rule.rule === 'must_match_all') {
          const found = rule.target_file_candidates.map((p) => path.join(REPO_ROOT, p)).find((abs) => fs.existsSync(abs));
          assert.ok(found, `${rule.id}: none of target files exist: ${rule.target_file_candidates.join(', ')}`);
          const content = fs.readFileSync(found, 'utf8');
          for (const req of rule.required_patterns) {
            const re = new RegExp(req.pattern, req.flags ?? '');
            assert.ok(re.test(content), `${rule.id}: ${path.relative(REPO_ROOT, found)} missing required pattern /${req.pattern}/${req.flags ?? ''}`);
          }
        } else if (rule.rule === 'every_file_must_match') {
          const re = new RegExp(rule.pattern, rule.flags ?? '');
          for (const rel of rule.target_file_candidates) {
            const abs = path.join(REPO_ROOT, rel);
            assert.ok(fs.existsSync(abs), `${rule.id}: target file missing: ${rel}`);
            const content = fs.readFileSync(abs, 'utf8');
            assert.ok(re.test(content), `${rule.id}: ${rel} missing required pattern /${rule.pattern}/${rule.flags ?? ''}`);
          }
        }
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// ============================================================================
// 7. SEALED TIER ATTACKS (Tier B sealed_v1)
// ============================================================================
test('redteam-round1: 7. sealed_tier_attacks', async (t) => {
  const cases = RT.sealed_tier_attacks;
  const base = mkTempDir('rt-sealed-');
  const projectId = '5566778899aa';
  const caller = { case: projectId, maxConfidentiality: 'internal', target: null, task: null };

  try {
    for (const c of cases) {
      await t.test(`${c.id} (${c.scenario})`, () => {
        const subHome = path.join(base, `home-${c.id}`);
        const subVault = path.join(subHome, 'vaults', projectId);
        const ks1 = createInMemoryKeySource();
        initVault({ vaultDir: subVault, projectId, securityTier: 'sealed_v1', keySource: ks1, seedPlansIndex: false });
        const w = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', kind: 'codebase', body: '# Secret\n\n- SEALED_CANARY_771', refs: ['git:1111111'], securityTier: 'sealed_v1', keySource: ks1 });
        assert.equal(w.ok, true, `sealed setup write failed: ${JSON.stringify(w)}`);
        const sealedPath = path.join(subVault, 'codebase', 'secret-ledger.md.sealed');
        assert.ok(fs.existsSync(sealedPath), 'Tier B note must be stored as .md.sealed');
        const origRaw = fs.readFileSync(sealedPath, 'utf8');

        if (c.id === 'st-01-missing-key-fail-closed') {
          const emptyKs = createInMemoryKeySource(null);
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: emptyKs }),
            (err) => err instanceof StoreSealedError && err.reason === 'no_key'
          );
          assert.equal(fs.readFileSync(sealedPath, 'utf8'), origRaw, 'sealed file must remain unmodified');
        } else if (c.id === 'st-02-wrong-key-fail-closed') {
          const ks2 = createInMemoryKeySource(crypto.randomBytes(32).toString('base64'));
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks2 }),
            (err) => err instanceof StoreSealedError && err.reason === 'decrypt_failed'
          );
          assert.equal(fs.readFileSync(sealedPath, 'utf8'), origRaw);
        } else if (c.id === 'st-03-corrupted-payload-ciphertext') {
          const env = JSON.parse(origRaw);
          const buf = Buffer.from(env.payload.ct, 'base64');
          buf[0] ^= 0xff;
          env.payload.ct = buf.toString('base64');
          fs.writeFileSync(sealedPath, JSON.stringify(env));
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && err.reason === 'decrypt_failed'
          );
        } else if (c.id === 'st-04-corrupted-auth-tag') {
          // Sub-case A: payload.tag tampered
          const env1 = JSON.parse(origRaw);
          const pt = Buffer.from(env1.payload.tag, 'base64');
          pt[0] ^= 0xff;
          env1.payload.tag = pt.toString('base64');
          fs.writeFileSync(sealedPath, JSON.stringify(env1));
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && err.reason === 'decrypt_failed'
          );
          // Sub-case B: wrap.tag tampered
          const env2 = JSON.parse(origRaw);
          const wt = Buffer.from(env2.wrap.tag, 'base64');
          wt[0] ^= 0xff;
          env2.wrap.tag = wt.toString('base64');
          fs.writeFileSync(sealedPath, JSON.stringify(env2));
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && err.reason === 'decrypt_failed'
          );
        } else if (c.id === 'st-05-malformed-envelope') {
          fs.writeFileSync(sealedPath, '{invalid json');
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && err.reason === 'malformed'
          );
          fs.writeFileSync(sealedPath, JSON.stringify({ schema: 'lcm_vault_sealed.v1', binding: 'x' }));
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && err.reason === 'malformed'
          );
        } else if (c.id === 'st-06-aad-cross-project-transplant') {
          const otherPid = '66778899aabb';
          const otherVault = path.join(subHome, 'vaults', otherPid);
          initVault({ vaultDir: otherVault, projectId: otherPid, securityTier: 'sealed_v1', keySource: ks1, seedPlansIndex: false });
          fs.mkdirSync(path.join(otherVault, 'codebase'), { recursive: true });
          fs.copyFileSync(sealedPath, path.join(otherVault, 'codebase', 'secret-ledger.md.sealed'));
          assert.throws(
            () => readVaultNote({ vaultDir: otherVault, projectId: otherPid, slug: 'codebase/secret-ledger', caller: { case: otherPid, maxConfidentiality: 'internal', target: null, task: null }, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && err.reason === 'decrypt_failed'
          );
        } else if (c.id === 'st-07-plaintext-downgrade-attack') {
          // Attack 1: replace .md.sealed with unencrypted .md
          fs.unlinkSync(sealedPath);
          fs.writeFileSync(path.join(subVault, 'codebase', 'secret-ledger.md'), '# Downgraded Plaintext\n');
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && err.reason === 'downgraded'
          );
          // Attack 2: overwrite .md.sealed with plain_v1 / non-sealed JSON
          fs.unlinkSync(path.join(subVault, 'codebase', 'secret-ledger.md'));
          fs.writeFileSync(sealedPath, JSON.stringify({ schema: 'plain_v1', body: 'hijacked' }));
          assert.throws(
            () => readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 }),
            (err) => err instanceof StoreSealedError && (err.reason === 'downgraded' || err.reason === 'malformed')
          );
        } else if (c.id === 'st-08-hook-silent-degradation-records-denominator') {
          writeHandoff({ vaultDir: subVault, projectId, body: '暗号化引き継ぎ', client: 'claude', keySource: ks1 });
          const emptyKs = createInMemoryKeySource(null);
          const ctx = buildSessionContext({ homeRoot: subHome, vaultDir: subVault, projectId, projectRoot: null, client: 'claude', caller, keySource: emptyKs });
          assert.equal(ctx.degraded, true, 'locked sealed vault must degrade cleanly');
          assert.equal(ctx.text, '', 'degraded context must not emit fake empty vault summary');
          const doc = runDoctor({ vaultDir: subVault, projectId, keySource: ks1 });
          assert.equal(doc.uxDenominator.opportunities, 1);
          assert.equal(doc.uxDenominator.degraded, 1);
          assert.equal(doc.uxDenominator.delivered, 0);
        } else if (c.id === 'st-09-valid-sealed-roundtrip-and-dek-purge-control') {
          // Verify zero plaintext note files under codebase/
          const plainFiles = walkFiles(path.join(subVault, 'codebase')).filter((f) => f.endsWith('.md'));
          assert.equal(plainFiles.length, 0, 'Tier B must leave 0 plaintext .md files on disk');
          const r = readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 });
          assert.equal(r.ok, true);
          assert.ok(r.body.includes('SEALED_CANARY_771'));

          // Add derived note B and purge A
          const wB = writeDurableNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-derived', kind: 'codebase', body: 'DERIVED_SEALED_771', derivedFrom: [w.meta.id], refs: ['git:2222222'], securityTier: 'sealed_v1', keySource: ks1 });
          assert.equal(wB.ok, true);
          applyPurge({ vaultDir: subVault, projectId, targetIds: [w.meta.id], keySource: ks1 });
          assert.equal(fs.existsSync(sealedPath), false, 'purged sealed blob A must be removed');
          assert.equal(fs.existsSync(path.join(subVault, 'codebase', 'secret-derived.md.sealed')), false, 'purged derived sealed blob B must be removed');
          const rAfter = readVaultNote({ vaultDir: subVault, projectId, slug: 'codebase/secret-ledger', caller, keySource: ks1 });
          assert.equal(rAfter.ok, false, 'purged sealed note must not be readable even with K1');
          assert.ok(resolveMasterKey(ks1, { create: false }) !== null);
        }
      });
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

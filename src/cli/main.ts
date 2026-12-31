#!/usr/bin/env node
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolveHomeRoot, resolveIdentity, resolveTargetRoot, vaultDirOf } from '../kernel/roots.js';
import type { ConfidentialityLevel, ScopeCallerContext } from '../kernel/scope-policy.js';
import { extractConversations } from '../ruminate/extract.js';
import { checkDecision, listActiveDecisions, readDecisionHistory, setOrReplaceDecision } from '../vault/decision.js';
import { readHandoffWithDrift, writeHandoff } from '../vault/handoff.js';
import { archiveDurableNote, initVault, listAllowedSlugs, readVaultNote, writeDurableNote } from '../vault/notes.js';
import { applyPurge, planPurge } from '../vault/purge.js';
import type { DecisionStatus, DurableKind, SecurityTier } from '../vault/schema.js';
import { applySessionRecordBatch, type SessionRecordPayload } from '../vault/session-record.js';
import { createVaultSnapshot } from '../vault/snapshot.js';
import { buildSessionContext } from './context.js';
import { runDoctor } from './doctor.js';
import { parseStrictFlags, parseStrictPositiveInt } from './flags.js';

function readStdinUtf8(): string {
  return fs.readFileSync(0, 'utf8');
}

function outJson(obj: unknown): void {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

async function resolveScopeAndVault(repoFlag: string | undefined, homeFlag: string | undefined): Promise<{
  readonly homeRoot: string;
  readonly targetRoot: string;
  readonly projectId: string;
  readonly vaultDir: string;
}> {
  const homeRoot = resolveHomeRoot(homeFlag !== undefined ? { root: homeFlag } : {});
  const targetRoot = await resolveTargetRoot({ flag: repoFlag ?? null });
  const identity = await resolveIdentity(targetRoot);
  return {
    homeRoot,
    targetRoot: identity.root,
    projectId: identity.projectId,
    vaultDir: vaultDirOf(homeRoot, identity.projectId),
  };
}

function makeCaller(projectId: string, values: ReadonlyMap<string, string>): ScopeCallerContext {
  const conf = (values.get('--confidentiality') ?? 'internal') as ConfidentialityLevel;
  return {
    case: projectId,
    maxConfidentiality: conf,
    target: values.get('--target') ?? null,
    task: values.get('--task') ?? null,
  };
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const [cmd, sub, ...rest] = argv;
  if (cmd === undefined || cmd === '--help' || cmd === 'help') {
    outJson({
      ok: true,
      commands: ['context', 'vault', 'decision', 'handoff', 'session-record', 'ruminate-extract', 'doctor'],
    });
    return 0;
  }

  if (cmd === 'context') {
    const parsed = parseStrictFlags([sub, ...rest].filter((x): x is string => x !== undefined), {
      valueFlags: new Set(['--repo', '--home', '--client', '--target', '--task', '--confidentiality', '--max-links']),
      boolFlags: new Set([]),
    });
    if (!parsed.ok) {
      outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
      return 2;
    }
    const maxLinks = parseStrictPositiveInt(parsed.values.get('--max-links'), 40);
    if (maxLinks === null) {
      outJson({ ok: false, reason: 'invalid_max_links' });
      return 2;
    }
    const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
    const res = buildSessionContext({
      homeRoot: env.homeRoot,
      vaultDir: env.vaultDir,
      projectId: env.projectId,
      projectRoot: env.targetRoot,
      client: parsed.values.get('--client') ?? 'cli',
      caller: makeCaller(env.projectId, parsed.values),
      maxIndexLinks: maxLinks,
    });
    if (res.text !== '') process.stdout.write(res.text);
    return 0;
  }

  if (cmd === 'vault') {
    if (sub === 'init') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--tier']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const tier = (parsed.values.get('--tier') ?? 'plain_v1') as SecurityTier;
      if (tier !== 'plain_v1' && tier !== 'sealed_v1') {
        outJson({ ok: false, reason: 'invalid_tier' });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const meta = initVault({ vaultDir: env.vaultDir, projectId: env.projectId, securityTier: tier });
      outJson({ ok: true, projectId: env.projectId, securityTier: meta.securityTier, casVersion: meta.casVersion });
      return 0;
    }

    if (sub === 'write') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--slug', '--kind', '--refs', '--target', '--task', '--confidentiality', '--derived-from', '--text', '--client']),
        boolFlags: new Set(['--stdin']),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const slug = parsed.values.get('--slug') ?? parsed.positionals[0];
      if (slug === undefined) {
        outJson({ ok: false, reason: 'slug_required' });
        return 2;
      }
      const body = parsed.bools.has('--stdin') ? readStdinUtf8() : (parsed.values.get('--text') ?? '');
      const refsRaw = parsed.values.get('--refs') ?? '';
      const refs = refsRaw.split(',').map((s) => s.trim()).filter(Boolean);
      const derivedRaw = parsed.values.get('--derived-from') ?? '';
      const derivedFrom = derivedRaw.split(',').map((s) => s.trim()).filter(Boolean);
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const res = writeDurableNote({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        slug,
        kind: (parsed.values.get('--kind') ?? 'codebase') as DurableKind,
        body,
        refs,
        target: parsed.values.get('--target') ?? null,
        task: parsed.values.get('--task') ?? null,
        confidentiality: (parsed.values.get('--confidentiality') ?? 'internal') as ConfidentialityLevel,
        derivedFrom,
        ...(parsed.values.get('--client') !== undefined ? { client: parsed.values.get('--client')! } : {}),
      });
      outJson(res);
      return res.ok ? 0 : 1;
    }

    if (sub === 'read') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--slug', '--target', '--task', '--confidentiality', '--client']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const slug = parsed.values.get('--slug') ?? parsed.positionals[0];
      if (slug === undefined) {
        outJson({ ok: false, reason: 'slug_required' });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const res = readVaultNote({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        slug,
        caller: makeCaller(env.projectId, parsed.values),
        ...(parsed.values.get('--client') !== undefined ? { client: parsed.values.get('--client')! } : {}),
      });
      outJson(res);
      return res.ok ? 0 : 1;
    }

    if (sub === 'list') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--target', '--task', '--confidentiality']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const slugs = [...listAllowedSlugs({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        caller: makeCaller(env.projectId, parsed.values),
      })].sort();
      outJson({ ok: true, slugs });
      return 0;
    }

    if (sub === 'archive') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--slug', '--reason']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const slug = parsed.values.get('--slug') ?? parsed.positionals[0];
      if (slug === undefined) {
        outJson({ ok: false, reason: 'slug_required' });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const res = archiveDurableNote({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        slug,
        reason: parsed.values.get('--reason') ?? '',
      });
      outJson(res);
      return res.ok ? 0 : 1;
    }

    if (sub === 'purge') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--id']),
        boolFlags: new Set(['--apply']),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const ids = parsed.multiValues.get('--id') ?? [];
      if (ids.length === 0) {
        outJson({ ok: false, reason: 'id_required' });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      if (parsed.bools.has('--apply')) {
        outJson({ ok: true, mode: 'apply', ...applyPurge({ vaultDir: env.vaultDir, projectId: env.projectId, targetIds: ids }) });
      } else {
        outJson({ ok: true, mode: 'dry_run', ...planPurge({ vaultDir: env.vaultDir, projectId: env.projectId, targetIds: ids }) });
      }
      return 0;
    }

    if (sub === 'snapshot') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--target', '--task', '--confidentiality']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const snap = createVaultSnapshot({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        caller: makeCaller(env.projectId, parsed.values),
      });
      outJson({ ok: true, file: snap.file, noteCount: snap.noteCount });
      return 0;
    }

    outJson({ ok: false, reason: 'unknown_vault_subcommand', sub: sub ?? null });
    return 2;
  }

  if (cmd === 'decision') {
    if (sub === 'set' || sub === 'replace') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set([
          '--repo', '--home', '--key', '--replaces', '--reason', '--refs', '--status',
          '--target', '--task', '--effective-at', '--expires-at', '--confidentiality', '--pin', '--text', '--client',
        ]),
        boolFlags: new Set(['--stdin']),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const key = parsed.values.get('--key');
      if (key === undefined) {
        outJson({ ok: false, reason: 'key_required' });
        return 2;
      }
      const body = parsed.bools.has('--stdin') ? readStdinUtf8() : (parsed.values.get('--text') ?? '');
      const refs = (parsed.values.get('--refs') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const pinVal = parsed.values.get('--pin');
      const res = setOrReplaceDecision({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        decisionKey: key,
        body,
        status: (parsed.values.get('--status') ?? 'active') as DecisionStatus,
        replaces: parsed.values.get('--replaces') ?? null,
        reason: parsed.values.get('--reason') ?? null,
        refs,
        ...(parsed.values.has('--target') ? { target: parsed.values.get('--target')! } : {}),
        ...(parsed.values.has('--task') ? { task: parsed.values.get('--task')! } : {}),
        ...(parsed.values.has('--effective-at') ? { effectiveAt: parsed.values.get('--effective-at')! } : {}),
        ...(parsed.values.has('--expires-at') ? { expiresAt: parsed.values.get('--expires-at')! } : {}),
        ...(parsed.values.has('--confidentiality') ? { confidentiality: parsed.values.get('--confidentiality')! as ConfidentialityLevel } : {}),
        ...(pinVal === 'startup' ? { pin: 'startup' as const } : {}),
        ...(parsed.values.get('--client') !== undefined ? { client: parsed.values.get('--client')! } : {}),
      });
      outJson(res);
      return res.ok ? 0 : 1;
    }

    if (sub === 'check') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--key', '--expect-id', '--target', '--task', '--confidentiality']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const key = parsed.values.get('--key');
      if (key === undefined) {
        outJson({ ok: false, reason: 'key_required' });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const res = checkDecision({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        decisionKey: key,
        expectId: parsed.values.get('--expect-id') ?? null,
        caller: makeCaller(env.projectId, parsed.values),
      });
      outJson(res);
      return res.ok ? 0 : 1;
    }

    if (sub === 'list') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--target', '--task', '--confidentiality']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const items = listActiveDecisions({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        caller: makeCaller(env.projectId, parsed.values),
      }).map((d) => ({ key: d.meta.decision_key, revId: d.meta.rev_id, status: d.meta.status, id: d.meta.id }));
      outJson({ ok: true, decisions: items });
      return 0;
    }

    if (sub === 'history') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--key', '--target', '--task', '--confidentiality']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const key = parsed.values.get('--key');
      if (key === undefined) {
        outJson({ ok: false, reason: 'key_required' });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const hist = readDecisionHistory({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        decisionKey: key,
        caller: makeCaller(env.projectId, parsed.values),
      });
      outJson({ ok: true, history: hist.map((h) => ({ revId: h.meta.rev_id, status: h.meta.status, replaces: h.meta.replaces, reason: h.meta.reason, updatedAt: h.meta.updated_at })) });
      return 0;
    }

    outJson({ ok: false, reason: 'unknown_decision_subcommand', sub: sub ?? null });
    return 2;
  }

  if (cmd === 'handoff') {
    if (sub === 'write') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--task', '--target', '--client', '--observed-refs', '--text']),
        boolFlags: new Set(['--stdin', '--enforce-stop-gate']),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const body = parsed.bools.has('--stdin') ? readStdinUtf8() : (parsed.values.get('--text') ?? '');
      const refsRaw = parsed.values.get('--observed-refs') ?? '';
      const observedDecisionRefs = refsRaw === ''
        ? []
        : refsRaw.split(',').map((pair) => {
            const [k = '', rev = ''] = pair.trim().split('=');
            return { key: k, rev_id: rev };
          });
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const res = writeHandoff({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        body,
        task: parsed.values.get('--task') ?? null,
        target: parsed.values.get('--target') ?? null,
        client: parsed.values.get('--client') ?? 'cli',
        observedDecisionRefs,
        enforceStopGate: parsed.bools.has('--enforce-stop-gate'),
      });
      outJson(res);
      return res.ok ? 0 : 1;
    }

    if (sub === 'read') {
      const parsed = parseStrictFlags(rest, {
        valueFlags: new Set(['--repo', '--home', '--task', '--target', '--confidentiality']),
        boolFlags: new Set([]),
      });
      if (!parsed.ok) {
        outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
        return 2;
      }
      const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
      const res = readHandoffWithDrift({
        vaultDir: env.vaultDir,
        projectId: env.projectId,
        caller: makeCaller(env.projectId, parsed.values),
      });
      outJson({ ok: true, ...res });
      return 0;
    }

    outJson({ ok: false, reason: 'unknown_handoff_subcommand', sub: sub ?? null });
    return 2;
  }

  if (cmd === 'session-record') {
    const parsed = parseStrictFlags([sub, ...rest].filter((x): x is string => x !== undefined), {
      valueFlags: new Set(['--repo', '--home', '--client', '--session']),
      boolFlags: new Set(['--stdin']),
    });
    if (!parsed.ok) {
      outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
      return 2;
    }
    if (!parsed.bools.has('--stdin')) {
      outJson({ ok: false, reason: 'stdin_required' });
      return 2;
    }
    let payload: SessionRecordPayload;
    try {
      payload = JSON.parse(readStdinUtf8()) as SessionRecordPayload;
    } catch {
      outJson({ ok: false, reason: 'invalid_json' });
      return 2;
    }
    if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
      outJson({ ok: false, reason: 'invalid_payload' });
      return 2;
    }
    const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
    const res = applySessionRecordBatch({
      vaultDir: env.vaultDir,
      projectId: env.projectId,
      client: parsed.values.get('--client') ?? 'cli',
      payload,
    });
    outJson(res);
    return res.ok ? 0 : 1;
  }

  if (cmd === 'ruminate-extract') {
    const parsed = parseStrictFlags([sub, ...rest].filter((x): x is string => x !== undefined), {
      valueFlags: new Set(['--repo', '--home', '--source', '--batches', '--from', '--to']),
      boolFlags: new Set([]),
    });
    if (!parsed.ok) {
      outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
      return 2;
    }
    const sources = parsed.multiValues.get('--source') ?? [];
    if (sources.length === 0) {
      outJson({ ok: false, reason: 'source_required' });
      return 2;
    }
    const batches = parseStrictPositiveInt(parsed.values.get('--batches'), 5);
    if (batches === null) {
      outJson({ ok: false, reason: 'invalid_batches' });
      return 2;
    }
    const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
    const res = extractConversations({
      sourceDirs: sources,
      batches,
      fromDate: parsed.values.get('--from') ?? null,
      toDate: parsed.values.get('--to') ?? null,
      expectedProjectId: env.projectId,
    });
    outJson({
      ok: true,
      outputDir: res.outputDir,
      filesScanned: res.filesScanned,
      filesExtracted: res.filesExtracted,
      filesSkippedByScope: res.filesSkippedByScope,
      totalSecretsMasked: res.totalSecretsMasked,
      myContextCandidateCount: res.myContextCandidateCount,
      batchManifests: res.batchManifests,
      myContextReportFile: res.myContextReportFile,
    });
    return 0;
  }

  if (cmd === 'doctor') {
    const parsed = parseStrictFlags([sub, ...rest].filter((x): x is string => x !== undefined), {
      valueFlags: new Set(['--repo', '--home']),
      boolFlags: new Set([]),
    });
    if (!parsed.ok) {
      outJson({ ok: false, reason: parsed.reason, flag: parsed.flag, accepted: parsed.accepted });
      return 2;
    }
    const env = await resolveScopeAndVault(parsed.values.get('--repo'), parsed.values.get('--home'));
    const report = runDoctor({
      vaultDir: env.vaultDir,
      projectId: env.projectId,
      repoRoot: env.targetRoot,
    });
    outJson(report);
    return report.ok ? 0 : 1;
  }

  outJson({ ok: false, reason: 'unknown_command', command: cmd });
  return 2;
}

function isDirectEntry(): boolean {
  if (process.argv[1] === undefined) return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

if (isDirectEntry()) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(`${(err as Error).message}\n`);
      process.exitCode = 1;
    });
}

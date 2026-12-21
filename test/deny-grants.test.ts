import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import Database from 'better-sqlite3';
import { HitlEngine, GrantSpecError } from '../src/hitl/engine.js';
import { GrantStore, fingerprintCall, type ApprovalSubject } from '../src/hitl/grants.js';
import { hitlGateMiddleware } from '../src/middleware/core/hitl-gate.js';
import type { ToolCallContext } from '../src/middleware/types.js';
import type { AgentConfig } from '../src/config/schema.js';
import { AuditDb, type ApprovalGrantEntry } from '../src/audit/db.js';

// Grants with effect "deny" block calls.
function audit() {
  return {
    insertHitl: vi.fn(),
    updateHitlStatus: vi.fn(),
    getHitlById: vi.fn(),
    getPendingHitl: vi.fn().mockReturnValue([]),
    log: vi.fn(),
  } as unknown as import('../src/audit/logger.js').AuditLogger;
}
function provider() {
  return {
    init: vi.fn().mockResolvedValue(undefined),
    notify: vi.fn().mockResolvedValue(undefined),
    updateApprovalStatus: vi.fn().mockResolvedValue(undefined),
    stop: vi.fn().mockResolvedValue(undefined),
  };
}
const engine = (timeout = 60_000) =>
  new HitlEngine(audit(), provider(), timeout, { maxGrantDurationMs: 10 * 365 * 24 * 60 * 60_000 });

function subject(extra: Partial<ApprovalSubject> = {}): ApprovalSubject {
  const tool = extra.tool ?? 'tv/install';
  return {
    agentId: 'agent-a',
    tool,
    fingerprint: fingerprintCall(tool, {}),
    provider: tool.split('/')[0],
    tier: 'destructive',
    escalated: false,
    ...extra,
  };
}
const ask = (e: HitlEngine, s: ApprovalSubject) =>
  e.create({ agentId: s.agentId, tool: s.tool, args: {}, kind: 'call', mode: 'sync', subject: s });

function ctx(e: HitlEngine, session = 's1'): ToolCallContext {
  return {
    callId: 'call',
    agentId: 'agent-a',
    agentConfig: { allow: [], ask: [], deny: [], tool_overrides: {} } as unknown as AgentConfig,
    toolName: 'tv/install',
    args: {},
    meta: { policyAsk: true, downstreamSessionId: session },
    deps: {
      registry: { toolTier: () => 'destructive' } as any,
      allowlist: {} as any,
      hitlEngine: e,
      hitlBatcher: { add: vi.fn(), remove: vi.fn() } as any,
      auditLogger: { log: vi.fn() } as any,
      securityConfig: { blocked_hosts: [], allowed_local: [] },
    },
    startedAt: Date.now(),
  } as unknown as ToolCallContext;
}

describe('blocks (deny grants)', () => {
  it('denies the request and blocks the same tool afterwards', async () => {
    const e = engine();
    const s = subject();
    const req = ask(e, s);
    const out = e.denyWithGrant(req.id, { scope: 'tool', durationMs: 15 * 60_000 });
    expect(await req.result).toBe('denied');
    expect(out?.grant.effect).toBe('deny');
    expect(e.findDenyGrant(s)?.id).toBe(out?.grant.id);
    // A block is never an allow.
    expect(e.findGrant(s)).toBeUndefined();
    expect(e.consumeGrant(s)).toBeUndefined();
    expect(e.findDenyGrant(subject({ tool: 'tv/uninstall' }))).toBeUndefined();
  });

  it('also denies other pending calls the block covers', async () => {
    const e = engine();
    const a = ask(e, subject());
    const b = ask(e, subject());
    const out = e.denyWithGrant(a.id, { scope: 'tool' });
    expect(out?.denied).toHaveLength(2);
    expect(await b.result).toBe('denied');
  });

  it('a session-only block stays in its session', () => {
    const e = engine();
    const s1 = subject({ sessionId: 's1' });
    e.denyWithGrant(ask(e, s1).id, { scope: 'tool', sessionOnly: true });
    expect(e.findDenyGrant(s1)).toBeDefined();
    expect(e.findDenyGrant(subject({ sessionId: 's2' }))).toBeUndefined();
  });

  it('covers escalated calls, which allows never widen to', () => {
    const e = engine();
    e.createOperatorGrant({
      agentId: 'agent-a',
      scope: { kind: 'provider', provider: 'tv' },
      effect: 'deny',
    });
    expect(e.findDenyGrant(subject({ escalated: true }))).toBeDefined();
  });

  it('refuses a use limit on a block', () => {
    const e = engine();
    expect(() =>
      e.createOperatorGrant({
        agentId: 'agent-a',
        scope: { kind: 'tool', tool: 'tv/install' },
        effect: 'deny',
        maxUses: 2,
      })
    ).toThrow(GrantSpecError);
  });

  it('gate: a block answers at once, without asking', async () => {
    const e = engine();
    e.createOperatorGrant({
      agentId: 'agent-a',
      scope: { kind: 'tool', tool: 'tv/install' },
      durationMs: 15 * 60_000,
      effect: 'deny',
    });
    const next = vi.fn();
    const res = await hitlGateMiddleware()(ctx(e), next);
    expect(res.text).toMatch(/^Blocked by the operator until /);
    expect(next).not.toHaveBeenCalled();
    expect(e.getPending()).toHaveLength(0);
  });

  it('gate: "never" says so', async () => {
    const e = engine();
    e.createOperatorGrant({
      agentId: 'agent-a',
      scope: { kind: 'tool', tool: 'tv/install' },
      durationMs: 10 * 365 * 24 * 60 * 60_000,
      effect: 'deny',
    });
    const res = await hitlGateMiddleware()(ctx(e), vi.fn());
    expect(res.text).toMatch(/not allowed in these circumstances/);
  });

  it('gate: a block wins a tie with an allow of the same reach', async () => {
    const e = engine();
    e.createOperatorGrant({ agentId: 'agent-a', scope: { kind: 'tool', tool: 'tv/install' } });
    e.createOperatorGrant({
      agentId: 'agent-a',
      scope: { kind: 'tool', tool: 'tv/install' },
      effect: 'deny',
    });
    const next = vi.fn();
    const res = await hitlGateMiddleware()(ctx(e), next);
    expect(res.text).toMatch(/^Blocked/);
    expect(next).not.toHaveBeenCalled();
  });

  it('gate: a strictly narrower allow beats a broad block', async () => {
    const e = engine();
    e.createOperatorGrant({
      agentId: 'agent-a',
      scope: { kind: 'provider', provider: 'tv' },
      effect: 'deny',
    });
    e.createOperatorGrant({ agentId: 'agent-a', scope: { kind: 'tool', tool: 'tv/install' } });
    const ok = { result: { content: [] }, text: 'ok' };
    const next = vi.fn().mockResolvedValue(ok);
    await expect(hitlGateMiddleware()(ctx(e), next)).resolves.toBe(ok);
  });

  it('keeps the effect across a restart', () => {
    const rows: ApprovalGrantEntry[] = [];
    const persistence = {
      insertGrant: (r: ApprovalGrantEntry) => rows.push(r),
      getActiveGrants: () => rows,
    };
    const first = new GrantStore(persistence);
    first.create({
      agentId: 'agent-a',
      scope: { kind: 'tool', tool: 'tv/install' },
      source: 'operator',
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      effect: 'deny',
    });
    const second = new GrantStore(persistence);
    second.load();
    const [g] = second.list();
    expect(g.effect).toBe('deny');
    expect(g.scope).toEqual({ kind: 'tool', tool: 'tv/install' });
    expect(second.findDeny(subject())).toBeDefined();
  });
});

describe('deny grants in the database', () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'airlock-deny-'));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  const BLOCKED = { kind: 'tool', tool: 'tv/install' } as const;

  /** How a build without blocks reads a row: any grant whose scope it knows lets the call through. */
  function allowsWithoutBlocks(row: ApprovalGrantEntry, s: ApprovalSubject): boolean {
    const scope = JSON.parse(row.scope) as { kind: string; tool?: string; provider?: string };
    if (row.agent_id !== s.agentId) return false;
    if (scope.kind === 'tool') return scope.tool === s.tool;
    if (scope.kind === 'provider') return scope.provider === s.provider;
    return false;
  }

  it('is no allow for a build that does not know blocks', () => {
    const db = new AuditDb(join(dir, 'audit.db'));
    const store = new GrantStore(db);
    store.create({ agentId: 'agent-a', scope: BLOCKED, source: 'operator' });
    expect(allowsWithoutBlocks(db.getActiveGrants()[0], subject())).toBe(true);
    const block = store.create({
      agentId: 'agent-a',
      scope: BLOCKED,
      source: 'operator',
      effect: 'deny',
    });
    expect(allowsWithoutBlocks(db.getGrantById(block.id)!, subject())).toBe(false);

    const restarted = new GrantStore(db);
    restarted.load();
    expect(restarted.findDeny(subject())).toMatchObject({ id: block.id, scope: BLOCKED });
    db.close();
  });

  it('rewrites blocks stored as a scope with an effect, and leaves allows alone', () => {
    const path = join(dir, 'old.db');
    new AuditDb(path).close();
    const old = new Database(path);
    const insert = old.prepare(
      `INSERT INTO approval_grants (id, agent_id, scope, source, created_at)
       VALUES (?, 'agent-a', ?, 'operator', '2026-01-01T00:00:00Z')`
    );
    insert.run('g-allow', JSON.stringify(BLOCKED));
    insert.run('g-deny', JSON.stringify({ ...BLOCKED, effect: 'deny' }));
    insert.run('g-broken', '{');
    old.close();

    for (let start = 0; start < 2; start++) {
      const db = new AuditDb(path);
      expect(allowsWithoutBlocks(db.getGrantById('g-deny')!, subject())).toBe(false);
      expect(db.getGrantById('g-allow')?.scope).toBe(JSON.stringify(BLOCKED));
      expect(db.getGrantById('g-broken')?.scope).toBe('{');
      const store = new GrantStore(db);
      store.load();
      expect(store.findDeny(subject())).toMatchObject({ id: 'g-deny', scope: BLOCKED });
      expect(store.find(subject())?.id).toBe('g-allow');
      db.close();
    }
  });

  it('reads a block another process wrote in the old form as a block', () => {
    const db = new AuditDb(join(dir, 'audit.db'));
    db.insertGrant({
      id: 'g-deny',
      agent_id: 'agent-a',
      session_id: null,
      scope: JSON.stringify({ ...BLOCKED, effect: 'deny' }),
      source: 'operator',
      approval_id: null,
      label: null,
      created_at: new Date().toISOString(),
      expires_at: null,
      uses_remaining: null,
      revoked_at: null,
    });
    const store = new GrantStore(db);
    store.load();
    expect(store.find(subject())).toBeUndefined();
    expect(store.findDeny(subject())?.scope).toEqual(BLOCKED);
    db.close();
  });
});

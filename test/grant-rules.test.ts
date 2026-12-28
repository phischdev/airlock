import Fastify from 'fastify';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditDb } from '../src/audit/db.js';
import type { Config } from '../src/config/loader.js';
import { AgentConfig } from '../src/config/schema.js';
import { HitlEngine } from '../src/hitl/engine.js';
import { registerGrantRoutes } from '../src/hitl/grant-api.js';
import { GrantStore, fingerprintCall, type ApprovalSubject } from '../src/hitl/grants.js';
import { registerRuleRoutes, ruleCatalog } from '../src/hitl/rule-api.js';
import { createGrantStore } from '../src/hitl/runtime.js';
import { hitlGateMiddleware } from '../src/middleware/core/hitl-gate.js';
import type { ToolCallContext } from '../src/middleware/types.js';

// Rules = one grant over lists of agents and namespaces; a block always wins.
const MIN = 60_000;
const DAY = 24 * 60 * MIN;
const list = (o: Record<string, unknown>) => ({ allow: [], ask: [], deny: [], ...o });
const names = ['mail/read:get', 'mail/write:send', 'mail/elevated:delete', 'tv/read:logs'];
const overrides = Object.fromEntries(names.map((n) => [n, { alias_of: `up/${n}` }]));

let config: Config;
let dir: string;
let db: AuditDb;
let engine: HitlEngine;

function openEngine(): HitlEngine {
  const audit = Object.assign(Object.create(db) as AuditDb, {
    log: vi.fn(),
    insertHitl: vi.fn(),
    updateHitlStatus: vi.fn(),
    getPendingHitl: () => [],
  }) as unknown as import('../src/audit/logger.js').AuditLogger;
  const provider = {
    init: vi.fn(),
    notify: vi.fn().mockResolvedValue(undefined),
    updateApprovalStatus: vi.fn().mockResolvedValue(undefined),
    stop: vi.fn(),
  };
  const e = new HitlEngine(audit, provider as never, 0, {
    grants: createGrantStore(audit, () => config),
    maxGrantDurationMs: 3650 * DAY,
  });
  e.grants.load();
  return e;
}

beforeEach(() => {
  config = {
    agents: {
      'agent-a': list({ groups: ['agent-a'], tool_overrides: overrides }),
      'agent-a-bank': list({ groups: ['agent-a'] }),
      'agent-a-other': list({}),
      mac: list({}),
    },
    profiles: {
      'ns:mail': list({ ask: ['mail/*'] }),
      'ns:mail/read': list({ ask: ['mail/read:*'] }),
      'ns:mail/write': list({ ask: ['mail/write:*'] }),
    },
  } as unknown as Config;
  dir = mkdtempSync(join(tmpdir(), 'rules-'));
  db = new AuditDb(join(dir, 'audit.db'));
  engine = openEngine();
});
afterEach(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

const subject = (agentId: string, tool: string, o: Partial<ApprovalSubject> = {}) => ({
  agentId,
  tool,
  fingerprint: fingerprintCall(tool, {}),
  provider: tool.split('/')[0],
  tier: 'destructive' as const,
  escalated: false,
  ...o,
});
const ask = (s: ApprovalSubject) =>
  engine.create({ agentId: s.agentId, tool: s.tool, args: {}, kind: 'call', subject: s });

async function api() {
  const app = Fastify();
  registerGrantRoutes(app, engine, '/hitl');
  registerRuleRoutes(
    app,
    () => engine,
    () => ruleCatalog(config, [])
  );
  await app.ready();
  return async (body: Record<string, unknown>) => {
    const res = await app.inject({ method: 'POST', url: '/hitl/rules', payload: body });
    return { status: res.statusCode, body: res.json() as Record<string, any> };
  };
}
const rule = (o: Record<string, unknown> = {}) => ({
  effect: 'allow',
  who: [{ kind: 'agent', agent: 'mac' }],
  what: [{ kind: 'profile', profile: 'ns:mail/read' }],
  duration_ms: 15 * MIN,
  ...o,
});

function gateCtx(agentId: string, tool: string, meta: Record<string, unknown> = {}) {
  const log = vi.fn();
  const ctx = {
    callId: 'call',
    agentId,
    agentConfig: list({}),
    toolName: tool,
    args: {},
    meta: { policyAsk: true, ...meta },
    deps: {
      registry: { toolTier: () => 'destructive' },
      hitlEngine: engine,
      hitlBatcher: { add: vi.fn(), remove: vi.fn() },
      auditLogger: { log },
    },
    startedAt: Date.now(),
  } as unknown as ToolCallContext;
  return { ctx, log };
}

describe('what a rule covers', () => {
  it('covers every listed agent and namespace, and no sibling', async () => {
    const post = await api();
    const res = await post(
      rule({
        who: [
          { kind: 'agent', agent: 'mac' },
          { kind: 'agent', agent: 'agent-a' },
        ],
        what: [
          { kind: 'profile', profile: 'ns:mail/read' },
          { kind: 'tool', tool: 'tv/read:logs' },
        ],
      })
    );
    expect(res.status).toBe(200);
    const ok = (a: string, t: string) => engine.consumeGrant(subject(a, t)) !== undefined;
    expect(ok('mac', 'mail/read:get')).toBe(true);
    expect(ok('agent-a', 'tv/read:logs')).toBe(true);
    expect(ok('mac', 'mail/write:send')).toBe(false);
    expect(ok('agent-a-bank', 'mail/read:get')).toBe(false);
    expect(engine.listGrants()).toHaveLength(1);
    expect(engine.listGrants('agent-a')).toHaveLength(1);
    expect(engine.listGrants('agent-a-bank')).toHaveLength(0);
  });

  it('a group is what the config says, never a name prefix, and follows the config', async () => {
    const post = await api();
    await post(rule({ who: [{ kind: 'group', group: 'agent-a' }] }));
    const ok = (a: string) => engine.consumeGrant(subject(a, 'mail/read:get')) !== undefined;
    expect([ok('agent-a'), ok('agent-a-bank'), ok('agent-a-other'), ok('mac')]).toEqual([
      true,
      true,
      false,
      false,
    ]);
    config.agents['agent-a-new'] = list({ groups: ['agent-a'] }) as never;
    delete (config.agents['agent-a-bank'] as { groups?: string[] }).groups;
    expect([ok('agent-a-new'), ok('agent-a-bank')]).toEqual([true, false]);
  });

  it('everyone and everything include what is added later, but never event subscriptions', async () => {
    const post = await api();
    await post(rule({ who: [{ kind: 'everyone' }], what: [{ kind: 'everything' }] }));
    expect(engine.consumeGrant(subject('later', 'later/read:x'))).toBeDefined();
    expect(engine.consumeGrant(subject('mac', 'event:mail/new'))).toBeUndefined();
  });

  it('combines one session with a list of clients', async () => {
    const post = await api();
    const t = ask(subject('mac', 'mail/write:send', { sessionId: 's1' }));
    expect(engine.getPending()[0].sessionId).toBe('s1');
    const res = await post(
      rule({
        who: [
          { kind: 'session', agent: 'mac', session: 's1' },
          { kind: 'agent', agent: 'agent-a' },
        ],
      })
    );
    expect(res.status).toBe(200);
    const ok = (a: string, sessionId?: string) =>
      engine.consumeGrant(subject(a, 'mail/read:get', sessionId ? { sessionId } : {})) !==
      undefined;
    expect(ok('mac', 's1')).toBe(true);
    expect(ok('mac', 's2')).toBe(false);
    expect(ok('mac')).toBe(false);
    expect(ok('agent-a', 's9')).toBe(true);
    // The same session id claimed by another agent is another session.
    expect(ok('agent-a-other', 's1')).toBe(false);
    engine.cancel(t.id);
    // Still known from the rule itself, so it can be edited after the request is gone.
    const again = await post(
      rule({ who: [{ kind: 'session', agent: 'mac', session: 's1' }], replaces: res.body.rule.id })
    );
    expect(again.status).toBe(200);
  });

  it('a broad allow does not cover an escalated call, a block does', async () => {
    const post = await api();
    const bad = subject('mac', 'mail/read:get', { escalated: true });
    const open = ask(bad);
    const res = await post(rule({ what: [{ kind: 'everything' }] }));
    expect(res.body.approved).toEqual([]);
    expect(engine.consumeGrant(bad)).toBeUndefined();
    const block = await post(rule({ effect: 'deny' }));
    expect(block.body.denied).toEqual([open.id]);
    expect(await open.result).toBe('denied');
  });

  it('expired rules do nothing, for both directions', () => {
    let now = Date.now();
    const store = new GrantStore(undefined, { now: () => now });
    const make = (effect?: 'deny') =>
      store.create({
        agentId: '*',
        who: [{ kind: 'everyone' }],
        scope: { kind: 'any', any: [{ kind: 'everything' }] },
        source: 'operator',
        expiresAt: new Date(now + MIN).toISOString(),
        ...(effect ? { effect } : {}),
      });
    make();
    make('deny');
    const s = subject('mac', 'mail/read:get');
    expect([store.find(s), store.findDeny(s)].every(Boolean)).toBe(true);
    expect(store.hasBlocks()).toBe(true);
    now += MIN;
    expect(store.hasBlocks()).toBe(false);
    expect([store.find(s), store.findDeny(s)]).toEqual([undefined, undefined]);
    expect(store.list()).toEqual([]);
  });
});

describe('a block always wins', () => {
  it('over every narrower or newer allow, and the log names the rule', async () => {
    const post = await api();
    const block = await post(
      rule({ effect: 'deny', who: [{ kind: 'everyone' }], what: [{ kind: 'everything' }] })
    );
    await post(rule({ what: [{ kind: 'tool', tool: 'mail/read:get' }] }));
    engine.grants.create({
      agentId: 'mac',
      scope: {
        kind: 'call',
        tool: 'mail/read:get',
        fingerprint: fingerprintCall('mail/read:get', {}),
      },
      source: 'plan',
    });
    const { ctx, log } = gateCtx('mac', 'mail/read:get');
    const next = vi.fn();
    expect((await hitlGateMiddleware()(ctx, next)).text).toMatch(/^Blocked/);
    expect(next).not.toHaveBeenCalled();
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        result: 'hitl_denied',
        hitl_code: `rule:${block.body.rule.id}`,
      })
    );
  });

  it('also for tools the config allows without asking', async () => {
    const post = await api();
    const next = vi.fn().mockResolvedValue({ text: 'ok' });
    const call = () =>
      hitlGateMiddleware()(gateCtx('mac', 'mail/read:get', { policyAsk: false }).ctx, next);
    expect((await call()).text).toBe('ok');
    const block = await post(rule({ effect: 'deny' }));
    expect((await call()).text).toMatch(/^Blocked/);
    engine.revokeGrant(block.body.rule.id);
    expect((await call()).text).toBe('ok');
    expect(next).toHaveBeenCalledTimes(2);
  });

  it('with overlapping blocks the agent is told the latest end', async () => {
    const post = await api();
    const long = await post(rule({ effect: 'deny', duration_ms: 60 * MIN }));
    await post(rule({ effect: 'deny', what: [{ kind: 'tool', tool: 'mail/read:get' }] }));
    const { ctx } = gateCtx('mac', 'mail/read:get');
    const res = await hitlGateMiddleware()(ctx, vi.fn());
    expect(res.text).toContain(long.body.rule.expiresAt);
  });

  it('logs the ticket id while waiting and when denied, the rule when granted', async () => {
    const { ctx, log } = gateCtx('mac', 'mail/read:get');
    const running = hitlGateMiddleware()(ctx, vi.fn());
    const [{ id }] = engine.getPending();
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({ result: 'hitl_pending', hitl_code: id, request_id: 'call' })
    );
    engine.deny(id);
    await running;
    expect(log).toHaveBeenLastCalledWith(
      expect.objectContaining({ result: 'hitl_denied', hitl_code: id })
    );
    const post = await api();
    const allow = await post(rule());
    const second = gateCtx('mac', 'mail/read:get');
    await hitlGateMiddleware()(second.ctx, vi.fn());
    expect(second.log).toHaveBeenCalledWith(
      expect.objectContaining({ result: 'hitl_granted', hitl_code: `rule:${allow.body.rule.id}` })
    );
  });
});

describe('POST /hitl/rules', () => {
  it('refuses unknown nodes and bad input by position, and changes nothing', async () => {
    const post = await api();
    const old = await post(rule());
    const replaces = old.body.rule.id as string;
    const mac = { kind: 'agent', agent: 'mac' };
    const cases: [Record<string, unknown>, string | undefined, number | undefined][] = [
      [{ who: [mac, { kind: 'agent', agent: 'unknown' }] }, 'who', 1],
      [{ who: [{ kind: 'group', group: 'agent-a-other' }] }, 'who', 0],
      [{ who: [{ kind: 'session', agent: 'mac', session: 'invented' }] }, 'who', 0],
      [{ who: [{ kind: 'all' }] }, 'who', 0],
      [{ who: [{ ...mac, session: 's1' }] }, 'who', 0],
      [{ who: [] }, 'who', undefined],
      [{ what: [] }, 'what', undefined],
      [{ what: [{ kind: 'profile', profile: 'ns:unknown' }] }, 'what', 0],
      [{ what: [{ kind: 'tool', tool: 'mail/*' }] }, 'what', 0],
      [{ duration_ms: undefined }, 'duration_ms', undefined],
      [{ duration_ms: 0 }, 'duration_ms', undefined],
      [{ duration_ms: 3651 * DAY }, 'duration_ms', undefined],
      [{ what: [{ kind: 'everything' }], duration_ms: 8 * DAY }, 'duration_ms', undefined],
      [{ effect: 'maybe' }, 'effect', undefined],
      [{ max_uses: 1 }, undefined, undefined],
      [{ label: 'x'.repeat(65) }, 'label', undefined],
    ];
    for (const [change, field, index] of cases) {
      const res = await post(rule({ replaces, ...change }));
      expect([change, res.status, res.body.field, res.body.index]).toEqual([
        change,
        400,
        field,
        index,
      ]);
    }
    expect(engine.listGrants().map((g) => g.id)).toEqual([replaces]);
    expect(db.getActiveGrants().map((g) => g.id)).toEqual([replaces]);
    const forever = rule({
      effect: 'deny',
      what: [{ kind: 'everything' }],
      duration_ms: 3650 * DAY,
    });
    expect((await post(forever)).status).toBe(200);
  });

  it('returns the rule as GET /hitl/grants lists it, with the label it was given', async () => {
    const post = await api();
    const res = await post(rule({ label: 'w-8f3a' }));
    expect(res.body.rule.label).toBe('w-8f3a');
    const app = Fastify();
    registerGrantRoutes(app, engine, '/hitl');
    const listed = await app.inject({ method: 'GET', url: '/hitl/grants' });
    expect(listed.json()).toEqual({ grants: [res.body.rule] });
    engine = openEngine();
    expect(engine.listGrants()[0].label).toBe('w-8f3a');
  });

  it('replaces in one step, in memory and on disk; a second edit of the same rule gets 409', async () => {
    const post = await api();
    const old = await post(rule());
    const edit = rule({ effect: 'deny', replaces: old.body.rule.id });
    const results = await Promise.all([post(edit), post(edit)]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
    const id = results.find((r) => r.status === 200)!.body.rule.id;
    expect(engine.listGrants().map((g) => g.id)).toEqual([id]);
    expect(db.getActiveGrants().map((g) => g.id)).toEqual([id]);
  });

  it('keeps the old rule when writing the new one fails', async () => {
    const post = await api();
    const old = await post(rule());
    const real = engine.grants.build.bind(engine.grants);
    // A duplicate primary key makes the INSERT fail after the UPDATE.
    vi.spyOn(engine.grants, 'build').mockImplementation((g) => ({
      ...real(g),
      id: old.body.rule.id,
    }));
    expect((await post(rule({ replaces: old.body.rule.id }))).status).toBe(500);
    expect(engine.listGrants()).toHaveLength(1);
    expect(db.getActiveGrants().map((g) => g.id)).toEqual([old.body.rule.id]);
  });

  it('calls during edits see the old or the new rule, never a gap', async () => {
    const post = await api();
    let id = (await post(rule({ effect: 'deny' }))).body.rule.id as string;
    let done = false;
    const seen = { blocked: 0, other: 0 };
    const caller = (async () => {
      while (!done) {
        const next = vi.fn();
        const res = await hitlGateMiddleware()(gateCtx('mac', 'mail/read:get').ctx, next);
        if (res?.text?.startsWith('Blocked') && !next.mock.calls.length) seen.blocked++;
        else seen.other++;
        await new Promise((r) => setImmediate(r));
      }
    })();
    for (let i = 0; i < 50; i++) {
      const wide = i % 2 ? 'ns:mail' : 'ns:mail/read';
      const res = await post(
        rule({ effect: 'deny', replaces: id, what: [{ kind: 'profile', profile: wide }] })
      );
      expect(res.status).toBe(200);
      id = res.body.rule.id;
    }
    done = true;
    await caller;
    expect(seen.other).toBe(0);
    expect(seen.blocked).toBeGreaterThan(50);
  });

  it('decides the request it was made from, even an escalated one, and other covered ones', async () => {
    const post = await api();
    const first = ask(subject('mac', 'mail/read:get', { escalated: true }));
    const second = ask(subject('mac', 'mail/read:get'));
    const other = ask(subject('mac', 'mail/write:send'));
    const wrong = await post(rule({ request: other.id }));
    expect([wrong.status, wrong.body.field]).toEqual([400, 'request']);
    expect(engine.listGrants()).toEqual([]);
    const res = await post(rule({ request: first.id }));
    expect(res.body.approved).toEqual([first.id, second.id]);
    expect(await first.result).toBe('approved');
    expect(engine.getPending().map((p) => p.id)).toEqual([other.id]);
    expect((await post(rule({ request: first.id }))).status).toBe(404);
    expect(engine.listGrants()).toHaveLength(1);
    const block = await post(
      rule({ effect: 'deny', request: other.id, what: [{ kind: 'profile', profile: 'ns:mail' }] })
    );
    expect(block.body.denied).toEqual([other.id]);
  });

  it('survives a restart next to old grants, and old grants keep working', async () => {
    const post = await api();
    const s = subject('agent-a', 'mail/write:send');
    const oldAllow = engine.createOperatorGrant({
      agentId: 'agent-a',
      scope: { kind: 'tool', tool: 'mail/write:send' },
    });
    const res = await post(rule({ effect: 'deny', who: [{ kind: 'group', group: 'agent-a' }] }));
    const before = engine.listGrants();
    engine = openEngine();
    expect(engine.listGrants()).toEqual(before);
    expect(engine.consumeGrant(s)?.id).toBe(oldAllow.id);
    expect(engine.findDenyGrant(subject('agent-a-bank', 'mail/read:get'))?.id).toBe(
      res.body.rule.id
    );
    expect(res.body.rule).toMatchObject({
      who: [{ kind: 'group', group: 'agent-a' }],
      scope: { kind: 'any', any: [{ kind: 'profile', profile: 'ns:mail/read' }] },
      effect: 'deny',
    });
    expect(res.body.rule).not.toHaveProperty('agentId');
    // An old grant can be turned into a rule, too.
    expect((await post(rule({ replaces: oldAllow.id }))).status).toBe(200);
    expect(engine.consumeGrant(s)).toBeUndefined();
  });
});

describe('a rule for exactly this call', () => {
  const tool = 'mail/write:send';
  const args = { to: 'a@example.org', password: 'secret-value' };
  const exact = (agentId: string, a: Record<string, unknown> = args, o = {}) =>
    subject(agentId, tool, { fingerprint: fingerprintCall(tool, a), ...o });
  const open = (s: ApprovalSubject, a: Record<string, unknown> = args) =>
    engine.create({ agentId: s.agentId, tool: s.tool, args: a, kind: 'call', subject: s });
  const call = [{ kind: 'call' }];
  const ok = (s: ApprovalSubject) => engine.consumeGrant(s) !== undefined;

  it('covers the same call of a group or of everyone, and approves the request', async () => {
    const post = await api();
    for (const [who, other] of [
      [{ kind: 'group', group: 'agent-a' }, false],
      [{ kind: 'everyone' }, true],
    ] as const) {
      const first = open(exact('agent-a'));
      const second = open(exact('agent-a-bank'));
      const res = await post(rule({ who: [who], what: call, request: first.id }));
      expect([res.status, res.body.approved]).toEqual([200, [first.id, second.id]]);
      expect(ok(exact('agent-a-bank'))).toBe(true);
      expect(ok(exact('mac'))).toBe(other);
      expect(ok(exact('agent-a', { ...args, to: 'b@example.org' }))).toBe(false);
      expect(ok(subject('agent-a', 'mail/read:get'))).toBe(false);
      engine.revokeGrant(res.body.rule.id);
    }
  });

  it('holds for an escalated call, but does not widen its neighbours to one', async () => {
    const post = await api();
    const s = exact('mac', args, { escalated: true });
    const what = [...call, { kind: 'profile', profile: 'ns:mail' }];
    expect((await post(rule({ what, request: open(s).id }))).status).toBe(200);
    expect(ok(s)).toBe(true);
    expect(ok(exact('mac', {}, { escalated: true }))).toBe(false);
    expect(ok(exact('mac', {}))).toBe(true);
  });

  it('blocks exactly this call', async () => {
    const post = await api();
    const t = open(exact('mac'));
    const res = await post(rule({ effect: 'deny', what: call, request: t.id }));
    expect(res.body.denied).toEqual([t.id]);
    expect(engine.findDenyGrant(exact('mac'))).toBeDefined();
    expect(engine.findDenyGrant(exact('mac', {}))).toBeUndefined();
  });

  it('lists the redacted arguments, names only the tool in the label, survives a restart', async () => {
    const redactArgs = vi.fn(() => ({ to: 'a@example.org', password: '[REDACTED]' }));
    Object.assign((engine as unknown as { auditLogger: object }).auditLogger, { redactArgs });
    const post = await api();
    const res = await post(rule({ what: call, request: open(exact('mac')).id }));
    expect(res.body.rule.scope.any).toEqual([
      {
        kind: 'call',
        tool,
        fingerprint: fingerprintCall(tool, args),
        args: { to: 'a@example.org', password: '[REDACTED]' },
      },
    ]);
    expect(res.body.rule.label).toBe('one mail/write:send call for 15m');
    expect(JSON.stringify(db.getActiveGrants())).not.toContain('secret-value');
    engine = openEngine();
    expect(ok(exact('mac'))).toBe(true);
  });

  it('does not keep very large arguments', async () => {
    const post = await api();
    const big = { body: 'x'.repeat(9000) };
    const res = await post(rule({ what: call, request: open(exact('mac', big), big).id }));
    expect(res.body.rule.scope.any[0]).toMatchObject({ args_omitted: true });
    expect(res.body.rule.scope.any[0]).not.toHaveProperty('args');
    expect(ok(exact('mac', big))).toBe(true);
  });

  it('an edit keeps the call, from a rule and from an old call grant', async () => {
    const post = await api();
    const old = await post(rule({ what: call, request: open(exact('mac')).id }));
    const res = await post(
      rule({ what: call, who: [{ kind: 'everyone' }], replaces: old.body.rule.id })
    );
    expect(res.body.rule.scope).toEqual(old.body.rule.scope);
    expect(ok(exact('agent-a-other'))).toBe(true);
    engine.revokeGrant(res.body.rule.id);
    const grant = engine.grants.create({
      agentId: 'mac',
      scope: { kind: 'call', tool, fingerprint: fingerprintCall(tool, args) },
      source: 'approval',
    });
    await post(rule({ what: call, who: [{ kind: 'everyone' }], replaces: grant.id }));
    expect(ok(exact('agent-a-other'))).toBe(true);
  });

  it('a call grant made from a request lists its arguments too, one from a plan does not', async () => {
    const row = (t: string) => ({
      tool: t,
      args: JSON.stringify({ to: 'a@example.org', _airlock: { reason: 'r' } }),
    });
    const rows: Record<string, unknown> = { r1: row(tool), r2: row('airlock/request_approval') };
    const { auditLogger } = engine as unknown as { auditLogger: object };
    Object.assign(auditLogger, { getHitlById: (id: string) => rows[id] });
    const make = (approvalId: string) =>
      engine.grants.create({
        agentId: 'mac',
        scope: { kind: 'call', tool, fingerprint: approvalId },
        source: 'approval',
        approvalId,
      });
    const [fromRequest, fromPlan] = [make('r1'), make('r2')];
    const app = Fastify();
    registerGrantRoutes(app, engine, '/hitl');
    const { grants } = (await app.inject({ method: 'GET', url: '/hitl/grants' })).json();
    expect(grants[0].scope).toEqual({ ...fromRequest.scope, args: { to: 'a@example.org' } });
    expect(grants[1].scope).toEqual(fromPlan.scope);
    const post = await api();
    const res = await post(rule({ what: call, replaces: fromRequest.id }));
    expect(res.body.rule.scope.any).toEqual([grants[0].scope]);
  });

  it('is refused without a call to stand for, and changes nothing', async () => {
    const post = await api();
    const plain = (await post(rule())).body.rule.id as string;
    const id = open(exact('mac')).id;
    const cases: [Record<string, unknown>, number, string][] = [
      [{ what: call }, 400, 'what'],
      [{ what: call, replaces: plain }, 400, 'what'],
      [{ what: call, replaces: 'gone' }, 409, 'replaces'],
      [{ what: [...call, ...call], request: id }, 400, 'what'],
      [{ what: [{ kind: 'call', tool, fingerprint: 'made-up' }], request: id }, 400, 'what'],
      [{ what: call, request: id, who: [{ kind: 'agent', agent: 'agent-a' }] }, 400, 'request'],
    ];
    for (const [change, status, field] of cases) {
      const res = await post(rule(change));
      expect([change, res.status, res.body.field]).toEqual([change, status, field]);
    }
    expect(engine.listGrants().map((g) => g.id)).toEqual([plain]);
  });
});

describe('tools whose approval opens more than the call (exactOnly)', () => {
  const tool = 'mail/read:get';
  const s = (agentId = 'agent-a', a = { entry: 'x' }) =>
    subject(agentId, tool, { fingerprint: fingerprintCall(tool, a), exactOnly: true });
  const open = () =>
    engine.create({ agentId: 'agent-a', tool, args: { entry: 'x' }, kind: 'call', subject: s() });
  const who = [
    { kind: 'agent', agent: 'agent-a' },
    { kind: 'group', group: 'agent-a' },
    { kind: 'everyone' },
  ];
  const broad = [
    { kind: 'everything' },
    { kind: 'profile', profile: 'ns:mail/read' },
    { kind: 'tool', tool },
  ];

  it.each(who.flatMap((w) => broad.map((b) => [w, b])))(
    '%j with %j: an allow does not cover it, a block does',
    async (w, b) => {
      const post = await api();
      const t = open();
      const res = await post(rule({ who: [w], what: [b] }));
      expect([res.status, res.body.approved]).toEqual([200, []]);
      expect(engine.consumeGrant(s())).toBeUndefined();
      // Other tools are covered as always.
      expect(engine.consumeGrant(subject('agent-a', tool))).toBeDefined();
      // Made from the request itself it is refused, instead of never holding again.
      const from = await post(rule({ who: [w], what: [b], request: t.id }));
      expect([from.status, from.body.field]).toEqual([400, 'request']);
      const block = await post(rule({ effect: 'deny', who: [w], what: [b], request: t.id }));
      expect(block.body.denied).toEqual([t.id]);
      expect(engine.findDenyGrant(s())).toBeDefined();
    }
  );

  it.each(who)('%j with exactly this call covers it', async (w) => {
    const post = await api();
    const t = open();
    expect(engine.getPending()[0]).toMatchObject({ exactOnly: true });
    expect(engine.getPending()[0]).not.toHaveProperty('grantOptions');
    const res = await post(rule({ who: [w], what: [{ kind: 'call' }], request: t.id }));
    expect(res.body.approved).toEqual([t.id]);
    expect(engine.consumeGrant(s())).toBeDefined();
    expect(engine.consumeGrant(s('agent-a', { entry: 'y' }))).toBeUndefined();
  });

  it('older grants: broad ones no longer cover it, the exact call with a duration does', () => {
    for (const scope of [
      { kind: 'tool', tool },
      { kind: 'provider', provider: 'mail' },
      { kind: 'profile', profile: 'ns:mail/read' },
    ] as const) {
      engine.createOperatorGrant({ agentId: 'agent-a', scope });
    }
    expect(engine.consumeGrant(s())).toBeUndefined();
    const t = open();
    expect(() => engine.approve(t.id, { grant: { scope: 'tool' } })).toThrow('exactly this call');
    expect(engine.hasPending(t.id)).toBe(true);
    engine.approve(t.id, { grant: { scope: 'call', durationMs: MIN } });
    expect(engine.consumeGrant(s())?.scope.kind).toBe('call');
  });
});

describe('groups in the config', () => {
  it('accepts plain group names only', () => {
    expect(AgentConfig.parse({ groups: ['agent-a'] }).groups).toEqual(['agent-a']);
    expect(AgentConfig.parse({}).groups).toBeUndefined();
    expect(AgentConfig.safeParse({ groups: ['agent-a*'] }).success).toBe(false);
  });
});

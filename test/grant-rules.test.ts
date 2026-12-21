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

describe('groups in the config', () => {
  it('accepts plain group names only', () => {
    expect(AgentConfig.parse({ groups: ['agent-a'] }).groups).toEqual(['agent-a']);
    expect(AgentConfig.parse({}).groups).toBeUndefined();
    expect(AgentConfig.safeParse({ groups: ['agent-a*'] }).success).toBe(false);
  });
});

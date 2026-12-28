import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AllowlistEngine } from '../src/allowlist/engine.js';
import type { AuditLogger } from '../src/audit/logger.js';
import type { Config } from '../src/config/loader.js';
import type { AgentConfig } from '../src/config/schema.js';
import { EVENT_NOTIFICATIONS, EVENTS_ERROR_CODES } from '../src/events/protocol.js';
import { EventRegistry } from '../src/events/registry.js';
import { EventService, type EventUpstreamPool } from '../src/events/service.js';
import { EventStreamManager } from '../src/events/stream-manager.js';
import { HitlBatcher } from '../src/hitl/batcher.js';
import { HitlEngine } from '../src/hitl/engine.js';
import type { RuleInput } from '../src/hitl/rules.js';
import { createGrantStore } from '../src/hitl/runtime.js';

// Blocks and event subscriptions: polls, streams, and streams that are already open.
const EVENT = 'mail/new';
const params = { name: EVENT, arguments: {}, cursor: null };
type StreamCallbacks = Parameters<EventUpstreamPool['openEventStream']>[2];

let engine: HitlEngine;
let service: EventService;
let log: ReturnType<typeof vi.fn>;
let pollEvents: ReturnType<typeof vi.fn>;
let streams: { emit: (id: string) => Promise<void>; closed: boolean }[];
let agents: Record<string, AgentConfig>;

function agent(extra: Partial<AgentConfig>): AgentConfig {
  return {
    allow: [],
    ask: [],
    deny: [],
    middleware: [],
    tool_overrides: {},
    ...extra,
  } as unknown as AgentConfig;
}

beforeEach(async () => {
  agents = {
    open: agent({ events: { allow: ['mail/*'], ask: [], deny: [] }, services: ['post'] }),
    asks: agent({ events: { allow: [], ask: ['mail/*'], deny: [] } }),
  };
  const tool_groups = {
    post: { match: 'mail/*', levels: { read: { tools: ['get'], includes: [] } } },
  };
  const config = {
    agents,
    profiles: {
      mail: { allow: [], ask: [], deny: [], events: { allow: ['mail/*'], ask: [], deny: [] } },
      other: { allow: ['mail/*'], ask: [], deny: [], events: { allow: [], ask: [], deny: [] } },
    },
  } as unknown as Config;
  const allowlist = new AllowlistEngine(agents, tool_groups);
  log = vi.fn();
  const auditLogger = {
    log,
    insertHitl: vi.fn(),
    updateHitlStatus: vi.fn(),
    getPendingHitl: vi.fn().mockReturnValue([]),
  } as unknown as AuditLogger;
  engine = new HitlEngine(auditLogger, { notify: vi.fn(), stop: vi.fn() } as never, 5000, {
    grants: createGrantStore(
      auditLogger,
      () => config,
      () => allowlist.tree
    ),
  });
  streams = [];
  pollEvents = vi.fn(async () => ({ events: [], cursor: 'up_1' }));
  const pool = {
    getMcpIds: () => ['mail'],
    isReady: () => true,
    supportsEvents: () => true,
    listEvents: async () => [
      { name: 'new', delivery: ['poll', 'push'], inputSchema: { type: 'object' } },
    ],
    pollEvents,
    openEventStream: async (_id: string, _p: unknown, on: StreamCallbacks) => {
      let end!: (o: { cause: 'local' }) => void;
      const closed = new Promise<{ cause: 'local' }>((resolve) => (end = resolve));
      const stream = {
        closed: false,
        emit: async (eventId: string) =>
          on.onEvent?.({ eventId, name: 'new', timestamp: '2026-01-01T00:00:00Z', data: {} }),
      };
      streams.push(stream);
      await on.onActive?.({ cursor: 'c', heartbeatMs: 10_000 });
      return {
        active: { cursor: 'c', heartbeatMs: 10_000 },
        closed,
        close: async () => {
          stream.closed = true;
          end({ cause: 'local' });
        },
      };
    },
  };
  const registry = new EventRegistry(pool as never, allowlist);
  await registry.refresh();
  service = new EventService({
    pool: pool as never,
    registry,
    allowlist,
    streamManager: new EventStreamManager(() => ({
      maxEventStreamsPerAgent: 16,
      maxEventStreamsGlobal: 16,
    })),
    hitlEngine: engine,
    hitlBatcher: new HitlBatcher(5),
    auditLogger,
    getAgentConfig: (id) => agents[id],
  });
});

const ctx = (agentId: string, session = 's1') => {
  const sent: { method: string; params?: Record<string, unknown> }[] = [];
  return {
    sent,
    agentId,
    agentConfig: agents[agentId],
    requestId: 'req',
    downstreamSessionId: session,
    notify: async (n: unknown) => void sent.push(n as (typeof sent)[number]),
  };
};

const everything: Pick<RuleInput, 'who' | 'what'> = {
  who: [{ kind: 'everyone' }],
  what: [{ kind: 'everything' }],
};
const block = (rule: Partial<RuleInput> = {}) =>
  engine.applyRule({ effect: 'deny', durationMs: 60_000, ...everything, ...rule }).rule;

const forbidden = {
  code: EVENTS_ERROR_CODES.Forbidden,
  message: expect.stringMatching(/^Blocked by the operator until /),
};

describe('a block and event subscriptions', () => {
  it.each(['open', 'asks'])('refuses poll and push for agent %s without asking', async (id) => {
    const rule = block();
    await expect(service.handlePoll(ctx(id), params)).rejects.toMatchObject(forbidden);
    await expect(service.handleStream(ctx(id), params)).rejects.toMatchObject(forbidden);
    expect(engine.getPending()).toHaveLength(0);
    expect(pollEvents).not.toHaveBeenCalled();
    expect(streams).toHaveLength(0);
    expect(log).toHaveBeenCalledWith(
      expect.objectContaining({
        agent_id: id,
        tool: `event:${EVENT}`,
        result: 'hitl_denied',
        hitl_code: `rule:${rule.id}`,
      })
    );
    engine.revokeGrant(rule.id);
    if (id === 'open') await expect(service.handlePoll(ctx(id), params)).resolves.toBeDefined();
  });

  it('wins over an allow of exactly this event', async () => {
    engine.createOperatorGrant({
      agentId: 'asks',
      scope: { kind: 'tool', tool: `event:${EVENT}` },
    });
    block();
    await expect(service.handlePoll(ctx('asks'), params)).rejects.toMatchObject(forbidden);
  });

  it.each<[string, Partial<RuleInput>, boolean]>([
    ['the event', { what: [{ kind: 'tool', tool: `event:${EVENT}` }] }, true],
    ['another event', { what: [{ kind: 'tool', tool: 'event:mail/gone' }] }, false],
    ['a profile that lists it', { what: [{ kind: 'profile', profile: 'mail' }] }, true],
    ['a profile with tools only', { what: [{ kind: 'profile', profile: 'other' }] }, false],
    ['its service', { what: [{ kind: 'node', node: 'post' }] }, true],
    ['a level of its service', { what: [{ kind: 'node', node: 'post:read' }] }, false],
    ['its agent', { who: [{ kind: 'agent', agent: 'open' }] }, true],
    ['another agent', { who: [{ kind: 'agent', agent: 'asks' }] }, false],
  ])('on %s', async (_name, rule, covered) => {
    block(rule);
    const poll = service.handlePoll(ctx('open'), params);
    if (covered) await expect(poll).rejects.toMatchObject(forbidden);
    else await expect(poll).resolves.toBeDefined();
  });

  it('on the provider or a tier', async () => {
    for (const scope of [
      { kind: 'provider', provider: 'mail' },
      { kind: 'tier', tier: 'read' },
    ] as const) {
      const { id } = engine.createOperatorGrant({ agentId: 'open', scope, effect: 'deny' });
      await expect(service.handlePoll(ctx('open'), params)).rejects.toMatchObject(forbidden);
      engine.revokeGrant(id);
    }
  });

  it('denies a subscription that waits for approval', async () => {
    const poll = service.handlePoll(ctx('asks'), params);
    const refused = expect(poll).rejects.toMatchObject(forbidden);
    expect(engine.getPending()).toHaveLength(1);
    block();
    await refused;
    expect(pollEvents).not.toHaveBeenCalled();
  });

  it('holds back what a running poll brings, and an approved cursor goes on afterwards', async () => {
    const first = service.handlePoll(ctx('asks'), params);
    engine.approve(engine.getPending()[0].id);
    const { cursor } = await first;

    let rule: { id: string } | undefined;
    pollEvents.mockImplementationOnce(async () => {
      rule = block();
      return { events: [], cursor: 'up_2' };
    });
    const next = { ...params, cursor };
    await expect(service.handlePoll(ctx('asks'), next)).rejects.toMatchObject(forbidden);
    await expect(service.handlePoll(ctx('asks'), next)).rejects.toMatchObject(forbidden);

    engine.revokeGrant(rule!.id);
    await expect(service.handlePoll(ctx('asks'), next)).resolves.toBeDefined();
    expect(pollEvents.mock.lastCall?.[1]).toMatchObject({ cursor: 'up_1' });
    expect(engine.getPending()).toHaveLength(0);
  });

  it.each(['open', 'asks'])('ends the open stream of agent %s at once', async (id) => {
    const c = ctx(id);
    const stream = service.handleStream(c, params);
    if (id === 'asks') engine.approve(engine.getPending()[0].id);
    await vi.waitFor(() => expect(c.sent).toHaveLength(1));
    await streams[0].emit('e1');
    block();
    await stream;
    expect(streams[0].closed).toBe(true);
    await streams[0].emit('e2');
    expect(c.sent.map((n) => n.method)).toEqual([
      EVENT_NOTIFICATIONS.active,
      EVENT_NOTIFICATIONS.event,
      EVENT_NOTIFICATIONS.terminated,
    ]);
    expect(c.sent[2].params?.error).toMatchObject(forbidden);
  });

  it('ends only the streams of the blocked session', async () => {
    const one = ctx('open', 's1');
    const two = ctx('open', 's2');
    const first = service.handleStream(one, params);
    const second = service.handleStream(two, params);
    await vi.waitFor(() => expect(streams).toHaveLength(2));
    engine.grants.create({
      agentId: 'open',
      sessionId: 's1',
      scope: { kind: 'tool', tool: `event:${EVENT}` },
      source: 'operator',
      effect: 'deny',
    });
    await first;
    expect(streams.map((s) => s.closed)).toEqual([true, false]);
    await streams[1].emit('e1');
    expect(two.sent.at(-1)?.method).toBe(EVENT_NOTIFICATIONS.event);
    block();
    await second;
  });
});

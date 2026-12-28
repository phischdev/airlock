/**
 * `notifications/cancelled` from 2025-era clients over the stateless HTTP plane: a separate POST that
 * has to find the parked call. Real Fastify, real MCP SDK handler, real approval gate.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import Fastify, { type FastifyInstance } from 'fastify';
import type { AddressInfo } from 'net';
import { AllowlistEngine } from '../src/allowlist/engine.js';
import type { AuditLogger } from '../src/audit/logger.js';
import type { BackendAdapter } from '../src/backend/types.js';
import type { AgentConfig } from '../src/config/schema.js';
import { HitlBatcher } from '../src/hitl/batcher.js';
import { HitlEngine } from '../src/hitl/engine.js';
import { ToolRegistry } from '../src/registry/registry.js';
import type { AgentServerDeps } from '../src/transport/agent-server.js';
import { httpServerPlugin } from '../src/transport/http-server.js';

const agent = (): AgentConfig =>
  ({
    allow: [],
    ask: ['tools/*'],
    deny: [],
    tool_overrides: {},
    exec: { allow: [], ask: [], deny: ['*'], env: {}, default_timeout_ms: 5000 },
    http: { domain_allowlist: [], max_response_bytes: 1048576, timeout_ms: 5000 },
    sandbox: {
      enabled: false,
      presets: [],
      filesystem: { allow_write: [], deny_read: [], deny_write: [] },
      network: { allowed_domains: [], denied_domains: [] },
      overrides: {},
    },
    middleware: [],
    extends: [],
  }) as AgentConfig;

let app: FastifyInstance;
let port: number;
let engine: HitlEngine;
let ran: { tag: string; signal: AbortSignal | undefined }[];
let finish: () => void;
let hold: Promise<void> | undefined;

beforeEach(async () => {
  ran = [];
  hold = undefined;
  const adapter: BackendAdapter = {
    id: 'mcp:tools',
    listTools: async () => [
      {
        name: 'tools/run',
        description: 'x',
        inputSchema: { type: 'object' as const, properties: { tag: { type: 'string' } } },
      },
    ],
    call: async (toolCall) => {
      ran.push({
        tag: String(toolCall.args.tag),
        signal: toolCall.signal,
      });
      await hold;
      return {
        success: true,
        data: { content: [{ type: 'text', text: `ran ${String(toolCall.args.tag)}` }] },
      };
    },
    stop: async () => {},
  };
  const agents = { a: agent(), b: agent() };
  const allowlist = new AllowlistEngine(agents);
  const registry = new ToolRegistry([adapter], allowlist, agents);
  await registry.refresh();
  const auditLogger = {
    log: vi.fn(),
    insertHitl: vi.fn(),
    updateHitlStatus: vi.fn(),
    getPendingHitl: vi.fn().mockReturnValue([]),
  } as unknown as AuditLogger;
  const provider = { init: vi.fn(), notify: vi.fn(), stop: vi.fn() };
  engine = new HitlEngine(auditLogger, provider as never, 20_000);
  const hitlBatcher = new HitlBatcher(5);
  const getDeps = (id: string): AgentServerDeps | undefined =>
    id in agents
      ? {
          agentId: id,
          agentConfig: agents[id as 'a' | 'b'],
          registry,
          allowlist,
          hitlEngine: engine,
          hitlBatcher,
          hitlProvider: provider as never,
          auditLogger,
        }
      : undefined;
  app = Fastify({ logger: false, forceCloseConnections: true });
  await app.register(httpServerPlugin, { getDeps, resolveSessionId: (a, s) => `${a}:${s}` });
  await app.listen({ port: 0, host: '127.0.0.1' });
  port = (app.server.address() as AddressInfo).port;
});

afterEach(async () => {
  finish?.();
  await app.close();
});

interface From {
  agent?: string;
  session?: string;
}

function post(body: unknown, from: From = {}): Promise<Response> {
  return fetch(`http://127.0.0.1:${port}/agents/${from.agent ?? 'a'}/mcp`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      'MCP-Protocol-Version': '2025-11-25',
      ...(from.session ? { 'X-Airlock-Session-Id': from.session } : {}),
    },
    body: JSON.stringify(body),
  });
}

/** Start a call and wait until it is parked. The response stays open, as 2025 clients leave it. */
async function park(
  id: string | number,
  tag: string,
  from: From = {}
): Promise<{ answer: Promise<string> }> {
  const before = engine.getPending().length;
  const answer = post(
    {
      jsonrpc: '2.0',
      id,
      method: 'tools/call',
      params: { name: 'tools_run', arguments: { tag, _airlock: { reason: 'Testing cancel.' } } },
    },
    from
  ).then((r) => r.text());
  await vi.waitFor(() => expect(engine.getPending()).toHaveLength(before + 1));
  return { answer };
}

async function cancel(requestId: string | number, from: From = {}): Promise<void> {
  const res = await post(
    { jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId, reason: 'test' } },
    from
  );
  expect(res.status).toBe(202);
  // The notification is handled after the 202, so give a wrong withdrawal the time to show.
  await new Promise((resolve) => setTimeout(resolve, 100));
}

const answerOf = (parked: { answer: Promise<string> }): Promise<string> => parked.answer;

describe('notifications/cancelled from a 2025-era client', () => {
  it('withdraws the parked call, and a late approval runs nothing', async () => {
    const parked = await park(7, 'x');
    const { code } = engine.getPending()[0];
    await cancel(7);
    expect(engine.getPending()).toHaveLength(0);
    engine.approveByCode(code);
    expect(await answerOf(parked)).toContain('"error"');
    expect(ran).toEqual([]);
  });

  it('works the same with a session, and with a string id', async () => {
    const parked = await park('req-7', 'x', { session: 's1' });
    await cancel('req-7', { session: 's1' });
    expect(engine.getPending()).toHaveLength(0);
    await answerOf(parked);
  });

  it.each<[string, string | number, From]>([
    ['another agent', 7, { agent: 'b' }],
    ['another session', 7, { session: 's2' }],
    ['no session', 7, {}],
    ['the id as another type', '7', { session: 's1' }],
    ['an unknown id', 8, { session: 's1' }],
  ])('does nothing for %s', async (_label, id, from) => {
    const parked = await park(7, 'x', { session: 's1' });
    await cancel(id, from);
    expect(engine.getPending()).toHaveLength(1);
    engine.approveByCode(engine.getPending()[0].code);
    expect(await answerOf(parked)).toContain('ran x');
  });

  it('does nothing when two connections use the same id', async () => {
    const parked = [await park(7, 'x'), await park(7, 'y')];
    await cancel(7);
    expect(engine.getPending()).toHaveLength(2);
    for (const { code } of engine.getPending()) engine.approveByCode(code);
    await Promise.all(parked.map(answerOf));
    expect(ran.map((r) => r.tag).sort()).toEqual(['x', 'y']);
  });

  it('tells two connections with the same id apart by their session', async () => {
    const x = await park(7, 'x', { session: 's1' });
    const y = await park(7, 'y', { session: 's2' });
    await cancel(7, { session: 's1' });
    expect(engine.getPending()).toHaveLength(1);
    engine.approveByCode(engine.getPending()[0].code);
    await answerOf(x);
    expect(await answerOf(y)).toContain('ran y');
    expect(ran.map((r) => r.tag)).toEqual(['y']);
  });

  it('leaves a call alone that the provider already has', async () => {
    hold = new Promise((resolve) => (finish = resolve));
    const parked = await park(7, 'x');
    engine.approveByCode(engine.getPending()[0].code);
    await vi.waitFor(() => expect(ran).toHaveLength(1));
    await cancel(7);
    expect(ran[0].signal?.aborted).toBe(false);
    finish();
    expect(await answerOf(parked)).toContain('ran x');
  });

  it('forgets a call once it is answered, so its id can be used again', async () => {
    const first = await park(7, 'x');
    engine.approveByCode(engine.getPending()[0].code);
    await answerOf(first);
    const second = await park(7, 'y');
    await cancel(7);
    expect(engine.getPending()).toHaveLength(0);
    await answerOf(second);
    expect(ran.map((r) => r.tag)).toEqual(['x']);
  });
});

describe('cancelling through the SDK client', () => {
  it.each([
    ['2025 handshake', undefined],
    ['2026-07-28', { versionNegotiation: { mode: { pin: '2026-07-28' } } }],
  ])('withdraws the call with the %s', async (_label, options) => {
    const client = new Client({ name: 't', version: '0' }, options as never);
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/agents/a/mcp`))
    );
    const ac = new AbortController();
    const call = client
      .callTool(
        { name: 'tools_run', arguments: { tag: 'x', _airlock: { reason: 'Testing cancel.' } } },
        { signal: ac.signal }
      )
      .catch(() => 'aborted');
    await vi.waitFor(() => expect(engine.getPending()).toHaveLength(1));
    ac.abort();
    expect(await call).toBe('aborted');
    await vi.waitFor(() => expect(engine.getPending()).toHaveLength(0));
    expect(ran).toEqual([]);
    await client.close();
  });
});

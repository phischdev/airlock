import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parsePage } from '../src/audit/api.js';
import { AuditLogger } from '../src/audit/logger.js';
import { McpBackendAdapter } from '../src/backend/mcp-adapter.js';
import { McpServerConfig } from '../src/config/schema.js';
import { APPROVED_CALL_META_KEY, RECEIPT_META_KEY } from '../src/hitl/receipts.js';
import { executeMiddleware, resetExecuteState } from '../src/middleware/core/execute.js';
import { approvalSubjectFor, hitlGateMiddleware } from '../src/middleware/core/hitl-gate.js';
import type { ToolCallContext } from '../src/middleware/types.js';
import { ToolRegistry } from '../src/registry/registry.js';

// Agent-a calls login/login (approved), the login service calls vault/get as `login`.
type Meta = Record<string, unknown>;
const ARGS = { entry: 'example', website: 'https://example.org' };
const loginConfig = McpServerConfig.parse({
  type: 'http',
  url: 'http://login/mcp',
  approval_receipt: { agent: 'login', tools: ['vault/get'] },
});
const vaultConfig = McpServerConfig.parse({ type: 'http', url: 'http://vault/mcp' });

let dir: string;
let audit: AuditLogger;
let atVault: Meta[];
/** What the login service does while its call is running. */
let duringLogin: (meta: Meta) => Promise<void>;
let registry: ToolRegistry;

beforeEach(() => {
  resetExecuteState();
  dir = mkdtempSync(join(tmpdir(), 'receipts-'));
  audit = new AuditLogger({
    db_path: join(dir, 'audit.db'),
    redact_fields: [],
    retention_days: 0,
  } as never);
  atVault = [];
  duringLogin = async () => {};
  const pool = (run: (meta: Meta) => Promise<void> | void) => ({
    callTool: async (_id: string, _tool: string, _args: unknown, meta: Meta) => {
      await run(meta);
      return { content: [] };
    },
  });
  registry = Object.assign(Object.create(ToolRegistry.prototype) as object, {
    adapters: [
      new McpBackendAdapter('login', pool((m) => duringLogin(m)) as never, loginConfig),
      new McpBackendAdapter('vault', pool((m) => void atVault.push(m)) as never, vaultConfig),
    ],
    agents: {
      'agent-a': { tool_overrides: { 'login/use:login': { alias_of: 'login/login' } } },
    },
    cachedTools: [],
  }) as unknown as ToolRegistry;
});
afterEach(() => {
  audit.stop();
  rmSync(dir, { recursive: true, force: true });
});

type Decision = 'rule' | 'approve' | 'deny' | 'allow';

/** Runs gate and execution as the pipeline does; only the operator's decision is made up. */
async function call(
  o: { id: string; agent: string; tool: string; meta?: Meta; signal?: AbortSignal },
  decision: Decision
) {
  const ctx = {
    callId: o.id,
    agentId: o.agent,
    agentConfig: {},
    toolName: o.tool,
    args: ARGS,
    meta: { policyAsk: decision !== 'allow', mcpRequestMeta: o.meta ?? {} },
    deps: {
      registry,
      auditLogger: audit,
      securityConfig: {},
      hitlBatcher: { add: vi.fn(), remove: vi.fn() },
      hitlEngine: {
        defaultMode: 'sync',
        consumeGrant: () => (decision === 'rule' ? { id: 'g1' } : undefined),
        buildNotification: () => undefined,
        create: () => ({
          id: 't1',
          code: 'c',
          result: Promise.resolve(decision === 'approve' ? 'approved' : 'denied'),
        }),
      },
    },
    startedAt: Date.now(),
    ...(o.signal ? { signal: o.signal } : {}),
  } as unknown as ToolCallContext;
  return hitlGateMiddleware()(ctx, () => executeMiddleware()(ctx, undefined as never));
}
const login = (decision: Decision, o: { meta?: Meta; signal?: AbortSignal } = {}) =>
  call({ id: 'login-call', agent: 'agent-a', tool: 'login/use:login', ...o }, decision);
const get = (meta: Meta, o: { agent?: string; tool?: string } = {}) =>
  call({ id: 'get-call', agent: 'login', tool: 'vault/get', meta, ...o }, 'allow');
const parents = (id: string) =>
  audit.query({ requestIds: [id] }).map((r) => [r.result, r.covered_by]);

describe('approval receipts', () => {
  it.each(['approve', 'rule'] as const)(
    'after %s the follow-up call tells its provider what was approved, once',
    async (decision) => {
      duringLogin = async (meta) => {
        const receipt = { [RECEIPT_META_KEY]: meta[RECEIPT_META_KEY] };
        expect(receipt[RECEIPT_META_KEY]).toMatch(/^[\w-]{43}$/);
        await get(receipt);
        await get(receipt);
      };
      await login(decision);
      expect(atVault).toHaveLength(2);
      expect(atVault[0][APPROVED_CALL_META_KEY]).toEqual({
        agent: 'agent-a',
        tool: 'login/login',
        args: ARGS,
      });
      expect(atVault[0]).not.toHaveProperty([RECEIPT_META_KEY]);
      expect(atVault[1]).not.toHaveProperty([APPROVED_CALL_META_KEY]);
      expect(parents('login-call').every(([, parent]) => parent === null)).toBe(true);
    }
  );

  it('the log names the covering call on the dispatched and the terminal row', async () => {
    duringLogin = async (meta) => void (await get({ [RECEIPT_META_KEY]: meta[RECEIPT_META_KEY] }));
    await login('approve');
    expect(parents('get-call')).toEqual([
      ['success', 'login-call'],
      ['dispatched', 'login-call'],
    ]);
    const page = parsePage({ covered_by: 'other,login-call' });
    expect(page).toEqual({ coveredBy: ['other', 'login-call'] });
    const rows = audit.query(page as { coveredBy: string[] });
    expect(rows.map((r) => r.request_id)).toEqual(['get-call', 'get-call']);
    expect(parsePage({ covered_by: '' })).toHaveProperty('error');
    expect(parsePage({ covered_by: Array(201).fill('x').join(',') })).toHaveProperty('error');
  });

  it('a call the config allows gets no receipt, and a denied one never runs', async () => {
    const seen = vi.fn();
    duringLogin = async (meta) => seen(RECEIPT_META_KEY in meta);
    await login('allow');
    await login('deny');
    expect(seen.mock.calls).toEqual([[false]]);
  });

  it('is worth nothing to another agent or for another tool, and is not used up by them', async () => {
    duringLogin = async (meta) => {
      const receipt = { [RECEIPT_META_KEY]: meta[RECEIPT_META_KEY] };
      await get(receipt, { agent: 'agent-a' });
      await get(receipt, { tool: 'vault/search' });
      await get(receipt);
    };
    await login('approve');
    expect(atVault.map((m) => APPROVED_CALL_META_KEY in m)).toEqual([false, false, true]);
  });

  it('ends with the approved call: finished, failed or cancelled', async () => {
    let receipt: Meta = {};
    const keep = (meta: Meta) => (receipt = { [RECEIPT_META_KEY]: meta[RECEIPT_META_KEY] });
    duringLogin = async (meta) => void keep(meta);
    await login('approve');
    await get(receipt);
    duringLogin = async (meta) => {
      keep(meta);
      throw new Error('login failed');
    };
    await expect(login('approve')).rejects.toThrow('login failed');
    await get(receipt);
    const agent = new AbortController();
    duringLogin = async (meta) => {
      agent.abort();
      await get(keep(meta));
    };
    await login('rule', { signal: agent.signal });
    expect(atVault.map((m) => APPROVED_CALL_META_KEY in m)).toEqual([false, false, false]);
  });

  it('removes what a caller claims by itself', async () => {
    const forged = {
      [RECEIPT_META_KEY]: 'made-up',
      [APPROVED_CALL_META_KEY]: { agent: 'agent-a', tool: 'login/login', args: ARGS },
      other: 1,
      traceparent: `00-${'a'.repeat(32)}-${'b'.repeat(16)}-01`,
    };
    await get(forged);
    expect(atVault[0].traceparent).not.toBe(forged.traceparent); // Airlock sets it
    expect(atVault[0]).toEqual({
      other: 1,
      agentId: 'login',
      authenticatedAgentId: 'login',
      traceparent: expect.stringMatching(/^00-/), // Call chains
    });
    const seen = vi.fn();
    duringLogin = async (meta) => seen(meta);
    await login('allow', { meta: forged });
    expect(seen.mock.calls[0][0]).not.toHaveProperty([RECEIPT_META_KEY]);
    expect(seen.mock.calls[0][0]).not.toHaveProperty([APPROVED_CALL_META_KEY]);
  });

  it('only the tools of a provider with receipts need an exact approval', () => {
    const exactOnly = (toolName: string) =>
      approvalSubjectFor({
        agentId: 'agent-a',
        toolName,
        args: {},
        meta: {},
        deps: { registry },
      } as unknown as ToolCallContext).exactOnly;
    expect(exactOnly('login/use:login')).toBe(true);
    expect(exactOnly('vault/get')).toBeUndefined();
  });

  it('config: agent and tools are both required', () => {
    const parse = (approval_receipt: unknown) =>
      McpServerConfig.safeParse({ type: 'http', url: 'http://x/mcp', approval_receipt }).success;
    expect(parse({ agent: 'login', tools: ['vault/get'] })).toBe(true);
    expect(parse({ agent: 'login', tools: [] })).toBe(false);
    expect(parse({ tools: ['vault/get'] })).toBe(false);
  });
});

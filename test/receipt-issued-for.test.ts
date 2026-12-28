import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AllowlistEngine } from '../src/allowlist/engine.js';
import { AuditLogger } from '../src/audit/logger.js';
import { McpBackendAdapter } from '../src/backend/mcp-adapter.js';
import type { Config } from '../src/config/loader.js';
import { GatewayConfig, McpServerConfig } from '../src/config/schema.js';
import { HitlEngine } from '../src/hitl/engine.js';
import { buildPolicyView } from '../src/hitl/policy-view.js';
import { RECEIPT_META_KEY } from '../src/hitl/receipts.js';
import type { RuleInput } from '../src/hitl/rules.js';
import { createGrantStore } from '../src/hitl/runtime.js';
import { executeMiddleware, resetExecuteState } from '../src/middleware/core/execute.js';
import { hitlGateMiddleware } from '../src/middleware/core/hitl-gate.js';
import type { ToolCallContext } from '../src/middleware/types.js';
import { ToolRegistry } from '../src/registry/registry.js';

// approval_receipt.issued_for: `login` opens a follow-up call, `find` of the same provider does not.
const HOUR = 60 * 60_000;
const ALIAS = 'login/quick'; // agent-a's own name for login/login

let dir: string;
let audit: AuditLogger;
let engine: HitlEngine;
let registry: ToolRegistry;
let config: Config;
/** What the provider offers now; undefined: it cannot be reached. */
let offered: string[] | undefined;
/** Per executed call, whether it carried a receipt. */
let executed: [string, boolean][];

async function setup(issuedFor?: string[]) {
  const approval_receipt = {
    agent: 'login',
    tools: ['vault/get'],
    ...(issuedFor ? { issued_for: issuedFor } : {}),
  };
  const server = { type: 'http', url: 'http://login/mcp', approval_receipt };
  config = GatewayConfig.parse({
    providers: { login: server },
    agents: {
      'agent-a': { ask: ['login/*'], tool_overrides: { [ALIAS]: { alias_of: 'login/login' } } },
    },
  }) as Config;
  const pool = {
    isReady: () => offered !== undefined,
    getInstructions: () => undefined,
    listTools: async () => offered!.map((name) => ({ name, inputSchema: { type: 'object' } })),
    callTool: async (_id: string, tool: string, _args: unknown, meta: Record<string, unknown>) => {
      executed.push([tool, RECEIPT_META_KEY in meta]);
      return { content: [] };
    },
  };
  const adapter = new McpBackendAdapter('login', pool as never, McpServerConfig.parse(server));
  registry = new ToolRegistry([adapter], new AllowlistEngine(config.agents), config.agents);
  await registry.refresh();
}

beforeEach(() => {
  resetExecuteState();
  offered = ['find', 'login'];
  executed = [];
  dir = mkdtempSync(join(tmpdir(), 'issued-for-'));
  audit = new AuditLogger({
    db_path: join(dir, 'audit.db'),
    redact_fields: [],
    retention_days: 0,
  } as never);
  const provider = {
    init: vi.fn(),
    notify: vi.fn().mockResolvedValue(undefined),
    updateApprovalStatus: vi.fn().mockResolvedValue(undefined),
    stop: vi.fn(),
  };
  engine = new HitlEngine(audit, provider as never, 0, {
    grants: createGrantStore(audit, () => config),
  });
});
afterEach(() => {
  audit.stop();
  rmSync(dir, { recursive: true, force: true });
});

const rule = (what: RuleInput['what'], effect: RuleInput['effect'] = 'allow') =>
  engine.applyRule({
    effect,
    who: [{ kind: 'agent', agent: 'agent-a' }],
    what,
    durationMs: HOUR,
  });

/** Runs gate and execution: 'ran', 'blocked', or 'asked' (then approved once if `approve`). */
async function call(toolName: string, approve = false): Promise<string> {
  const ran = executed.length;
  const ctx = {
    callId: `call-${Math.random()}`,
    agentId: 'agent-a',
    agentConfig: config.agents['agent-a'],
    toolName,
    args: {},
    meta: { policyAsk: true },
    deps: {
      registry,
      auditLogger: audit,
      securityConfig: {},
      hitlBatcher: { add: vi.fn(), remove: vi.fn() },
      hitlEngine: engine,
    },
    startedAt: Date.now(),
  } as unknown as ToolCallContext;
  const answer = hitlGateMiddleware()(ctx, () => executeMiddleware()(ctx, undefined as never));
  await new Promise((r) => setTimeout(r, 5));
  const [request] = engine.getPending();
  if (request) {
    if (approve) engine.approve(request.id);
    else engine.deny(request.id);
    await answer;
    return 'asked';
  }
  await answer;
  return executed.length > ran ? 'ran' : 'blocked';
}
const exact = () =>
  Object.fromEntries(
    buildPolicyView({ config, registry, allowlist: new AllowlistEngine(config.agents) }).tools.map(
      (t) => [t.name, t.exactOnly]
    )
  );

describe('approval_receipt.issued_for', () => {
  it('another tool of the provider is an ordinary call: it asks, and a rule allows it', async () => {
    await setup(['login']);
    expect(await call('login/find', true)).toBe('asked');
    rule([{ kind: 'tool', tool: 'login/find' }]);
    expect(await call('login/find')).toBe('ran');
    expect(executed).toEqual([
      ['find', false],
      ['find', false],
    ]);
  });

  it('a named tool still needs an exact approval, also under an alias, and gets a receipt', async () => {
    await setup(['login']);
    rule([{ kind: 'everything' }]);
    rule([
      { kind: 'tool', tool: 'login/login' },
      { kind: 'tool', tool: ALIAS },
    ]);
    expect(await call('login/find')).toBe('ran');
    expect(await call('login/login', true)).toBe('asked');
    expect(await call(ALIAS, true)).toBe('asked');
    expect(executed).toEqual([
      ['find', false],
      ['login', true],
      ['login', true],
    ]);
    expect(exact()).toEqual({ 'login/find': false, 'login/login': true, [ALIAS]: true });
  });

  it('a block wins over the rule, for either tool', async () => {
    await setup(['login']);
    rule([{ kind: 'tool', tool: 'login/find' }]);
    rule([{ kind: 'everything' }], 'deny');
    expect(await call('login/find')).toBe('blocked');
    expect(await call('login/login')).toBe('blocked');
    expect(executed).toEqual([]);
  });

  it('without the field, every tool of the provider needs an exact approval', async () => {
    await setup();
    rule([{ kind: 'everything' }]);
    expect(await call('login/find', true)).toBe('asked');
    expect(executed).toEqual([['find', true]]);
    expect(exact()).toEqual({ 'login/find': true, 'login/login': true, [ALIAS]: true });
  });

  it.each([
    ['a typo', ['logn']],
    ['one of two', ['login', 'refresh']],
    ['the name with its prefix', ['login/login']],
    ['an alias', ['quick']],
    ['a pattern', ['*']],
  ])('%s: a name the provider does not offer keeps all its tools strict', async (_, names) => {
    await setup(names);
    rule([{ kind: 'everything' }]);
    expect(await call('login/find')).toBe('asked');
    expect(await call('login/login')).toBe('asked');
    expect(exact()).toEqual({ 'login/find': true, 'login/login': true, [ALIAS]: true });
    // The receipt itself never goes to a tool that is not named.
    await call('login/find', true);
    expect(executed).toEqual([['find', false]]);
  });

  it('is strict while the provider cannot be reached, and follows what it offers', async () => {
    offered = undefined;
    await setup(['login']);
    rule([{ kind: 'everything' }]);
    expect(await call('login/find')).toBe('asked');
    offered = ['find', 'login'];
    await registry.refresh();
    expect(await call('login/find')).toBe('ran');
    offered = ['find', 'sign_in'];
    await registry.refresh();
    expect(await call('login/find')).toBe('asked');
    expect(await call('login/sign_in')).toBe('asked');
  });

  it('needs at least one name', () => {
    const parse = (issued_for: unknown) =>
      McpServerConfig.safeParse({
        type: 'http',
        url: 'http://x/mcp',
        approval_receipt: { agent: 'login', tools: ['vault/get'], issued_for },
      }).success;
    expect([parse(['login']), parse([]), parse(['']), parse('login')]).toEqual([
      true,
      false,
      false,
      false,
    ]);
  });
});

import { describe, expect, it } from 'vitest';
import { AllowlistEngine } from '../src/allowlist/engine.js';
import { AuditDb } from '../src/audit/db.js';
import type { Config } from '../src/config/loader.js';
import { GatewayConfig } from '../src/config/schema.js';
import {
  fingerprintCall,
  GrantStore,
  type ApprovalSubject,
  type Grant,
  type GrantStoreOptions,
} from '../src/hitl/grants.js';
import { buildPolicyView } from '../src/hitl/policy-view.js';
import { parseRuleInput, ruleCatalog } from '../src/hitl/rule-api.js';
import { RuleError, RULE_AGENT_ID } from '../src/hitl/rules.js';
import { nodeCoversTool } from '../src/tool-groups/covers.js';

// Tool groups, nodes in rules and in the policy view.
const config = GatewayConfig.parse({
  tool_groups: {
    tv: {
      match: 'jungle/tv__*',
      levels: {
        read: { tools: ['shot'] },
        write: { tools: ['press'], includes: ['read'] },
        elevated: { tools: ['install', 'gone'], includes: ['write'] },
      },
    },
    login: { match: 'login/*', levels: { use: { tools: ['login'] } } },
  },
  agents: {
    h: { services: ['tv', 'login'], allow: ['tv:read'] },
    old: { allow: ['jungle/*'] },
  },
}) as Config;
const offered = [
  'jungle/tv__shot',
  'jungle/tv__press',
  'jungle/tv__install',
  'jungle/tv__new',
  'login/login',
];

function setup() {
  const allowlist = new AllowlistEngine(config.agents, config.tool_groups);
  allowlist.tree.setTools(offered.map((name) => ({ name })));
  const options: GrantStoreOptions = {
    nodeCovers: (node, agentId, tool, forDeny) =>
      nodeCoversTool(allowlist.tree, node, agentId, tool, forDeny),
  };
  return { allowlist, options, store: new GrantStore(undefined, options) };
}
const subject = (tool: string, extra: Partial<ApprovalSubject> = {}): ApprovalSubject => ({
  agentId: 'h',
  tool,
  fingerprint: fingerprintCall(tool, {}),
  provider: tool.split('/')[0],
  tier: 'destructive',
  escalated: false,
  ...extra,
});
const rule = (node: string, effect?: 'deny'): Grant => ({
  id: 'r',
  agentId: RULE_AGENT_ID,
  who: [{ kind: 'everyone' }],
  scope: { kind: 'any', any: [{ kind: 'node', node }] },
  source: 'operator',
  createdAt: new Date().toISOString(),
  ...(effect ? { effect } : {}),
});

describe('tool groups: rules', () => {
  it('lets an allow on a level cover what it includes, and a block only the level', () => {
    const { store } = setup();
    expect(store.covers(rule('tv:elevated'), subject('jungle/tv__shot'))).toBe(true);
    expect(store.covers(rule('tv:elevated'), subject('jungle/tv__install'))).toBe(true);
    expect(store.covers(rule('tv:write'), subject('jungle/tv__install'))).toBe(false);
    expect(store.covers(rule('tv:elevated', 'deny'), subject('jungle/tv__shot'), true)).toBe(false);
    expect(store.covers(rule('tv:elevated', 'deny'), subject('jungle/tv__install'), true)).toBe(
      true
    );
  });

  it('lets a service node cover its sorted tools; a block on it covers unsorted ones too', () => {
    const { store } = setup();
    expect(store.covers(rule('tv'), subject('jungle/tv__press'))).toBe(true);
    expect(store.covers(rule('tv'), subject('jungle/tv__new'))).toBe(false);
    expect(store.covers(rule('tv', 'deny'), subject('jungle/tv__new'), true)).toBe(true);
    expect(store.covers(rule('tv'), subject('login/login'))).toBe(false);
  });

  it('never covers a login (exactOnly) with a node allow, but a block does', () => {
    const { store } = setup();
    expect(store.covers(rule('login'), subject('login/login', { exactOnly: true }))).toBe(false);
    expect(store.covers(rule('login:use'), subject('login/login', { exactOnly: true }))).toBe(
      false
    );
    expect(
      store.covers(rule('login', 'deny'), subject('login/login', { exactOnly: true }), true)
    ).toBe(true);
  });

  it('covers nothing for agents without the service', () => {
    const { store } = setup();
    expect(store.covers(rule('tv'), subject('jungle/tv__press', { agentId: 'old' }))).toBe(false);
  });

  it('accepts known nodes in POST /hitl/rules and refuses unknown ones', () => {
    const catalog = ruleCatalog(config, offered);
    const body = (node: string) => ({
      effect: 'allow',
      who: [{ kind: 'agent', agent: 'h' }],
      what: [{ kind: 'node', node }],
      duration_ms: 60_000,
    });
    expect(parseRuleInput(body('tv:elevated'), catalog).what).toEqual([
      { kind: 'node', node: 'tv:elevated' },
    ]);
    expect(parseRuleInput(body('tv'), catalog).what).toHaveLength(1);
    expect(() => parseRuleInput(body('tv:nope'), catalog)).toThrow(RuleError);
    expect(() => parseRuleInput(body('nope'), catalog)).toThrow(/unknown node nope/);
  });
});

describe('tool groups: policy view', () => {
  it('shows services, levels with what they cover, agents and every tool with its rule', () => {
    const { allowlist } = setup();
    const view = buildPolicyView({
      config,
      allowlist,
      registry: {
        getAllTools: () => offered.map((name) => ({ name, inputSchema: { type: 'object' } })),
      },
    } as never);
    const tree = view.tree!;
    expect(tree.services[0]).toEqual({
      id: 'tv',
      match: ['jungle/tv__*'],
      fallback: false,
      levels: [
        { id: 'read', includes: [], covers: ['read'] },
        { id: 'write', includes: ['read'], covers: ['write', 'read'] },
        { id: 'elevated', includes: ['write'], covers: ['elevated', 'write', 'read'] },
      ],
    });
    expect(tree.agents).toEqual({ h: ['tv', 'login'] });
    const byTool = Object.fromEntries(tree.tools.map((t) => [t.tool, t]));
    expect(byTool['jungle/tv__shot']).toMatchObject({
      name: 'tv_read_shot',
      level: 'read',
      available: true,
      agents: { h: { base: 'allow' } },
    });
    expect(byTool['jungle/tv__new']).toMatchObject({
      name: 'tv_unsorted_new',
      level: null,
      agents: { h: { base: 'deny', reason: 'not sorted into a level yet' } },
    });
    expect(byTool['jungle/tv__gone']).toMatchObject({
      level: 'elevated',
      available: false,
      agents: { h: { base: 'ask' } },
    });
    expect(byTool['jungle/tv__install'].agents.old).toBeUndefined();
  });

  it('marks only the tools an approval receipt is issued for as exactOnly', () => {
    const exact = (issued_for?: string[]) => {
      const receipts = { agent: 'h', tools: ['vault/get'], ...(issued_for ? { issued_for } : {}) };
      const view = buildPolicyView({
        config: { ...config, providers: { jungle: { approval_receipt: receipts } } } as never,
        allowlist: setup().allowlist,
        registry: { getAllTools: () => offered.map((name) => ({ name })) } as never,
      });
      return view.tree!.tools.filter((t) => t.exactOnly).map((t) => t.tool);
    };
    const jungle = offered.filter((t) => t.startsWith('jungle/')).concat('jungle/tv__gone');
    expect(exact(['tv__press'])).toEqual(['jungle/tv__press']);
    expect(exact()).toEqual(jungle.sort());
    expect(exact(['tv__press', 'tv__gone'])).toEqual(jungle.sort()); // not offered
  });

  it('has no tree without tool_groups', () => {
    const plain = GatewayConfig.parse({ agents: { old: { allow: ['jungle/*'] } } }) as Config;
    const view = buildPolicyView({
      config: plain,
      allowlist: new AllowlistEngine(plain.agents, plain.tool_groups),
      registry: { getAllTools: () => [] },
    } as never);
    expect(view.tree).toBeUndefined();
  });
});

describe('tool groups: node grant on a pending request', () => {
  it('parses scope node and needs the node', async () => {
    const { parseGrantSpecInput } = await import('../src/hitl/grant-api.js');
    expect(
      parseGrantSpecInput({ scope: 'node', node: 'tv:write', duration_ms: 1000 }).spec
    ).toMatchObject({
      scope: 'node',
      node: 'tv:write',
    });
    expect(parseGrantSpecInput({ scope: 'node' }).error).toMatch(/grant.node is required/);
  });

  // Decided on a request, a node grant names its agent in `agent_id`, not in `who`.
  it.each(['deny', undefined] as const)(
    'is still in force after a restart (effect %s)',
    (effect) => {
      const db = new AuditDb(':memory:');
      try {
        const { options } = setup();
        const input = { ...rule('tv:write', effect), agentId: 'h', who: undefined };
        new GrantStore(db, options).create(input);
        const restarted = new GrantStore(db, options);
        restarted.load();
        const find = (s: ApprovalSubject) => (effect ? restarted.findDeny(s) : restarted.find(s));
        expect(find(subject('jungle/tv__press'))).toBeDefined();
        expect(find(subject('jungle/tv__press', { agentId: 'old' }))).toBeUndefined();
      } finally {
        db.close();
      }
    }
  );

  it('does not load a rule that lost its agents', () => {
    const db = new AuditDb(':memory:');
    try {
      const { options } = setup();
      new GrantStore(db, options).create({ ...rule('tv:write'), who: undefined });
      const restarted = new GrantStore(db, options);
      restarted.load();
      expect(restarted.list()).toEqual([]);
    } finally {
      db.close();
    }
  });

  it('asks the store whether a node covers a tool', () => {
    const { store } = setup();
    expect(store.nodeCovers('tv:elevated', 'h', 'jungle/tv__shot', false)).toBe(true);
    expect(store.nodeCovers('tv:elevated', 'h', 'jungle/tv__shot', true)).toBe(false);
  });
});

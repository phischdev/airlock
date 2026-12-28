import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { Config } from '../config/loader.js';
import type { HitlEngine } from './engine.js';
import { serializeGrant } from './grant-api.js';
import { RuleError, type RuleInput, type RuleWhat, type WhoNode } from './rules.js';
import { compileTree } from '../tool-groups/tree.js';

/** Create or replace a rule over several agents and namespaces, see rules.ts. */

const MAX_NODES = 1000;
/** "Allow everything" is a free pass: always with an end that is near. */
export const MAX_FREE_PASS_MS = 7 * 24 * 60 * 60_000;

const name = z.string().min(1).max(256);
const Who = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('everyone') }),
  z.strictObject({ kind: z.literal('group'), group: name }),
  z.strictObject({ kind: z.literal('agent'), agent: name }),
  z.strictObject({ kind: z.literal('session'), agent: name, session: name }),
]);
const What = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('everything') }),
  z.strictObject({ kind: z.literal('profile'), profile: name }),
  z.strictObject({ kind: z.literal('tool'), tool: name }),
  z.strictObject({ kind: z.literal('call') }),
  // A tool-group node, `service` or `service:level`.
  z.strictObject({ kind: z.literal('node'), node: name }),
]);
const Body = z.strictObject({
  effect: z.enum(['allow', 'deny']),
  who: z.array(Who).min(1).max(MAX_NODES),
  what: z.array(What).min(1).max(MAX_NODES),
  duration_ms: z.number().int().positive(),
  label: z.string().min(1).max(64).optional(),
  replaces: name.optional(),
  request: name.optional(),
});

/** What exists right now. Unknown names are refused instead of silently matching nothing. */
export interface RuleCatalog {
  agents: Set<string>;
  groups: Set<string>;
  profiles: Set<string>;
  tools: Set<string>;
  /** Tool-group nodes (`service`, `service:level`). */
  nodes?: Set<string>;
}

export function ruleCatalog(config: Config, offeredTools: string[]): RuleCatalog {
  const holders = [...Object.values(config.agents), ...Object.values(config.profiles ?? {})];
  const aliases = holders.flatMap((holder) =>
    Object.entries(holder.tool_overrides ?? {})
      .filter(([, override]) => override.alias_of)
      .map(([alias]) => alias)
  );
  return {
    agents: new Set(Object.keys(config.agents)),
    groups: new Set(Object.values(config.agents).flatMap((agent) => agent.groups ?? [])),
    profiles: new Set(Object.keys(config.profiles ?? {})),
    tools: new Set([...offeredTools, ...aliases]),
    nodes: new Set(
      (compileTree(config.tool_groups)?.services ?? []).flatMap((s) => [
        s.id,
        ...s.levels.map((l) => `${s.id}:${l.id}`),
      ])
    ),
  };
}

export function parseRuleInput(raw: unknown, catalog: RuleCatalog): RuleInput {
  const parsed = Body.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const [field, index] = issue.path;
    throw new RuleError(
      400,
      [issue.path.join('.'), issue.message].filter(Boolean).join(': '),
      typeof field === 'string' ? field : undefined,
      typeof index === 'number' ? index : undefined
    );
  }
  const body = parsed.data;
  body.who.forEach((node: WhoNode, i) => {
    if (node.kind === 'group' && !catalog.groups.has(node.group)) {
      throw new RuleError(400, `unknown group ${node.group}`, 'who', i);
    }
    if ((node.kind === 'agent' || node.kind === 'session') && !catalog.agents.has(node.agent)) {
      throw new RuleError(400, `unknown agent ${node.agent}`, 'who', i);
    }
  });
  body.what.forEach((node: RuleWhat, i) => {
    if (node.kind === 'call' && body.what.findIndex((n) => n.kind === 'call') !== i) {
      throw new RuleError(400, 'call can be listed once only', 'what', i);
    }
    if (node.kind === 'profile' && !catalog.profiles.has(node.profile)) {
      throw new RuleError(400, `unknown profile ${node.profile}`, 'what', i);
    }
    if (node.kind === 'node' && !catalog.nodes?.has(node.node)) {
      throw new RuleError(400, `unknown node ${node.node}`, 'what', i);
    }
    if (node.kind === 'tool' && !catalog.tools.has(node.tool)) {
      throw new RuleError(400, `unknown tool ${node.tool}`, 'what', i);
    }
    if (
      node.kind === 'everything' &&
      body.effect === 'allow' &&
      body.duration_ms > MAX_FREE_PASS_MS
    ) {
      throw new RuleError(400, 'allowing everything is limited to 7 days', 'duration_ms');
    }
  });
  return {
    effect: body.effect,
    who: body.who,
    what: body.what,
    durationMs: body.duration_ms,
    ...(body.label ? { label: body.label } : {}),
    ...(body.replaces ? { replaces: body.replaces } : {}),
    ...(body.request ? { request: body.request } : {}),
  };
}

export function registerRuleRoutes(
  app: FastifyInstance,
  getEngine: () => HitlEngine,
  getCatalog: () => RuleCatalog
): void {
  app.post('/hitl/rules', async (request, reply) => {
    try {
      const outcome = getEngine().applyRule(parseRuleInput(request.body, getCatalog()));
      return {
        ok: true,
        rule: serializeGrant(outcome.rule),
        approved: outcome.approved,
        denied: outcome.denied,
      };
    } catch (err) {
      if (!(err instanceof RuleError)) throw err;
      reply.code(err.status);
      return {
        error: err.message,
        ...(err.field ? { field: err.field } : {}),
        ...(err.index !== undefined ? { index: err.index } : {}),
      };
    }
  });
}

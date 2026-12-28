import type { AllowlistEngine, Decision } from '../allowlist/engine.js';
import type { Config } from '../config/loader.js';
import type { ApprovalReceiptConfig } from '../config/schema.js';
import type { ToolRegistry } from '../registry/registry.js';
import { providerIdForTool } from '../util/tool-name.js';
import { receiptScope } from './receipts.js';
import { profilesForTool } from './runtime.js';
import type { ToolTree } from '../tool-groups/resolve.js';
import { relativeOf, serviceOf, type Service } from '../tool-groups/tree.js';

/**
 * Read-only view of the rules this gateway has loaded, so an approval UI can show them without a copy
 * of the config and without re-implementing pattern precedence: every decision comes from the
 * allowlist engine the request path uses.
 */
export interface PolicyView {
  agents: string[];
  /** Configured groups and their agents, for the `group` node of a rule (POST /hitl/rules). */
  groups: Record<string, string[]>;
  tools: PolicyViewTool[];
  /** Tool groups, only when the config has them. */
  tree?: TreeView;
}

/** Services, their levels and tools, and each agent's configured rule per tool. */
export interface TreeView {
  services: {
    id: string;
    /** One per provider prefix the service spans. */
    match: string[];
    /** Levels from the server's hints (read, write, destructive). */
    fallback: boolean;
    /** `covers`: what an allow on the level opens, the level itself first. */
    levels: { id: string; includes: string[]; covers: string[] }[];
  }[];
  /** Agents with services, and which. */
  agents: Record<string, string[]>;
  tools: {
    /** The provider tool; rules, pending requests and the audit log use this name. */
    tool: string;
    /** What the agent calls it; absent when two tools would share a name. */
    name?: string;
    service: string;
    /** null: in no level (unsorted). */
    level: string | null;
    available: boolean;
    exactOnly: boolean;
    /** Agents that have the service. `reason` when refused without a block (unsorted). */
    agents: Record<string, { base: Decision; reason?: string }>;
  }[];
}

export interface PolicyViewTool {
  /** The name agents call: a provider tool, or an alias from `tool_overrides`. */
  name: string;
  /** For an alias, the provider tool behind it. */
  alias_of?: string;
  /** Whether a provider currently offers the tool (for an alias: the tool behind it). */
  available: boolean;
  /** Only a rule for one exact call allows it; broader allows (even `everything`) do not. */
  exactOnly: boolean;
  /** Profiles whose allow/ask lists cover the name. */
  profiles: string[];
  /**
   * The configured decision per agent. `deny` only where the config forbids a tool the agent would
   * otherwise have, `none` where it simply has no access. Grants and blocks come on top, see
   * GET /hitl/grants.
   */
  agents: Record<string, { base: Decision | 'none' }>;
}

export interface PolicyViewDeps {
  config: Config;
  allowlist: Pick<AllowlistEngine, 'evaluate' | 'evaluateDetailed'> & { tree?: ToolTree };
  registry: Pick<ToolRegistry, 'getAllTools'>;
}

/** Aliases over all agents and profiles; the first definition of a name wins. */
function aliases(config: Config): Map<string, string> {
  const out = new Map<string, string>();
  const holders = [...Object.values(config.agents), ...Object.values(config.profiles ?? {})];
  for (const holder of holders) {
    for (const [name, override] of Object.entries(holder.tool_overrides ?? {})) {
      if (override.alias_of && !out.has(name)) out.set(name, override.alias_of);
    }
  }
  return out;
}

function baseRule(
  allowlist: PolicyViewDeps['allowlist'],
  agent: string,
  tool: string
): Decision | 'none' {
  const decision = allowlist.evaluate(agent, tool);
  if (decision !== 'deny') return decision;
  const { candidates } = allowlist.evaluateDetailed(agent, tool);
  return candidates.some((c) => c.source !== 'deny') ? 'deny' : 'none';
}

function exactOnly(config: Config, tool: string, offered: ReadonlySet<string>): boolean {
  const provider = config.providers?.[providerIdForTool(tool)] as
    | { approval_receipt?: ApprovalReceiptConfig }
    | undefined;
  return receiptScope(provider?.approval_receipt, tool, offered).exactOnly;
}

/** Every tool a provider offers and every alias, with the decision each agent gets for it. */
export function buildPolicyView(deps: PolicyViewDeps): PolicyView {
  const { config, allowlist, registry } = deps;
  const offered = new Set(registry.getAllTools().map((t) => t.name));
  const aliasOf = aliases(config);
  const agents = Object.keys(config.agents).sort();
  const names = [...new Set([...offered, ...aliasOf.keys()])].sort();
  const tools = names.map((name): PolicyViewTool => {
    const target = aliasOf.get(name);
    return {
      name,
      ...(target ? { alias_of: target } : {}),
      available: offered.has(target ?? name),
      exactOnly: exactOnly(config, target ?? name, offered),
      profiles: profilesForTool(config, name),
      agents: Object.fromEntries(
        agents.map((agentId) => [agentId, { base: baseRule(allowlist, agentId, name) }])
      ),
    };
  });
  const groups: Record<string, string[]> = {};
  for (const agentId of agents) {
    for (const group of config.agents[agentId].groups ?? []) (groups[group] ??= []).push(agentId);
  }
  const tree = allowlist.tree?.compiled ? treeView(deps, offered) : undefined;
  return { agents, groups, tools, ...(tree ? { tree } : {}) };
}

function treeView(deps: PolicyViewDeps, offered: Set<string>): TreeView {
  const { config, allowlist } = deps;
  const tree = allowlist.tree!;
  const compiled = tree.compiled!;
  const holders = Object.entries(config.agents)
    .filter(([, a]) => a.services !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : 1));
  // Offered tools of any service, plus tools a level names exactly that are not offered right now.
  const names = new Set<string>();
  for (const t of offered) if (serviceOf(compiled, t)) names.add(t);
  for (const s of compiled.services) {
    for (const l of s.levels)
      for (const t of l.tools) {
        // A short name is a tool only where the service has one prefix.
        if (t.includes('*')) continue;
        if (t.includes('/')) names.add(t);
        else if (s.prefixes.length === 1) names.add(s.prefixes[0] + t);
      }
  }
  const tools: TreeView['tools'] = [];
  for (const tool of [...names].sort()) {
    const service = serviceOf(compiled, tool)!;
    const users = holders.filter(([, a]) => a.services!.includes(service.id)).map(([id]) => id);
    // Placement depends on the agent only for fallback levels with a per-agent tier override.
    const placed = users.length > 0 ? tree.place(users[0], tool) : undefined;
    const agentsOf: TreeView['tools'][number]['agents'] = {};
    for (const agentId of users) {
      const r = allowlist.evaluateDetailed(agentId, tool);
      const base = r.decision === 'default-deny' ? 'deny' : r.decision;
      agentsOf[agentId] = { base, ...(r.reason ? { reason: r.reason } : {}) };
    }
    tools.push({
      tool,
      ...(placed?.name ? { name: placed.name } : {}),
      service: service.id,
      level: placed ? placed.level : levelByName(service, tool),
      available: offered.has(tool),
      exactOnly: exactOnly(config, tool, offered),
      agents: agentsOf,
    });
  }
  return {
    services: compiled.services.map((s) => ({
      id: s.id,
      match: s.prefixes.map((p) => `${p}*`),
      fallback: s.fallback,
      levels: s.levels.map((l) => ({ id: l.id, includes: l.includes, covers: l.covers })),
    })),
    agents: Object.fromEntries(holders.map(([id, a]) => [id, a.services!])),
    tools,
  };
}

/** For a service no agent has: the level that names the tool exactly, if any. */
function levelByName(service: Service, tool: string): string | null {
  const rel = relativeOf(service, tool);
  return service.levels.find((l) => l.tools.includes(tool) || l.tools.includes(rel!))?.id ?? null;
}

import type { AgentConfig } from '../config/schema.js';
import type { ToolGroupsConfig } from './schema.js';
import {
  compileTree,
  MAX_NAME,
  parseNode,
  relativeOf,
  UNSORTED,
  wireName,
  type Tree,
} from './tree.js';

/** What is wrong with `tool_groups` and the agents that use them, before start. */
export interface ToolGroupDiagnostic {
  level: 'error' | 'warn';
  agent?: string;
  message: string;
}

export function validateToolGroups(
  groups: ToolGroupsConfig | undefined,
  agents: Record<string, AgentConfig>
): ToolGroupDiagnostic[] {
  const out: ToolGroupDiagnostic[] = [];
  const tree = compileTree(groups);
  if (tree) out.push(...validateTree(tree));
  for (const [agentId, agent] of Object.entries(agents)) {
    if (agent.services === undefined) continue;
    out.push(...validateAgent(tree, agentId, agent).map((d) => ({ ...d, agent: agentId })));
  }
  return out;
}

function validateTree(tree: Tree): ToolGroupDiagnostic[] {
  const out: ToolGroupDiagnostic[] = [];
  const err = (message: string) => out.push({ level: 'error', message });
  const all = tree.services.flatMap((s) => s.prefixes.map((p) => ({ id: s.id, p })));
  all.forEach((a, i) =>
    all.forEach((b, j) => {
      if (i !== j && b.p.startsWith(a.p) && (a.p !== b.p || i < j)) {
        err(
          a.id === b.id
            ? `tool_groups.${a.id}.match: ${a.p}* and ${b.p}* overlap.`
            : `tool_groups.${a.id} and tool_groups.${b.id} match the same tools; give each its own prefix.`
        );
      }
    })
  );
  for (const a of tree.services) {
    if (a.fallback) continue;
    const ids = new Set(a.levels.map((l) => l.id));
    const seen = new Map<string, string>(); // exact entry -> level
    for (const level of a.levels) {
      const at = `tool_groups.${a.id}.levels.${level.id}`;
      if (level.id === UNSORTED) err(`${at}: "${UNSORTED}" is reserved for tools in no level.`);
      for (const inc of level.includes) {
        if (!ids.has(inc)) err(`${at}.includes: no level "${inc}" in ${a.id}.`);
      }
      if (inCycle(level.id, a.levels)) err(`${at}.includes: leads back to ${level.id}.`);
      const wires = new Map<string, string>();
      for (const tool of level.tools) {
        // A whole provider name must be one of this service's; a short one is after a prefix.
        const relative = tool.includes('/') ? relativeOf(a, tool) : tool;
        if (relative === undefined) {
          err(
            `${at}.tools: "${tool}" starts with none of ${a.prefixes.map((p) => p + '*').join(', ')}.`
          );
          continue;
        }
        if (tool.includes('*')) continue;
        const other = seen.get(tool);
        if (other && other !== level.id)
          err(`${at}.tools: ${tool} is in ${other} too; a tool sits in one level.`);
        seen.set(tool, level.id);
        const wire = wireName(a.id, level.id, relative);
        const twin = wires.get(wire);
        if (twin && twin !== tool) err(`${at}.tools: ${twin} and ${tool} both become ${wire}.`);
        wires.set(wire, tool);
        if (wire.length > MAX_NAME) {
          out.push({
            level: 'warn',
            message: `${at}.tools: ${wire} is longer than ${MAX_NAME} characters; some clients refuse it.`,
          });
        }
      }
    }
  }
  return out;
}

function inCycle(start: string, levels: Tree['services'][number]['levels']): boolean {
  const includesOf = new Map(levels.map((l) => [l.id, l.includes]));
  const stack = [...(includesOf.get(start) ?? [])];
  const seen = new Set<string>();
  while (stack.length) {
    const next = stack.pop()!;
    if (next === start) return true;
    if (seen.has(next)) continue;
    seen.add(next);
    stack.push(...(includesOf.get(next) ?? []));
  }
  return false;
}

function validateAgent(
  tree: Tree | undefined,
  agentId: string,
  agent: AgentConfig
): Omit<ToolGroupDiagnostic, 'agent'>[] {
  const out: Omit<ToolGroupDiagnostic, 'agent'>[] = [];
  const err = (message: string) => out.push({ level: 'error', message });
  const at = `agents.${agentId}`;
  const services = (agent.services ?? []).map((id) => tree?.byId.get(id));
  (agent.services ?? []).forEach((id, i) => {
    if (!services[i]) err(`${at}.services: no tool group "${id}".`);
  });
  // A pattern or profile next to the tree would decide past it (most specific pattern wins).
  if (agent.extends.length > 0) err(`${at}.extends: an agent with services takes no profiles.`);
  if (agent.remember_allow.length > 0) err(`${at}.remember_allow: use allow with a node instead.`);
  for (const [name, o] of Object.entries(agent.tool_overrides)) {
    if (o.alias_of)
      err(
        `${at}.tool_overrides.${name}.alias_of: agents with services get their names from the tree.`
      );
  }
  const known = services.filter((s) => s !== undefined);
  const where = new Map<string, string>();
  for (const list of ['allow', 'ask', 'deny'] as const) {
    for (const entry of agent[list]) {
      const node = parseNode(entry);
      const service = node && known.find((s) => s.id === node.service);
      // A deny may name any one tool exactly (e.g. airlock/ask_user): it can only ever close.
      const ok = node
        ? service !== undefined && (!node.level || service.levels.some((l) => l.id === node.level))
        : !entry.includes('*') &&
          (list === 'deny' || known.some((s) => relativeOf(s, entry) !== undefined));
      if (!ok) {
        err(
          `${at}.${list}: "${entry}" is neither a service, a level nor a tool of this agent's services.`
        );
      }
      const other = where.get(entry);
      if (other && other !== list) err(`${at}: "${entry}" is in both ${other} and ${list}.`);
      where.set(entry, list);
    }
  }
  return out;
}

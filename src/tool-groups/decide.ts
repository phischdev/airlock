import type { AllowlistEvaluation, AllowlistMatch } from '../allowlist/engine.js';
import type { AgentConfig } from '../config/schema.js';
import type { ToolTree } from './resolve.js';

/** Why the tree refuses a tool although no block names it. */
export const UNSORTED_REASON = 'not sorted into a level yet';

/**
 * The config's decision for a tool of one of the agent's services; undefined for anything else.
 *
 * 1. A deny on the tool, its level or its service wins. Blocks never follow `includes`.
 * 2. A tool in no level of a service with levels is refused ("not sorted yet"), whatever allows.
 * 3. Otherwise the nearest node decides: the tool, then its level (a level's own entry before an
 *    allow that reaches it through `includes`), then the service. Only allow follows `includes`.
 * 4. Nothing said: ask.
 */
export function decideTree(
  tree: ToolTree,
  agent: AgentConfig,
  agentId: string,
  tool: string
): AllowlistEvaluation | undefined {
  const placed = tree.place(agentId, tool);
  if (!placed) return undefined;
  const service = tree.agentServices(agentId).find((s) => s.id === placed.service)!;
  const levelNode = placed.level ? `${service.id}:${placed.level}` : undefined;
  const hit = (pattern: string, source: AllowlistMatch['source']): AllowlistEvaluation => ({
    decision: source === 'deny' ? 'deny' : (source as 'ask' | 'allow'),
    match: { pattern, specificity: 0, source },
    candidates: [],
  });

  for (const node of [tool, levelNode, service.id]) {
    if (node && agent.deny.includes(node)) return hit(node, 'deny');
  }
  if (!placed.level) return { decision: 'deny', reason: UNSORTED_REASON, candidates: [] };

  const direct = (node: string) =>
    agent.allow.includes(node)
      ? hit(node, 'allow')
      : agent.ask.includes(node)
        ? hit(node, 'ask')
        : undefined;
  const viaIncludes = service.levels.find(
    (l) =>
      l.id !== placed.level &&
      l.covers.includes(placed.level!) &&
      agent.allow.includes(`${service.id}:${l.id}`)
  );
  return (
    direct(tool) ??
    direct(levelNode!) ??
    (viaIncludes ? hit(`${service.id}:${viaIncludes.id}`, 'allow') : undefined) ??
    direct(service.id) ?? { decision: 'ask', candidates: [] }
  );
}

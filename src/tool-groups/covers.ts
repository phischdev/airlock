import type { ToolTree } from './resolve.js';
import { parseNode } from './tree.js';

/**
 * Whether a rule's node (`service` or `service:level`) covers a tool for an agent.
 * An allow on a level also covers what it `includes`; a block covers the node itself only. An
 * unsorted tool is covered by a block on its service, never by an allow.
 */
export function nodeCoversTool(
  tree: ToolTree | undefined,
  node: string,
  agentId: string,
  tool: string,
  forDeny: boolean
): boolean {
  const parsed = parseNode(node);
  const placed = tree?.place(agentId, tool);
  if (!parsed || !placed || placed.service !== parsed.service) return false;
  if (!parsed.level) return forDeny || placed.level !== null;
  if (placed.level === null) return false;
  if (forDeny) return placed.level === parsed.level;
  const level = tree!
    .agentServices(agentId)
    .find((s) => s.id === parsed.service)
    ?.levels.find((l) => l.id === parsed.level);
  return level?.covers.includes(placed.level) ?? false;
}

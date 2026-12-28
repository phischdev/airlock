import type { ToolGroupsConfig } from './schema.js';

/** The tool-group tree, compiled once per config. */

/** Levels of a service without its own, from the tool's hints, ranked like Airlock's tiers. */
export const FALLBACK_LEVELS = ['read', 'write', 'destructive'] as const;
const FALLBACK_INCLUDES: Record<string, string[]> = {
  read: [],
  write: ['read'],
  destructive: ['write'],
};

/** Level name of a tool in a service with levels that sits in none of them. Reserved. */
export const UNSORTED = 'unsorted';

/** Agent-facing names should stay within MCP's `^[a-zA-Z0-9_-]{1,64}$`. */
export const MAX_NAME = 64;

export interface Level {
  id: string;
  /** As configured. */
  includes: string[];
  /** What an allow on this level opens: the level itself, then everything `includes` reaches. */
  covers: string[];
  /** Names after the prefix, whole provider names, or patterns. Empty for fallback levels. */
  tools: string[];
}

export interface Service {
  id: string;
  /** Each `match` without its `*`; a service may span several provider prefixes. */
  prefixes: string[];
  /** True when the levels come from the server's hints. */
  fallback: boolean;
  levels: Level[];
}

export interface Tree {
  services: Service[];
  byId: Map<string, Service>;
}

export function compileTree(groups: ToolGroupsConfig | undefined): Tree | undefined {
  if (!groups || Object.keys(groups).length === 0) return undefined;
  const services = Object.entries(groups).map(([id, group]): Service => {
    const own = group.levels && Object.keys(group.levels).length > 0;
    const raw: [string, { includes: string[]; tools: string[] }][] = own
      ? Object.entries(group.levels!)
      : FALLBACK_LEVELS.map((l) => [l, { includes: FALLBACK_INCLUDES[l], tools: [] }]);
    const includesOf = new Map(raw.map(([l, c]) => [l, c.includes]));
    const matches = typeof group.match === 'string' ? [group.match] : group.match;
    return {
      id,
      prefixes: matches.map((m) => m.slice(0, -1)),
      fallback: !own,
      levels: raw.map(([l, c]) => ({
        id: l,
        includes: c.includes,
        covers: closure(l, includesOf),
        tools: c.tools,
      })),
    };
  });
  return { services, byId: new Map(services.map((s) => [s.id, s])) };
}

/** The level first, then what it includes, breadth first; unknown names and cycles stop there. */
export function closure(level: string, includesOf: Map<string, string[]>): string[] {
  const out = [level];
  for (let i = 0; i < out.length; i++) {
    for (const next of includesOf.get(out[i]) ?? []) {
      if (includesOf.has(next) && !out.includes(next)) out.push(next);
    }
  }
  return out;
}

/** `firetv`, `firetv:elevated`; anything else is no node (a raw tool name has a `/`). */
export function parseNode(text: string): { service: string; level?: string } | undefined {
  const m = /^([a-z0-9][a-z0-9-]*)(?::([a-z0-9][a-z0-9-]*))?$/.exec(text);
  if (!m) return undefined;
  return m[2] ? { service: m[1], level: m[2] } : { service: m[1] };
}

/** Whether a node names an existing service or level. */
export function nodeExists(tree: Tree, text: string): boolean {
  const node = parseNode(text);
  const service = node && tree.byId.get(node.service);
  if (!service) return false;
  return !node.level || service.levels.some((l) => l.id === node.level);
}

/** `firetv_elevated_install-apk`: service, level, tool name after the prefix with `_` as `-`. */
export function wireName(service: string, level: string, relative: string): string {
  return `${service}_${level}_${relative.replace(/_/g, '-')}`;
}

/** The service a raw tool name belongs to (prefixes never overlap, see validate.ts). */
export function serviceOf(tree: Tree, tool: string): Service | undefined {
  return tree.services.find((s) => relativeOf(s, tool) !== undefined);
}

/** The tool name after the service's prefix it starts with, or undefined. */
export function relativeOf(service: Service, tool: string): string | undefined {
  const prefix = service.prefixes.find((p) => tool.startsWith(p) && tool.length > p.length);
  return prefix === undefined ? undefined : tool.slice(prefix.length);
}

/**
 * How a level's entry names a tool: `full` (the whole provider name, exactly), `exact` (the name
 * after the prefix), `pattern` (with `*`, after the prefix or whole). Placement prefers them in this
 * order, so a full name settles a tool that a short name matches under two prefixes.
 */
export function entryMatch(
  entry: string,
  tool: string,
  relative: string
): 'full' | 'exact' | 'pattern' | undefined {
  if (entry.includes('/')) {
    if (!entry.includes('*')) return entry === tool ? 'full' : undefined;
    return globMatch(entry, tool) ? 'pattern' : undefined;
  }
  if (!entry.includes('*')) return entry === relative ? 'exact' : undefined;
  return globMatch(entry, relative) ? 'pattern' : undefined;
}

/** `*` stands for any run of characters, everything else for itself. */
export function globMatch(pattern: string, name: string): boolean {
  if (!pattern.includes('*')) return pattern === name;
  const re = pattern
    .split('*')
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${re}$`).test(name);
}

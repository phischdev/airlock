import { z } from 'zod';

/**
 * Tool groups. A service is the tools behind one or more name prefixes, sorted into
 * levels. An agent that lists `services` sees exactly those services and is decided by nodes instead
 * of patterns (see decide.ts). Without `tool_groups` nothing here is used.
 */

/** Service and level names: they become parts of the agent-facing name, so no `_`, `:` or `/`. */
export const NodeName = z.string().regex(/^[a-z0-9][a-z0-9-]*$/, 'use a-z, 0-9 and -');

export const ToolGroupLevelConfig = z
  .object({
    /**
     * Tool names after the service's prefix, or whole provider names (`jungle/tv-dev__x`) where a
     * short name would fit two prefixes; `*` matches any run of characters.
     */
    tools: z.array(z.string().min(1)).default([]),
    /** Levels an allow on this level also opens. Blocks never follow it. */
    includes: z.array(NodeName).default([]),
  })
  .strict();
export type ToolGroupLevelConfig = z.infer<typeof ToolGroupLevelConfig>;

/** `provider/prefix*`: one `*`, at the end. Every tool starting with the prefix belongs here. */
const Match = z
  .string()
  .regex(/^[^*/]+\/[^*]*\*$/, 'a prefix with its provider, ending in one *, e.g. jungle/tv__*');

export const ToolGroupConfig = z
  .object({
    /** One prefix, or several when a service spans more than one server. */
    match: z.union([Match, z.array(Match).min(1)]),
    /** Without levels, the levels come from the server's hints (read, write, destructive). */
    levels: z.record(NodeName, ToolGroupLevelConfig).optional(),
  })
  .strict();
export type ToolGroupConfig = z.infer<typeof ToolGroupConfig>;

export const ToolGroupsConfig = z.record(NodeName, ToolGroupConfig);
export type ToolGroupsConfig = z.infer<typeof ToolGroupsConfig>;

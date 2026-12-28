import type { ApprovalSubject } from './grants.js';

/**
 * A rule is one grant over lists of nodes ("who" x "what"). A node covers everything
 * below it, now and later; siblings are never included implicitly.
 */
export type WhoNode =
  | { kind: 'everyone' }
  /** Agents whose config lists this group. Never derived from the agent's name. */
  | { kind: 'group'; group: string }
  | { kind: 'agent'; agent: string }
  /** One session of one agent (the gateway's own session id, see `sessionId` in /hitl/pending). */
  | { kind: 'session'; agent: string; session: string };

export type WhatNode =
  | { kind: 'everything' }
  | { kind: 'profile'; profile: string }
  | { kind: 'tool'; tool: string }
  /** A tool-group node, `service` or `service:level` (see src/tool-groups). */
  | { kind: 'node'; node: string }
  | CallNode;

/**
 * One exact call: this tool with these arguments. `args` is what the operator was shown (redacted)
 * and only for display; matching uses the fingerprint alone.
 */
export interface CallNode {
  kind: 'call';
  tool: string;
  fingerprint: string;
  args?: Record<string, unknown>;
  /** The arguments are too large to keep with the rule. */
  args_omitted?: true;
}

const MAX_CALL_ARGS_CHARS = 8192;

export function callNode(
  tool: string,
  fingerprint: string,
  args: Record<string, unknown>
): CallNode {
  const fits = JSON.stringify(args).length <= MAX_CALL_ARGS_CHARS;
  return { kind: 'call', tool, fingerprint, ...(fits ? { args } : { args_omitted: true }) };
}

export function isExactCall(node: WhatNode, subject: ApprovalSubject): boolean {
  return (
    node.kind === 'call' && node.tool === subject.tool && node.fingerprint === subject.fingerprint
  );
}

/** Stored as `agent_id` of a rule, whose agents are in `who`. Older builds match no agent with it. */
export const RULE_AGENT_ID = '*';

export interface RuleResolvers {
  profileCovers?: (profile: string, tool: string) => boolean;
  /** An allow follows `includes`, a block (`forDeny`) does not. */
  nodeCovers?: (node: string, agentId: string, tool: string, forDeny: boolean) => boolean;
  groupCovers?: (group: string, agentId: string) => boolean;
}

/** Whether a who-node can apply to an agent at all (a session node: in that session only). */
export function whoIncludesAgent(node: WhoNode, agentId: string, r: RuleResolvers): boolean {
  switch (node.kind) {
    case 'everyone':
      return true;
    case 'group':
      return r.groupCovers?.(node.group, agentId) ?? false;
    case 'agent':
    case 'session':
      return node.agent === agentId;
    default:
      return false;
  }
}

export function whoCovers(node: WhoNode, subject: ApprovalSubject, r: RuleResolvers): boolean {
  if (!whoIncludesAgent(node, subject.agentId, r)) return false;
  return node.kind !== 'session' || node.session === subject.sessionId;
}

export function whatCovers(
  node: WhatNode,
  subject: ApprovalSubject,
  r: RuleResolvers,
  forDeny = false
): boolean {
  if (node.kind === 'call') return isExactCall(node, subject);
  if (node.kind === 'tool') return node.tool === subject.tool;
  // Only a block covers an event subscription by more than its name (see GrantStore.covers).
  if (subject.tool.startsWith('event:') && !forDeny) return false;
  if (node.kind === 'everything') return true;
  if (node.kind === 'node') {
    return r.nodeCovers?.(node.node, subject.agentId, subject.tool, forDeny) ?? false;
  }
  return node.kind === 'profile' && (r.profileCovers?.(node.profile, subject.tool) ?? false);
}

const LABEL_NODES = 3;

/**
 * Names only what is covered: agents see labels, and other agents (or the arguments of their calls)
 * are none of their business.
 */
export function describeWhat(nodes: WhatNode[]): string {
  const names = nodes.map((n) =>
    n.kind === 'everything'
      ? 'everything'
      : n.kind === 'profile'
        ? n.profile
        : n.kind === 'node'
          ? n.node
          : n.kind === 'call'
            ? `one ${n.tool} call`
            : n.tool
  );
  const more = names.length - LABEL_NODES;
  return names.slice(0, LABEL_NODES).join(', ') + (more > 0 ? ` and ${more} more` : '');
}

/**
 * What a client may ask for. It never names a fingerprint itself: `call` stands for the call of
 * `request`, or else for the ones the rule in `replaces` already covers.
 */
export type RuleWhat = Exclude<WhatNode, CallNode> | { kind: 'call' };

export interface RuleInput {
  effect: 'allow' | 'deny';
  who: WhoNode[];
  what: RuleWhat[];
  durationMs: number;
  /** The operator UI's own mark, returned unchanged by GET /hitl/grants. */
  label?: string;
  /** Revoke this grant in the same transaction. */
  replaces?: string;
  /** Decide this pending request with the rule, even if a security check escalated it. */
  request?: string;
}

/** A refused rule. Nothing has been changed when this is thrown. */
export class RuleError extends Error {
  constructor(
    readonly status: 400 | 404 | 409,
    message: string,
    readonly field?: string,
    readonly index?: number
  ) {
    super(message);
  }
}

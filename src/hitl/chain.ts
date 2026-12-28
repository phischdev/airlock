import { randomBytes } from 'crypto';

/**
 * The call chain. Every call Airlock hands to a provider carries a W3C `traceparent`
 * in `_meta` (MCP SEP-414). A provider that calls back through Airlock sends it along; Airlock then
 * links the follow-up call to the one that caused it, in the audit log (`caused_by`, `trace_id`).
 *
 * The link is checked, not taken on trust: the earlier call must still be running at a provider,
 * and the follow-up must come from that provider's own agent. It grants nothing: the follow-up is
 * decided with its own agent's rights, and receipts (receipts.ts) stay a separate secret, because a
 * traceparent is meant to travel far (tracing exporters, HTTP headers).
 */

/** `_meta` key, unprefixed by convention (SEP-414). */
export const TRACEPARENT_META_KEY = 'traceparent';

const TRACEPARENT = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/;

/** One call of a chain, as an approval UI shows it: who called which tool (provider name). */
export interface ChainStep {
  agent: string;
  tool: string;
}

/** A call's place in its chain. `path`: the calls before it, the first one first. */
export interface CallChain {
  trace_id: string;
  caused_by?: string;
  path: ChainStep[];
}

interface Running {
  callId: string;
  traceId: string;
  /** The chain up to and including this call. */
  path: ChainStep[];
  /** The agent that may call back for this provider, if any. */
  callbackAgent?: string;
  signal?: AbortSignal;
}

/** Calls being executed at a provider, by the parent id Airlock gave them. */
const running = new Map<string, Running>();
/** Chain of each call from 'received' until its last audit row. */
const chains = new Map<string, CallChain>();

const hex = (bytes: number) => randomBytes(bytes).toString('hex');

/**
 * Where a call that just arrived belongs. `meta` is the `_meta` its agent sent. Without a valid,
 * checked link it starts a chain of its own.
 */
export function linkCall(callId: string, agentId: string, meta: unknown): void {
  const parent = findParent(agentId, meta);
  chains.set(
    callId,
    parent
      ? { trace_id: parent.traceId, caused_by: parent.callId, path: parent.path }
      : { trace_id: hex(16), path: [] }
  );
}

function findParent(agentId: string, meta: unknown): Running | undefined {
  const value =
    meta && typeof meta === 'object'
      ? (meta as Record<string, unknown>)[TRACEPARENT_META_KEY]
      : undefined;
  const m = typeof value === 'string' ? TRACEPARENT.exec(value) : null;
  if (!m) return undefined;
  const [, traceId, parentId] = m;
  const live = (r: Running | undefined) =>
    r && r.traceId === traceId && r.callbackAgent === agentId && !r.signal?.aborted ? r : undefined;
  // The exact call; else, if the provider started spans of its own, the one call of this trace
  // that is running at a provider of this agent.
  const exact = live(running.get(parentId));
  if (exact) return exact;
  const inTrace = [...running.values()].filter((r) => live(r));
  return inTrace.length === 1 ? inTrace[0] : undefined;
}

/** A call's place in its chain, if it is known. */
export function chainOf(callId: string | undefined): CallChain | undefined {
  return callId === undefined ? undefined : chains.get(callId);
}

/** The chain columns of a call's audit rows. */
export function chainColumns(
  callId: string | undefined
): { trace_id: string; caused_by?: string } | undefined {
  const c = chainOf(callId);
  return c && { trace_id: c.trace_id, ...(c.caused_by ? { caused_by: c.caused_by } : {}) };
}

/** After the last audit row of a call. */
export function forgetCall(callId: string): void {
  chains.delete(callId);
}

/**
 * The call is handed to a provider now: its traceparent, and `end` for when it is over, however
 * it ended.
 */
export function dispatchCall(
  callId: string,
  step: ChainStep,
  callbackAgent: string | undefined,
  signal?: AbortSignal
): { traceparent: string; end: () => void } {
  const chain = chains.get(callId);
  const traceId = chain?.trace_id ?? hex(16);
  const parentId = hex(8);
  running.set(parentId, {
    callId,
    traceId,
    path: [...(chain?.path ?? []), step],
    ...(callbackAgent ? { callbackAgent } : {}),
    ...(signal ? { signal } : {}),
  });
  return { traceparent: `00-${traceId}-${parentId}-01`, end: () => void running.delete(parentId) };
}

/** For tests. */
export function resetChains(): void {
  running.clear();
  chains.clear();
}

import { createHash } from 'crypto';
import type { ApprovalGrantEntry } from '../audit/db.js';
import { generateId } from '../util/id.js';
import type { CallChain } from './chain.js';
import { stableStringify } from '../util/stable-json.js';
import { childLogger } from '../util/logger.js';
import {
  describeWhat,
  isExactCall,
  RULE_AGENT_ID,
  whatCovers,
  whoCovers,
  whoIncludesAgent,
  type WhatNode,
  type WhoNode,
} from './rules.js';

const log = childLogger('hitl-grants');

/**
 * Safety tier of a tool, derived from MCP tool annotations (or a `tool_overrides.<tool>.tier`
 * override). Ordered: a grant for a tier also covers every tier below it.
 *
 * Follows the MCP spec defaults: a tool is only `read` when it says `readOnlyHint: true`, and only
 * `write` (non-destructive) when it says `destructiveHint: false`. Everything else is treated as
 * `destructive`, so an unannotated tool never sneaks into a "read-only tools" grant.
 */
export type ToolTier = 'read' | 'write' | 'destructive';

const TIER_RANK: Record<ToolTier, number> = { read: 0, write: 1, destructive: 2 };

export function tierFromAnnotations(
  annotations: { readOnlyHint?: boolean; destructiveHint?: boolean } | undefined
): ToolTier {
  if (annotations?.readOnlyHint === true) return 'read';
  if (annotations?.destructiveHint === false) return 'write';
  return 'destructive';
}

export function tierCovers(grantTier: ToolTier, toolTier: ToolTier): boolean {
  return TIER_RANK[toolTier] <= TIER_RANK[grantTier];
}

/** What a grant covers. */
export type GrantScope =
  /** One exact call: tool + canonical args fingerprint. Created by plans and async approvals. */
  | { kind: 'call'; tool: string; fingerprint: string }
  /** Any call to one tool. */
  | { kind: 'tool'; tool: string }
  /** Any tool at or below a safety tier, optionally limited to one provider. */
  | { kind: 'tier'; tier: Exclude<ToolTier, 'destructive'>; provider?: string }
  /** Any tool from one provider. */
  | { kind: 'provider'; provider: string }
  /** Any tool a named profile lists under allow/ask. */
  | { kind: 'profile'; profile: string }
  /** Anything at least one of the nodes covers. Used by rules, together with `who`. */
  | { kind: 'any'; any: WhatNode[] };

export type GrantSource = 'approval' | 'operator' | 'plan' | 'async';

export interface Grant {
  id: string;
  agentId: string;
  /** When set, the grant only applies to calls from this MCP session. */
  sessionId?: string;
  scope: GrantScope;
  source: GrantSource;
  /** The approval request that created this grant, if any. */
  approvalId?: string;
  /** Short human description, e.g. "gmail/read_email for 15m". */
  label?: string;
  createdAt: string;
  expiresAt?: string;
  /** Remaining uses; undefined = unlimited until expiry. */
  usesRemaining?: number;
  /**
   * `deny` turns the grant into a block with the same scope, session and expiry rules:
   * covered calls are refused at once instead of asking. Never consumed, never auto-approves.
   */
  effect?: 'deny';
  /**
   * Set on rules, and then decides alone whom the grant applies to: `agentId` is
   * RULE_AGENT_ID and `sessionId` is unset.
   */
  who?: WhoNode[];
}

/** Everything the gate knows about a call that needs approval. */
export interface ApprovalSubject {
  agentId: string;
  tool: string;
  fingerprint: string;
  provider: string;
  tier: ToolTier;
  sessionId?: string;
  /**
   * The session id exactly as the agent sent it (`_meta["dev.airlock/session"]`, the
   * header or `?session=`). Claimed by the agent, shown to the approver, never used for matching.
   */
  sessionLabel?: string;
  /**
   * The call chain this call is part of (hitl/chain.ts). Shown to the approver, never
   * used for matching: the call is decided with its own agent's rights.
   */
  chain?: CallChain;
  /**
   * True when something other than the allowlist demanded approval (a detector, command policy,
   * exec policy). Broad grants never cover escalated calls; only an exact `call` grant does,
   * because the operator saw those exact arguments.
   */
  escalated: boolean;
  /**
   * The provider acts on receipts (see receipts.ts), so an approval of this call opens
   * more than the call itself. Only an approval of exactly this call covers it, no broader allow.
   */
  exactOnly?: boolean;
  /**
   * True when an execution-time content detector escalated a call carrying staged upload content
   * that was not visible during `request_approval` planning. Pre-approved `plan` grants must not
   * satisfy such a call; a fresh approval showing the detector reason is required.
   */
  detectorEscalated?: boolean;
}

/** An operator's request to turn an approval into a grant. */
export interface GrantSpec {
  /** `call` = this exact call (same tool, same arguments) again, e.g. for 15 minutes. */
  scope: 'call' | 'tool' | 'tier' | 'provider' | 'profile' | 'node';
  /** For scope=tier: which tier to cover (default: the request's own tier, capped at write). */
  tier?: 'read' | 'write';
  /** For scope=tier: limit to the request's provider (default true). */
  sameProvider?: boolean;
  /** For scope=profile: the profile name. */
  profile?: string;
  /** For scope=node, a tool-group node (`service` or `service:level`). */
  node?: string;
  durationMs?: number;
  maxUses?: number;
  /** Bind the grant to the requesting MCP session only. */
  sessionOnly?: boolean;
}

/** A grant option an approval UI can offer for a given request. */
export interface GrantOption {
  scope: GrantSpec['scope'];
  label: string;
  tier?: 'read' | 'write';
  profile?: string;
}

export interface GrantPersistence {
  insertGrant?(entry: ApprovalGrantEntry): void;
  updateGrantUses?(id: string, usesRemaining: number): void;
  consumeGrantUse?(id: string): boolean;
  getGrantById?(id: string): ApprovalGrantEntry | undefined;
  revokeGrant?(id: string): void;
  /** Revoke `id` and insert `entry` in one transaction; false if `id` is not active. */
  replaceGrant?(id: string, entry: ApprovalGrantEntry): boolean;
  getActiveGrants?(): ApprovalGrantEntry[];
}

export interface GrantStoreOptions {
  /** Whether a named profile lists the tool under allow/ask (and doesn't deny it). */
  profileCovers?: (profile: string, tool: string) => boolean;
  /** Whether an agent's config lists it in a group. */
  groupCovers?: (group: string, agentId: string) => boolean;
  /** Whether a tool-group node covers the tool; allows follow `includes`, blocks not. */
  nodeCovers?: (node: string, agentId: string, tool: string, forDeny: boolean) => boolean;
  now?: () => number;
}

export function fingerprintCall(tool: string, args: Record<string, unknown>): string {
  return createHash('sha256').update(tool).update('\0').update(stableStringify(args)).digest('hex');
}

/** Most specific scope first: an exact call grant is consumed before a broad one. */
const SCOPE_PRIORITY: Record<GrantScope['kind'], number> = {
  call: 0,
  tool: 1,
  tier: 2,
  provider: 3,
  profile: 4,
  any: 5,
};

/** How often a miss may re-read the database for grants created by another process. */
const RELOAD_INTERVAL_MS = 1000;

export class GrantStore {
  private grants = new Map<string, Grant>();
  private now: () => number;
  private lastLoadAt = Number.NEGATIVE_INFINITY;
  private blockListeners: (() => void)[] = [];

  constructor(
    private persistence: GrantPersistence | undefined,
    private options: GrantStoreOptions = {}
  ) {
    this.now = options.now ?? Date.now;
  }

  /** Whether a tool-group node covers a tool for an agent (allow follows includes). */
  nodeCovers(node: string, agentId: string, tool: string, forDeny: boolean): boolean {
    return this.options.nodeCovers?.(node, agentId, tool, forDeny) ?? false;
  }

  setProfileResolver(profileCovers: (profile: string, tool: string) => boolean): void {
    this.options.profileCovers = profileCovers;
  }

  /** Load still-active grants persisted by a previous run (or by another process). */
  load(): void {
    this.lastLoadAt = this.now();
    const rows = this.persistence?.getActiveGrants?.() ?? [];
    for (const row of rows) {
      if (this.grants.has(row.id)) continue;
      try {
        const { scope, who, deny } = readScope(row.scope);
        // A rule names its agents in `who`; a node grant decided on a request names one in `agent_id`.
        const named = who ? Array.isArray(who) : row.agent_id !== RULE_AGENT_ID;
        if (scope.kind === 'any' && !(Array.isArray(scope.any) && named)) {
          throw new Error('rule without nodes');
        }
        this.grants.set(row.id, {
          id: row.id,
          agentId: row.agent_id,
          ...(row.session_id ? { sessionId: row.session_id } : {}),
          scope,
          source: row.source as GrantSource,
          ...(row.approval_id ? { approvalId: row.approval_id } : {}),
          ...(row.label ? { label: row.label } : {}),
          createdAt: row.created_at,
          ...(row.expires_at ? { expiresAt: row.expires_at } : {}),
          ...(row.uses_remaining !== null ? { usesRemaining: row.uses_remaining } : {}),
          ...(deny ? { effect: 'deny' as const } : {}),
          ...(who ? { who } : {}),
        });
      } catch (err) {
        log.warn({ err, id: row.id }, 'Skipping unreadable persisted grant');
      }
    }
    if (rows.length > 0) log.info({ count: this.grants.size }, 'Loaded active approval grants');
  }

  create(input: Omit<Grant, 'id' | 'createdAt'>): Grant {
    const grant = this.build(input);
    this.add(grant);
    return grant;
  }

  /** A grant that is not in force yet, so a caller can check it before `add`. */
  build(input: Omit<Grant, 'id' | 'createdAt'>): Grant {
    return { ...input, id: generateId(), createdAt: new Date(this.now()).toISOString() };
  }

  /**
   * Put a grant in force. with `replaces`, that grant ends in the same transaction;
   * returns false, and changes nothing, if it is no longer active. The database goes first, so a
   * failed write never leaves a grant that only this process knows.
   */
  add(grant: Grant, replaces?: string): boolean {
    const entry = this.toEntry(grant);
    if (replaces !== undefined) {
      if (!this.isGrantActive(replaces)) return false;
      if (this.persistence?.replaceGrant) {
        if (!this.persistence.replaceGrant(replaces, entry)) return false;
      } else {
        this.persistence?.revokeGrant?.(replaces);
        this.persistence?.insertGrant?.(entry);
      }
      this.grants.delete(replaces);
    } else {
      this.persistence?.insertGrant?.(entry);
    }
    this.grants.set(grant.id, grant);
    log.info(
      {
        id: grant.id,
        agentId: grant.agentId,
        scope: withoutArgs(grant.scope),
        expiresAt: grant.expiresAt,
        ...(grant.who ? { who: grant.who } : {}),
        ...(replaces ? { replaces } : {}),
      },
      'Approval grant created'
    );
    if (grant.effect === 'deny') for (const listener of this.blockListeners) listener();
    return true;
  }

  private toEntry(grant: Grant): ApprovalGrantEntry {
    return {
      id: grant.id,
      agent_id: grant.agentId,
      session_id: grant.sessionId ?? null,
      scope: storedScope(grant),
      source: grant.source,
      approval_id: grant.approvalId ?? null,
      label: grant.label ?? null,
      created_at: grant.createdAt,
      expires_at: grant.expiresAt ?? null,
      uses_remaining: grant.usesRemaining ?? null,
      revoked_at: null,
    };
  }

  revoke(id: string): boolean {
    const local = this.grants.delete(id);
    // A grant created by another process sharing the database is revocable here too.
    const row = local ? undefined : this.persistence?.getGrantById?.(id);
    if (!local && (!row || row.revoked_at)) return false;
    this.persistence?.revokeGrant?.(id);
    log.info({ id }, 'Approval grant revoked');
    return true;
  }

  list(agentId?: string): Grant[] {
    this.prune();
    return [...this.grants.values()].filter((g) => !agentId || this.includesAgent(g, agentId));
  }

  private includesAgent(grant: Grant, agentId: string): boolean {
    if (!grant.who) return grant.agentId === agentId;
    return grant.who.some((node) => whoIncludesAgent(node, agentId, this.options));
  }

  /** Called after a block is in force, to end what is already running (event streams). */
  onBlock(listener: () => void): void {
    this.blockListeners.push(listener);
  }

  /** Whether any block is active, so ungated calls can skip the lookup. */
  hasBlocks(): boolean {
    for (const grant of this.grants.values()) {
      if (grant.effect === 'deny' && this.isActive(grant)) return true;
    }
    return false;
  }

  /** Check whether a grant is still active, honoring cross-process SQLite revocations. */
  isGrantActive(id: string): boolean {
    const local = this.grants.get(id);
    if (!local) return false;
    if (!this.isActive(local)) {
      this.grants.delete(id);
      return false;
    }
    if (typeof this.persistence?.getGrantById === 'function') {
      const row = this.persistence.getGrantById(id);
      if (!row || row.revoked_at) {
        this.grants.delete(id);
        return false;
      }
    }
    return true;
  }

  /** Find the best grant covering a subject without consuming it. */
  find(subject: ApprovalSubject, onlyIds?: Set<string>): Grant | undefined {
    this.prune();
    let best: Grant | undefined;
    for (const grant of this.grants.values()) {
      if (onlyIds && !onlyIds.has(grant.id)) continue;
      if (grant.effect === 'deny') continue;
      if (!this.covers(grant, subject)) continue;
      if (!best || SCOPE_PRIORITY[grant.scope.kind] < SCOPE_PRIORITY[best.scope.kind]) best = grant;
    }
    return best;
  }

  /**
   * The active block covering a subject (escalated calls included). With several, the
   * one that holds longest, so the end date the agent is told is true.
   */
  findDeny(subject: ApprovalSubject): Grant | undefined {
    this.prune();
    let best: Grant | undefined;
    for (const grant of this.grants.values()) {
      if (grant.effect !== 'deny') continue;
      if (!this.covers(grant, subject, true)) continue;
      if (!best || endOf(grant) > endOf(best)) best = grant;
    }
    return best;
  }

  /**
   * Find and consume one use of the best grant covering a subject.
   *
   * With a database, the database is the source of truth: several processes (stdio mode runs one
   * per session) can share it, so a use is spent with an atomic conditional UPDATE and a revoke made
   * elsewhere is honoured. Grants created by another process are picked up on a miss.
   */
  consume(subject: ApprovalSubject, onlyIds?: Set<string>): Grant | undefined {
    for (let attempt = 0; attempt < 2; attempt++) {
      let grant = this.find(subject, onlyIds);
      while (grant) {
        if (this.spendUse(grant)) return grant;
        grant = this.find(subject, onlyIds);
      }
      // Most gated calls have no grant; re-read the table at most once a second, not on every miss.
      const reloadDue = this.now() - this.lastLoadAt >= RELOAD_INTERVAL_MS;
      if (attempt === 0 && !onlyIds && reloadDue && this.persistence?.getActiveGrants) this.load();
      else break;
    }
    return undefined;
  }

  /** Spend one use; false (and the grant is dropped locally) if it is used up or revoked. */
  private spendUse(grant: Grant): boolean {
    const shared =
      typeof this.persistence?.consumeGrantUse === 'function' &&
      typeof this.persistence.getGrantById === 'function';
    if (grant.usesRemaining === undefined) {
      if (shared) {
        const row = this.persistence!.getGrantById!(grant.id);
        if (row?.revoked_at) {
          this.grants.delete(grant.id);
          return false;
        }
      }
      return true;
    }
    if (shared) {
      if (!this.persistence!.consumeGrantUse!(grant.id)) {
        this.grants.delete(grant.id);
        return false;
      }
      grant.usesRemaining = this.persistence!.getGrantById!(grant.id)?.uses_remaining ?? 0;
    } else {
      grant.usesRemaining -= 1;
      this.persistence?.updateGrantUses?.(grant.id, grant.usesRemaining);
    }
    if (grant.usesRemaining <= 0) this.grants.delete(grant.id);
    return true;
  }

  covers(grant: Grant, subject: ApprovalSubject, forDeny = false): boolean {
    if (!this.isActive(grant)) return false;
    if (grant.who) {
      if (!grant.who.some((node) => whoCovers(node, subject, this.options))) return false;
    } else {
      if (grant.agentId !== subject.agentId) return false;
      if (grant.sessionId && grant.sessionId !== subject.sessionId) return false;
    }

    const scope = grant.scope;
    if (scope.kind === 'call') {
      if (subject.detectorEscalated && grant.source === 'plan') return false;
      return scope.tool === subject.tool && scope.fingerprint === subject.fingerprint;
    }
    // An exact call inside a rule counts like a `call` grant, escalated or not.
    if (scope.kind === 'any' && scope.any.some((node) => isExactCall(node, subject))) return true;
    // A block may cover escalated calls; only an allow must not widen past a check.
    if ((subject.escalated || subject.exactOnly) && !forDeny) return false;
    if (scope.kind === 'any') {
      return scope.any.some((node) => whatCovers(node, subject, this.options, forDeny));
    }
    // Event subscriptions (`event:<provider>/<name>`) must never be implicitly authorized by
    // tool-level provider, tier, or profile grants — only an exact `call` or exact `tool` grant
    // scoped to `event:<name>` may cover them. A block of any width does cover them.
    if (subject.tool.startsWith('event:') && scope.kind !== 'tool' && !forDeny) return false;

    switch (scope.kind) {
      case 'tool':
        return scope.tool === subject.tool;
      case 'tier':
        return (
          tierCovers(scope.tier, subject.tier) &&
          (!scope.provider || scope.provider === subject.provider)
        );
      case 'provider':
        return scope.provider === subject.provider;
      case 'profile':
        return this.options.profileCovers?.(scope.profile, subject.tool) ?? false;
    }
  }

  private isActive(grant: Grant): boolean {
    if (grant.expiresAt && Date.parse(grant.expiresAt) <= this.now()) return false;
    if (grant.usesRemaining !== undefined && grant.usesRemaining <= 0) return false;
    return true;
  }

  private prune(): void {
    for (const [id, grant] of this.grants) {
      if (!this.isActive(grant)) this.grants.delete(id);
    }
  }
}

/**
 * How a block is stored: its scope sits inside a scope of a kind of its own. A build that does not
 * know blocks matches no call with that kind, so after a downgrade a block is not an allow.
 */
const BLOCK_SCOPE_KIND = 'deny';

function storedScope(grant: Grant): string {
  const scope = grant.who ? { ...grant.scope, who: grant.who } : grant.scope;
  return JSON.stringify(grant.effect === 'deny' ? { kind: BLOCK_SCOPE_KIND, scope } : scope);
}

type StoredScope = GrantScope & Pick<Grant, 'who'>;

function readScope(json: string): { scope: GrantScope; who?: WhoNode[]; deny: boolean } {
  const stored = JSON.parse(json) as StoredScope | { kind: 'deny'; scope: StoredScope };
  const block = stored.kind === BLOCK_SCOPE_KIND;
  // The older form of a block, an allow's scope plus `effect`, may still be written by a process of
  // an older build on the same database.
  const { effect, who, ...scope } = (block ? stored.scope : stored) as StoredScope & {
    effect?: string;
  };
  return {
    scope: scope as GrantScope,
    ...(who ? { who } : {}),
    deny: block || effect === 'deny',
  };
}

/** For the process log, which is no place for the arguments of a call. */
function withoutArgs(scope: GrantScope): GrantScope {
  if (scope.kind !== 'any') return scope;
  return {
    kind: 'any',
    any: scope.any.map((n) =>
      n.kind === 'call' ? { kind: n.kind, tool: n.tool, fingerprint: n.fingerprint } : n
    ),
  };
}

function endOf(grant: Grant): number {
  return grant.expiresAt ? Date.parse(grant.expiresAt) : Number.POSITIVE_INFINITY;
}

export function describeScope(scope: GrantScope): string {
  switch (scope.kind) {
    case 'call':
      return `one ${scope.tool} call`;
    case 'tool':
      return scope.tool;
    case 'tier':
      return `${scope.tier === 'read' ? 'read-only' : 'non-destructive'} tools${scope.provider ? ` from ${scope.provider}` : ''}`;
    case 'provider':
      return `all ${scope.provider} tools`;
    case 'profile':
      return `tools in profile ${scope.profile}`;
    case 'any':
      return describeWhat(scope.any);
  }
}

export function formatDuration(ms: number): string {
  const minutes = Math.round(ms / 60_000);
  if (minutes < 60) return `${Math.max(1, minutes)}m`;
  const hours = Math.round((minutes / 60) * 10) / 10;
  return `${hours}h`;
}

/** Parse "15m", "2h", "90s", "1d" or a bare number of minutes. */
export function parseDuration(text: string): number | undefined {
  const match = /^(\d+(?:\.\d+)?)\s*(s|m|h|d)?$/i.exec(text.trim());
  if (!match) return undefined;
  const value = Number(match[1]);
  const unit = (match[2] ?? 'm').toLowerCase();
  const factor =
    unit === 's' ? 1000 : unit === 'm' ? 60_000 : unit === 'h' ? 3_600_000 : 86_400_000;
  const ms = value * factor;
  return Number.isFinite(ms) && ms > 0 ? ms : undefined;
}

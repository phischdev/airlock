import { ProtocolError, ProtocolErrorCode } from '@modelcontextprotocol/server';
import type { HitlTicket } from '../../hitl/engine.js';
import type { AirlockCallContext } from '../../airlock/context.js';
import type { SandboxDisplayInfo } from '../../sandbox/index.js';
import type { Middleware, ToolCallContext, ToolCallResponse } from '../types.js';
import { serializeAuditArgs } from '../audit-args.js';
import { fingerprintCall, type ApprovalSubject, type Grant } from '../../hitl/grants.js';
import {
  fingerprintCallWithUploads,
  type UploadFingerprintBinding,
} from '../../uploads/resolve.js';
import { providerIdForTool } from '../../util/tool-name.js';
import { chainOf } from '../../hitl/chain.js';

const MAX_ESCALATION_REASON_LENGTH = 240;

function sanitizeEscalationReason(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  // Strip control characters and collapse whitespace so untrusted detector reasoning
  // (e.g. LLM classifier output) cannot spoof formatting or inject newlines into notifications.
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    out += code < 0x20 || code === 0x7f ? ' ' : raw[i];
  }
  const cleaned = out.replace(/\s+/g, ' ').trim();
  if (!cleaned) return undefined;
  return cleaned.length > MAX_ESCALATION_REASON_LENGTH
    ? `${cleaned.slice(0, MAX_ESCALATION_REASON_LENGTH - 3)}...`
    : cleaned;
}

function errorResponse(message: string): ToolCallResponse {
  return {
    result: { content: [{ type: 'text', text: message }], isError: true },
    text: message,
  };
}

/** What the agent is told when a block covers its call. */
const NEVER_MS = 365 * 24 * 60 * 60_000;
function blockMessage(grant: Grant): string {
  const until = grant.expiresAt ? Date.parse(grant.expiresAt) : Number.POSITIVE_INFINITY;
  if (until - Date.now() > NEVER_MS) {
    return 'Blocked by the operator: this call is not allowed in these circumstances. Do not retry or ask again.';
  }
  return `Blocked by the operator until ${grant.expiresAt}. Do not retry or ask again before then.`;
}

/** What the grant store and approval UIs need to know about this call. */
export function approvalSubjectFor(ctx: ToolCallContext): ApprovalSubject {
  const sessionId = ctx.meta.downstreamSessionId;
  const uploadBindings = ctx.meta.uploadFingerprintBindings as
    | UploadFingerprintBinding[]
    | undefined;
  const fingerprint =
    uploadBindings && uploadBindings.length > 0
      ? fingerprintCallWithUploads(ctx.toolName, ctx.args, uploadBindings)
      : fingerprintCall(ctx.toolName, ctx.args);
  const chain = chainOf(ctx.callId);
  const detectorEscalated = Boolean(
    ctx.meta.detectorEscalated === true && uploadBindings && uploadBindings.length > 0
  );
  return {
    agentId: ctx.agentId,
    tool: ctx.toolName,
    fingerprint,
    provider: providerIdForTool(ctx.toolName),
    tier: ctx.deps.registry.toolTier?.(ctx.agentId, ctx.toolName) ?? 'destructive',
    ...(typeof sessionId === 'string' ? { sessionId } : {}),
    ...(typeof ctx.meta.sessionLabel === 'string' ? { sessionLabel: ctx.meta.sessionLabel } : {}),
    escalated: ctx.meta.needsApproval === true,
    ...(ctx.deps.registry.receiptTarget?.(ctx.toolName, ctx.agentId).exactOnly
      ? { exactOnly: true }
      : {}),
    ...(detectorEscalated ? { detectorEscalated: true } : {}),
    // Shown only, never matched (hitl/chain.ts).
    ...(chain ? { chain } : {}),
  };
}

/**
 * What an agent learns about a pending approval. Never the approval code: that is what the operator
 * types to approve ("approve ABC123"), and an agent that can post into the approval chat would be
 * able to approve itself. The opaque id is only good for airlock_await_approval.
 */
function pendingResponse(tool: string, ticket: { id: string }): ToolCallResponse {
  const text =
    `Approval pending: Airlock asked the user to approve ${tool} (approval id ${ticket.id}). ` +
    'Nothing was executed. Once the user approves, retry this exact call with identical arguments. ' +
    'To wait for the decision, call airlock_await_approval with {"id": "' +
    ticket.id +
    '"} if that tool is available. Do not re-request it in the meantime.';
  return { result: { content: [{ type: 'text', text }], isError: true }, text };
}

const PROGRESS_INTERVAL_MS = 15_000;

/** Keep a held-open call alive for clients that reset their timeout on progress notifications. */
function startProgressKeepalive(ctx: ToolCallContext): () => void {
  const send = ctx.sendProgress;
  if (!send) return () => {};
  let ticks = 0;
  const timer = setInterval(() => {
    ticks += 1;
    try {
      // No approval code here either: progress messages reach the agent's client.
      send(ticks, 'Waiting for human approval');
    } catch {
      /* best effort */
    }
  }, PROGRESS_INTERVAL_MS);
  timer.unref();
  return () => clearInterval(timer);
}

/** Wait on the original session and discard the ticket when that session goes away. */
export async function waitForDecision(ctx: ToolCallContext, ticket: HitlTicket) {
  const stopKeepalive = startProgressKeepalive(ctx);
  const cancel = () => {
    ctx.deps.hitlBatcher.remove(ticket.id);
    ctx.deps.hitlEngine.cancel(ticket.id);
  };
  try {
    if (ctx.signal?.aborted) cancel();
    else ctx.signal?.addEventListener('abort', cancel, { once: true });
    const result = await ticket.result;
    return ctx.signal?.aborted ? 'disconnected' : result;
  } finally {
    ctx.signal?.removeEventListener('abort', cancel);
    stopKeepalive();
  }
}

export function hitlGateMiddleware(): Middleware {
  return async (ctx, next) => {
    const asks = Boolean(ctx.meta.needsApproval || (ctx.meta.policyAsk && !ctx.reviewTarget));
    // A block also stops tools the config allows without asking.
    if (!asks && !ctx.deps.hitlEngine?.hasBlocks?.()) return next();

    const { hitlEngine, hitlBatcher, auditLogger } = ctx.deps;
    const sandboxInfo = ctx.meta.sandbox_info as SandboxDisplayInfo | undefined;
    const airlockContext = ctx.meta.airlockContext as AirlockCallContext | undefined;
    const subject = approvalSubjectFor(ctx);

    // A block always wins, also over a narrower allow.
    const block = hitlEngine.findDenyGrant?.(subject);
    if (block) {
      auditLogger.log({
        agent_id: ctx.agentId,
        request_id: ctx.callId,
        tool: ctx.toolName,
        args: serializeAuditArgs(ctx.args, ctx.meta),
        result: 'hitl_denied',
        hitl_code: `rule:${block.id}`,
      });
      return errorResponse(blockMessage(block));
    }
    if (!asks) return next();

    const grant = hitlEngine.consumeGrant(subject);
    if (grant) {
      ctx.meta.approvalGrantId = grant.id;
      auditLogger.log({
        agent_id: ctx.agentId,
        request_id: ctx.callId,
        tool: ctx.toolName,
        args: serializeAuditArgs(ctx.args, ctx.meta),
        result: 'hitl_granted',
        hitl_code: `rule:${grant.id}`,
      });
      return next();
    }

    const mode = ctx.agentConfig.approval_mode ?? hitlEngine.defaultMode;
    if (mode === 'async') {
      if (hitlEngine.wasRecentlyDenied(subject.agentId, subject.fingerprint)) {
        auditLogger.log({
          agent_id: ctx.agentId,
          request_id: ctx.callId,
          tool: ctx.toolName,
          args: serializeAuditArgs(ctx.args, ctx.meta),
          result: 'hitl_denied',
        });
        return errorResponse(
          'Request denied by operator. Do not retry this call; ask the user how to proceed.'
        );
      }
      const existing = hitlEngine.findPendingCall(subject.agentId, subject.fingerprint);
      if (existing) return pendingResponse(ctx.toolName, existing);
    }

    // The engine redacts args before they are stored or shown to the operator.
    const displayArgs = (ctx.meta.hitlArgs as Record<string, unknown> | undefined) ?? ctx.args;
    const escalationReason = sanitizeEscalationReason(ctx.meta.approvalReason);
    const ticket = hitlEngine.create({
      agentId: ctx.agentId,
      tool: ctx.toolName,
      args: displayArgs,
      ...(airlockContext ? { context: airlockContext } : {}),
      ...(escalationReason ? { escalationReason } : {}),
      sandbox: sandboxInfo,
      kind: 'call',
      mode,
      subject,
    });

    const notification = hitlEngine.buildNotification(ticket.id);
    if (notification) hitlBatcher.add(notification);

    // In both modes, and with the ticket id instead of the approval code, so an
    // approval UI can match its decisions to calls exactly.
    auditLogger.log({
      agent_id: ctx.agentId,
      request_id: ctx.callId,
      tool: ctx.toolName,
      args: serializeAuditArgs(ctx.args, ctx.meta),
      result: 'hitl_pending',
      hitl_code: ticket.id,
    });

    if (mode === 'async') {
      // The approval outlives this call: on approval the engine leaves a single-use grant that the
      // agent's retry consumes, so neither a client timeout nor a reconnect loses the decision.
      return pendingResponse(ctx.toolName, ticket);
    }

    const result = await waitForDecision(ctx, ticket);
    if (result === 'disconnected') {
      auditLogger.log({
        agent_id: ctx.agentId,
        request_id: ctx.callId,
        tool: ctx.toolName,
        args: serializeAuditArgs(ctx.args, ctx.meta),
        result: 'hitl_disconnected',
        hitl_code: ticket.id,
      });
      throw new ProtocolError(
        ProtocolErrorCode.InvalidRequest,
        'Session disconnected while awaiting approval'
      );
    }

    if (result === 'denied' || result === 'cancelled') {
      auditLogger.log({
        agent_id: ctx.agentId,
        request_id: ctx.callId,
        tool: ctx.toolName,
        args: serializeAuditArgs(ctx.args, ctx.meta),
        result: result === 'cancelled' ? 'hitl_cancelled' : 'hitl_denied',
        hitl_code: ticket.id,
      });
      // If the operator left a block with the denial, say how long it holds.
      const block = result === 'cancelled' ? undefined : hitlEngine.findDenyGrant?.(subject);
      return errorResponse(
        result === 'cancelled'
          ? 'Approval request was cancelled.'
          : block
            ? blockMessage(block)
            : 'Request denied by operator'
      );
    }
    if (result === 'timeout') {
      auditLogger.log({
        agent_id: ctx.agentId,
        request_id: ctx.callId,
        tool: ctx.toolName,
        args: serializeAuditArgs(ctx.args, ctx.meta),
        result: 'hitl_timeout',
        hitl_code: ticket.id,
      });
      return errorResponse('Approval timed out. Re-request when operator is available.');
    }
    // Fail closed: only an explicit approval may execute, never a result this gate does not know.
    if (result !== 'approved') {
      const error = `Unexpected approval result: ${String(result)}`;
      auditLogger.log({
        agent_id: ctx.agentId,
        request_id: ctx.callId,
        tool: ctx.toolName,
        args: serializeAuditArgs(ctx.args, ctx.meta),
        result: 'error',
        error,
        hitl_code: ticket.id,
      });
      return errorResponse(`${error}. Nothing was executed.`);
    }

    ctx.meta.approvalTicketId = ticket.id;
    return next();
  };
}

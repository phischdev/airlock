import { randomBytes } from 'crypto';
import type { ApprovalReceiptConfig } from '../config/schema.js';

/**
 * A provider that calls back through Airlock to do its work (a login service that
 * needs one password) gets a receipt with every call the operator approved, by hand or by a rule.
 * Redeemed on the follow-up call, it tells that call's provider what exactly was approved. The
 * follow-up tool then needs no approval of its own, and its provider can still refuse everything
 * that no approved call stands behind.
 *
 * The receipt is only a random id. What it stands for stays in this process, so nothing has to be
 * signed, and a restart voids it.
 */

/** `_meta` key of the id: Airlock to the provider, and the provider back to Airlock. */
export const RECEIPT_META_KEY = 'dev.airlock/receipt';
/** `_meta` key of what was approved: Airlock to the provider of the follow-up call. */
export const APPROVED_CALL_META_KEY = 'dev.airlock/approvedCall';

export interface ApprovedCall {
  agent: string;
  /** The provider's own tool name, also when the agent used an alias. */
  tool: string;
  /** The arguments as executed, not redacted. */
  args: Record<string, unknown>;
}

interface Receipt {
  call: ApprovedCall;
  /** Audit `request_id` of the approved call. */
  callId: string;
  config: ApprovalReceiptConfig;
  signal?: AbortSignal;
}

const open = new Map<string, Receipt>();

/** Valid until `close`, which the caller runs when the approved call has ended, however it ended. */
export function issueReceipt(receipt: Receipt): { id: string; close: () => void } {
  const id = randomBytes(32).toString('base64url');
  open.set(id, receipt);
  return { id, close: () => void open.delete(id) };
}

/** Works once, for the configured agent and tools, while the approved call is running. */
export function redeemReceipt(
  id: unknown,
  by: { agent: string; tool: string }
): Pick<Receipt, 'call' | 'callId'> | undefined {
  const receipt = typeof id === 'string' ? open.get(id) : undefined;
  if (!receipt || receipt.signal?.aborted) return undefined;
  if (receipt.config.agent !== by.agent || !receipt.config.tools.includes(by.tool)) {
    return undefined;
  }
  open.delete(id as string);
  return { call: receipt.call, callId: receipt.callId };
}

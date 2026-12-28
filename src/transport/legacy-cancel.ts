import { childLogger } from '../util/logger.js';

const log = childLogger('legacy-cancel');

export type RequestId = string | number;

/** Where a request came from: the authenticated agent and the session it names, if any. */
export interface CallOrigin {
  agentId: string;
  /** Connection-level session id (header or query), never one from a single call's `_meta`. */
  session: string | undefined;
}

interface OpenCall extends CallOrigin {
  requestId: RequestId;
  wasDispatched: () => boolean;
  abort: () => void;
}

export type CancelOutcome = 'withdrawn' | 'no-match' | 'ambiguous' | 'already-dispatched';

/**
 * Finds the call that a 2025-era `notifications/cancelled` means.
 *
 * Those clients cancel with a separate POST and may keep the response stream of the call open.
 * Served statelessly, that POST reaches a fresh server instance that knows nothing about the call,
 * so without this table the call stays parked and a late approval still runs it.
 *
 * Request ids are only unique per connection, and a stateless plane cannot tell the connections of
 * one agent apart unless they name a session. A cancellation therefore only counts if exactly one
 * open call of the same agent and session has that id. Otherwise nothing happens: the operator
 * still decides, and dropping the connection still cancels.
 */
export class LegacyCancellations {
  private readonly open = new Set<OpenCall>();

  /** Register a call until it is answered. Returns the function that removes it. */
  track(call: OpenCall): () => void {
    this.open.add(call);
    return () => {
      this.open.delete(call);
    };
  }

  cancel(origin: CallOrigin, requestId: RequestId): CancelOutcome {
    // Strict comparison: in JSON-RPC, 1 and "1" are different ids.
    const matches = [...this.open].filter(
      (call) =>
        call.agentId === origin.agentId &&
        call.session === origin.session &&
        call.requestId === requestId
    );
    const outcome = this.withdraw(matches);
    log.info(
      { agentId: origin.agentId, requestId, matches: matches.length, outcome },
      'Cancel received'
    );
    return outcome;
  }

  private withdraw(matches: OpenCall[]): CancelOutcome {
    const [call] = matches;
    if (!call) return 'no-match';
    if (matches.length > 1) return 'ambiguous';
    // The provider already has it. The match rests on an id that another connection may have reused,
    // which is not enough to interrupt something that is running.
    if (call.wasDispatched()) return 'already-dispatched';
    call.abort();
    return 'withdrawn';
  }
}

import type { Grant } from './grants.js';

const NEVER_MS = 365 * 24 * 60 * 60_000;

/** What the agent is told when a block covers its call or subscription. */
export function blockMessage(grant: Grant): string {
  const until = grant.expiresAt ? Date.parse(grant.expiresAt) : Number.POSITIVE_INFINITY;
  if (until - Date.now() > NEVER_MS) {
    return 'Blocked by the operator: this call is not allowed in these circumstances. Do not retry or ask again.';
  }
  return `Blocked by the operator until ${grant.expiresAt}. Do not retry or ask again before then.`;
}

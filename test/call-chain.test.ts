import { beforeEach, describe, expect, it } from 'vitest';
import { chainOf, dispatchCall, forgetCall, linkCall, resetChains } from '../src/hitl/chain.js';

// Call chains over W3C traceparent (MCP SEP-414), checked by Airlock.
const meta = (traceparent: string) => ({ traceparent });
const traceOf = (tp: string) => tp.split('-')[1];
const parentOf = (tp: string) => tp.split('-')[2];

describe('call chain', () => {
  beforeEach(() => resetChains());

  it('gives every dispatched call a W3C traceparent in the trace of its chain', () => {
    linkCall('a', 'agent-a', undefined);
    const d = dispatchCall('a', { agent: 'ag-a', tool: 'p/t-a' }, 'login');
    expect(d.traceparent).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
    expect(traceOf(d.traceparent)).toBe(chainOf('a')!.trace_id);
  });

  it('links a call back from the provider agent while the call runs, over several steps', () => {
    linkCall('a', 'agent-a', undefined);
    const d = dispatchCall('a', { agent: 'ag-a', tool: 'p/t-a' }, 'login');
    linkCall('b', 'login', meta(d.traceparent));
    expect(chainOf('b')).toMatchObject({ trace_id: chainOf('a')!.trace_id, caused_by: 'a' });
    const d2 = dispatchCall('b', { agent: 'ag-b', tool: 'p/t-b' }, 'store');
    linkCall('c', 'store', meta(d2.traceparent));
    expect(chainOf('c')).toMatchObject({ trace_id: chainOf('a')!.trace_id, caused_by: 'b' });
    expect(chainOf('c')!.path).toEqual([
      { agent: 'ag-a', tool: 'p/t-a' },
      { agent: 'ag-b', tool: 'p/t-b' },
    ]);
    expect(chainOf('a')!.path).toEqual([]);
  });

  it('links nothing for another agent, an ended or aborted call, or a broken value', () => {
    linkCall('a', 'agent-a', undefined);
    const d = dispatchCall('a', { agent: 'ag-a', tool: 'p/t-a' }, 'login');
    linkCall('x', 'agent-a', meta(d.traceparent));
    expect(chainOf('x')!.caused_by).toBeUndefined();
    expect(chainOf('x')!.trace_id).not.toBe(chainOf('a')!.trace_id);
    linkCall('y', 'login', meta('00-zz-zz-01'));
    expect(chainOf('y')!.caused_by).toBeUndefined();
    d.end();
    linkCall('z', 'login', meta(d.traceparent));
    expect(chainOf('z')!.caused_by).toBeUndefined();
    const ac = new AbortController();
    const d3 = dispatchCall('a', { agent: 'ag-a', tool: 'p/t-a' }, 'login', ac.signal);
    ac.abort();
    linkCall('w', 'login', meta(d3.traceparent));
    expect(chainOf('w')!.caused_by).toBeUndefined();
  });

  it('accepts a span of the provider in place of ours only when one call of the trace runs there', () => {
    linkCall('a', 'agent-a', undefined);
    const d = dispatchCall('a', { agent: 'ag-a', tool: 'p/t-a' }, 'login');
    const own = `00-${traceOf(d.traceparent)}-${'1'.repeat(16)}-01`;
    linkCall('b', 'login', meta(own));
    expect(chainOf('b')!.caused_by).toBe('a');
    const d2 = dispatchCall('a', { agent: 'ag-a', tool: 'p/t-a' }, 'login');
    linkCall('c', 'login', meta(own));
    expect(chainOf('c')!.caused_by).toBeUndefined();
    linkCall('e', 'login', meta(d2.traceparent));
    expect(chainOf('e')!.caused_by).toBe('a');
    expect(parentOf(d.traceparent)).not.toBe(parentOf(d2.traceparent));
  });

  it('forgets a call after its last row', () => {
    linkCall('a', 'agent-a', undefined);
    forgetCall('a');
    expect(chainOf('a')).toBeUndefined();
  });
});

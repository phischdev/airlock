import { describe, expect, it } from 'vitest';
import { AllowlistEngine } from '../src/allowlist/engine.js';
import { AgentConfig } from '../src/config/schema.js';
import { ToolGroupsConfig } from '../src/tool-groups/schema.js';

// Tool groups, the config's decision.
const groups = ToolGroupsConfig.parse({
  tv: {
    match: 'jungle/tv__*',
    levels: {
      read: { tools: ['shot'] },
      write: { tools: ['press'], includes: ['read'] },
      elevated: { tools: ['install'], includes: ['write'] },
    },
  },
  miro: { match: 'jungle/miro__*' },
});
const offered = [
  'jungle/tv__shot',
  'jungle/tv__press',
  'jungle/tv__install',
  'jungle/tv__new',
  'jungle/miro__r',
  'jungle/other__x',
].map((name) => ({ name, annotations: name.endsWith('__r') ? { readOnlyHint: true } : undefined }));

function engine(agents: Record<string, Record<string, unknown>>): AllowlistEngine {
  const e = new AllowlistEngine(
    Object.fromEntries(Object.entries(agents).map(([k, v]) => [k, AgentConfig.parse(v)])),
    groups
  );
  e.tree.setTools(offered);
  return e;
}
const decide = (a: Record<string, unknown>, tool: string) =>
  engine({ a }).evaluateDetailed('a', tool);

describe('tool groups: decision', () => {
  it('asks when nothing is said', () => {
    expect(decide({ services: ['tv'] }, 'jungle/tv__shot').decision).toBe('ask');
  });

  it('lets a block win over every allow, also a closer one', () => {
    expect(
      decide(
        { services: ['tv'], allow: ['jungle/tv__install'], deny: ['tv'] },
        'jungle/tv__install'
      ).decision
    ).toBe('deny');
    expect(
      decide(
        { services: ['tv'], allow: ['tv:elevated'], deny: ['jungle/tv__install'] },
        'jungle/tv__install'
      ).decision
    ).toBe('deny');
  });

  it('follows includes for allow only', () => {
    expect(decide({ services: ['tv'], allow: ['tv:elevated'] }, 'jungle/tv__shot').decision).toBe(
      'allow'
    );
    expect(
      decide({ services: ['tv'], ask: ['tv:elevated'], allow: ['tv'] }, 'jungle/tv__shot').decision
    ).toBe('allow');
    expect(decide({ services: ['tv'], ask: ['tv:elevated'] }, 'jungle/tv__shot').decision).toBe(
      'ask'
    );
    expect(decide({ services: ['tv'], deny: ['tv:elevated'] }, 'jungle/tv__shot').decision).toBe(
      'ask'
    );
    expect(decide({ services: ['tv'], allow: ['tv:write'] }, 'jungle/tv__install').decision).toBe(
      'ask'
    );
  });

  it('takes the nearest node, and a level own entry before an included allow', () => {
    expect(
      decide({ services: ['tv'], allow: ['tv'], ask: ['tv:elevated'] }, 'jungle/tv__install')
        .decision
    ).toBe('ask');
    expect(
      decide({ services: ['tv'], ask: ['tv'], allow: ['jungle/tv__install'] }, 'jungle/tv__install')
        .decision
    ).toBe('allow');
    expect(
      decide({ services: ['tv'], allow: ['tv:elevated'], ask: ['tv:read'] }, 'jungle/tv__shot')
        .decision
    ).toBe('ask');
  });

  it('refuses unsorted tools even with an allow on the service', () => {
    const r = decide({ services: ['tv'], allow: ['tv'] }, 'jungle/tv__new');
    expect(r.decision).toBe('deny');
    expect(r.reason).toMatch(/not sorted/);
  });

  it('uses fallback levels from the server hints', () => {
    expect(decide({ services: ['miro'], allow: ['miro:read'] }, 'jungle/miro__r').decision).toBe(
      'allow'
    );
    expect(decide({ services: ['miro'], allow: ['miro:write'] }, 'jungle/miro__r').decision).toBe(
      'allow'
    );
  });

  it('refuses tools outside the agent services, also by raw name', () => {
    expect(decide({ services: ['tv'] }, 'jungle/miro__r').decision).toBe('default-deny');
    expect(decide({ services: ['tv'] }, 'jungle/other__x').decision).toBe('default-deny');
  });

  it('lets approval tools through for tree agents, as for agents that can ask', () => {
    expect(decide({ services: ['tv'] }, 'airlock/request_approval').decision).toBe('allow');
  });

  it('leaves agents without services exactly as before', () => {
    const e = engine({ old: { allow: ['jungle/*'], deny: ['jungle/tv__install'] } });
    expect(e.evaluateDetailed('old', 'jungle/tv__shot').decision).toBe('allow');
    expect(e.evaluateDetailed('old', 'jungle/tv__install').decision).toBe('deny');
    expect(e.evaluateDetailed('old', 'jungle/tv__new').decision).toBe('allow');
  });
});

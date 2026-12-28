import { describe, expect, it } from 'vitest';
import { AgentConfig } from '../src/config/schema.js';
import { ToolTree } from '../src/tool-groups/resolve.js';
import { ToolGroupsConfig } from '../src/tool-groups/schema.js';

// Tool groups, where a provider tool sits.
const groups = ToolGroupsConfig.parse({
  tv: {
    match: 'jungle/tv__*',
    levels: {
      read: { tools: ['screenshot', 'get_*'] },
      write: { tools: ['press_key', 'get_*'] },
      elevated: { tools: ['install_apk', 'get_secret'], includes: ['write'] },
    },
  },
  miro: { match: 'jungle/miro__*' },
});
const agents = {
  h: AgentConfig.parse({
    services: ['tv', 'miro'],
    tool_overrides: { 'jungle/miro__c': { tier: 'read' } },
  }),
  only: AgentConfig.parse({ services: ['tv'] }),
  old: AgentConfig.parse({ allow: ['jungle/*'] }),
};
const offered = [
  { name: 'jungle/tv__screenshot' },
  { name: 'jungle/tv__install_apk' },
  { name: 'jungle/tv__get_secret' },
  { name: 'jungle/tv__get_logs' },
  { name: 'jungle/tv__new_thing' },
  { name: 'jungle/tv__a_b' },
  { name: 'jungle/tv__a-b' },
  { name: 'jungle/miro__a', annotations: { readOnlyHint: true } },
  { name: 'jungle/miro__b', annotations: { destructiveHint: false } },
  { name: 'jungle/miro__c' },
  { name: 'jungle/other__x' },
];

function tree(): ToolTree {
  const t = new ToolTree(groups, agents);
  t.setTools(offered);
  return t;
}

describe('tool groups: placement', () => {
  it('places named tools in their level, with a name from the tree', () => {
    expect(tree().place('h', 'jungle/tv__install_apk')).toEqual({
      tool: 'jungle/tv__install_apk',
      service: 'tv',
      level: 'elevated',
      name: 'tv_elevated_install-apk',
    });
  });

  it('puts an exact name before a pattern, and a tool two patterns match nowhere', () => {
    const t = tree();
    expect(t.place('h', 'jungle/tv__get_secret')?.level).toBe('elevated');
    expect(t.place('h', 'jungle/tv__get_logs')).toMatchObject({
      level: null,
      name: 'tv_unsorted_get-logs',
    });
  });

  it('marks tools in no level as unsorted', () => {
    expect(tree().place('h', 'jungle/tv__new_thing')).toMatchObject({
      level: null,
      name: 'tv_unsorted_new-thing',
    });
  });

  it('takes fallback levels from overrides, then hints, then destructive', () => {
    const t = tree();
    expect(t.place('h', 'jungle/miro__a')).toMatchObject({ level: 'read', name: 'miro_read_a' });
    expect(t.place('h', 'jungle/miro__b')?.level).toBe('write');
    expect(t.place('h', 'jungle/miro__c')?.level).toBe('read');
    expect(t.place('only', 'jungle/miro__c')).toBeUndefined();
  });

  it('shows an agent only its services, and hides tools that would share a name', () => {
    const view = tree().view('only');
    expect([...view.byTool.keys()].every((k) => k.startsWith('jungle/tv__'))).toBe(true);
    expect(view.byTool.get('jungle/tv__a_b')).toMatchObject({ level: null, name: undefined });
    expect(view.byTool.get('jungle/tv__a-b')).toMatchObject({ level: null, name: undefined });
    expect(view.byName.has('tv_unsorted_a-b')).toBe(false);
    expect(view.byName.get('tv_read_screenshot')).toBe('jungle/tv__screenshot');
  });

  it('places tools that are not offered by their name, and nothing for agents without services', () => {
    const t = tree();
    expect(t.place('h', 'jungle/tv__press_key')).toMatchObject({
      level: 'write',
      name: 'tv_write_press-key',
    });
    expect(t.isTreeAgent('old')).toBe(false);
    expect(t.place('old', 'jungle/tv__screenshot')).toBeUndefined();
  });

  it('follows a reload', () => {
    const t = tree();
    t.reload(undefined, agents);
    expect(t.place('h', 'jungle/tv__screenshot')).toBeUndefined();
  });

  it('spans a service over two servers; a whole name settles a short name both share', () => {
    const two = ToolGroupsConfig.parse({
      tv: {
        match: ['jungle/tv__*', 'jungle/tv-dev__*'],
        levels: {
          control: { tools: ['connect', 'press'] },
          elevated: { tools: ['jungle/tv-dev__connect', 'install*'] },
        },
      },
    });
    const a = { h: AgentConfig.parse({ services: ['tv'] }) };
    const t = new ToolTree(two, a);
    t.setTools(
      [
        'jungle/tv__connect',
        'jungle/tv-dev__connect',
        'jungle/tv__press',
        'jungle/tv-dev__install_apk',
      ].map((name) => ({ name }))
    );
    expect(t.place('h', 'jungle/tv__connect')).toMatchObject({
      level: 'control',
      name: 'tv_control_connect',
    });
    expect(t.place('h', 'jungle/tv-dev__connect')).toMatchObject({
      level: 'elevated',
      name: 'tv_elevated_connect',
    });
    expect(t.place('h', 'jungle/tv-dev__install_apk')).toMatchObject({
      level: 'elevated',
      name: 'tv_elevated_install-apk',
    });
    expect(t.view('h').byName.size).toBe(4);
  });
});

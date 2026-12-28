import { describe, expect, it, vi } from 'vitest';
import type { Tool } from '@modelcontextprotocol/server';
import { AllowlistEngine } from '../src/allowlist/engine.js';
import type { BackendAdapter } from '../src/backend/types.js';
import { AgentConfig } from '../src/config/schema.js';
import { ToolRegistry } from '../src/registry/registry.js';
import { ToolGroupsConfig } from '../src/tool-groups/schema.js';

// Tool groups, the names an agent sees and calls by.
const groups = ToolGroupsConfig.parse({
  tv: {
    match: 'jungle/tv__*',
    levels: { read: { tools: ['shot'] }, elevated: { tools: ['install_apk'] } },
  },
});
const agents = {
  h: AgentConfig.parse({ services: ['tv'], allow: ['tv:read'], deny: ['tv:elevated'] }),
  old: AgentConfig.parse({ allow: ['jungle/*'] }),
};
const tool = (name: string): Tool => ({
  name,
  description: 'd',
  inputSchema: { type: 'object', properties: {} },
});

async function registry(): Promise<ToolRegistry> {
  const adapter: BackendAdapter = {
    id: 'mcp:jungle',
    listTools: vi
      .fn()
      .mockResolvedValue(
        ['tv__shot', 'tv__install_apk', 'tv__new', 'miro__x'].map((n) => tool(`jungle/${n}`))
      ),
    call: vi.fn().mockResolvedValue({ success: true, data: 'ok' }),
    stop: vi.fn(),
  } as unknown as BackendAdapter;
  const r = new ToolRegistry([adapter], new AllowlistEngine(agents, groups), agents);
  await r.refresh();
  return r;
}

describe('tool groups: names', () => {
  it('shows a tree agent every tool of its services under tree names, blocked and unsorted too', async () => {
    const list = (await registry()).listForAgent('h');
    expect(list.map((t) => t.name).sort()).toEqual([
      'tv_elevated_install-apk',
      'tv_read_shot',
      'tv_unsorted_new',
    ]);
    expect(list.find((t) => t.name === 'tv_unsorted_new')?.description).toMatch(
      /^Not available: not sorted/
    );
    expect(list.find((t) => t.name === 'tv_elevated_install-apk')?.description).toMatch(
      /^Not available: blocked/
    );
    expect(list.find((t) => t.name === 'tv_read_shot')?.description).toBe('d');
  });

  it('calls by tree names only, and refuses provider names', async () => {
    const r = await registry();
    expect(r.callTarget('h', 'tv_read_shot')).toBe('jungle/tv__shot');
    expect(r.callTarget('h', 'jungle/tv__shot')).toBeUndefined();
    expect(r.callTarget('h', 'jungle_tv__shot')).toBeUndefined();
    expect(r.callTarget('h', 'jungle/miro__x')).toBeUndefined();
    expect(r.callTarget('h', 'nonsense')).toBeUndefined();
  });

  it('keeps provider names inside, with the tree name beside them', async () => {
    const visible = (await registry()).getFilteredWithDecisions('h');
    expect(visible.map((v) => [v.tool.name, v.wireName, v.decision])).toEqual([
      ['jungle/tv__shot', 'tv_read_shot', 'allow'],
    ]);
  });

  it('leaves agents without services exactly as before', async () => {
    const r = await registry();
    expect(r.listForAgent('old').map((t) => t.name)).toHaveLength(4);
    expect(r.callTarget('old', 'jungle/tv__shot')).toBe('jungle/tv__shot');
    expect(r.getFilteredWithDecisions('old').every((v) => v.wireName === undefined)).toBe(true);
  });
});

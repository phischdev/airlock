import { describe, expect, it, vi } from 'vitest';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { AllowlistEngine } from '../src/allowlist/engine.js';
import type { AuditLogger } from '../src/audit/logger.js';
import type { BackendAdapter } from '../src/backend/types.js';
import { AgentConfig } from '../src/config/schema.js';
import { HitlBatcher } from '../src/hitl/batcher.js';
import { HitlEngine } from '../src/hitl/engine.js';
import { ToolRegistry } from '../src/registry/registry.js';
import { ToolGroupsConfig } from '../src/tool-groups/schema.js';
import { connectAgentServer, createAgentServer } from '../src/transport/agent-server.js';

// Compact mode searches and calls through two tools of its own. For an agent with services both
// have to use the names of the tree, or the provider names would be a way around it.
const groups = ToolGroupsConfig.parse({
  tv: {
    match: 'jungle/tv__*',
    levels: { read: { tools: ['shot'] }, elevated: { tools: ['install_apk'] } },
  },
});

async function connect() {
  const agent = AgentConfig.parse({
    services: ['tv'],
    allow: ['tv:read'],
    deny: ['tv:elevated'],
    tool_catalog: { mode: 'compact', pin: ['tv_read_*'] },
    middleware: [],
  });
  const agents = { h: agent };
  const call = vi.fn().mockResolvedValue({ success: true, data: 'ok' });
  const adapter = {
    id: 'mcp:jungle',
    listTools: () =>
      Promise.resolve(
        ['tv__shot', 'tv__install_apk', 'tv__new'].map((name) => ({
          name: `jungle/${name}`,
          description: 'd',
          inputSchema: { type: 'object', properties: {} },
        }))
      ),
    call,
    stop: () => Promise.resolve(),
  } as unknown as BackendAdapter;
  const allowlist = new AllowlistEngine(agents, groups);
  const registry = new ToolRegistry([adapter], allowlist, agents);
  await registry.refresh();
  const auditLogger = { log: vi.fn(), insertHitl: vi.fn(), getPendingHitl: () => [] };
  const audit = auditLogger as unknown as AuditLogger;
  const provider = { init: vi.fn(), notify: vi.fn(), stop: vi.fn() } as never;
  const server = createAgentServer({
    agentId: 'h',
    agentConfig: agent,
    registry,
    allowlist,
    hitlEngine: new HitlEngine(audit, provider, 1000),
    hitlBatcher: new HitlBatcher(provider, 0),
    hitlProvider: provider,
    auditLogger: audit,
  });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await connectAgentServer(server, serverSide);
  const client = new Client({ name: 'test', version: '1' });
  await client.connect(clientSide);
  const callTool = (tool: string) =>
    client.callTool({ name: 'airlock_call_tool', arguments: { tool } });
  return { client, call, callTool };
}

const textOf = (result: unknown) => (result as { content: { text: string }[] }).content[0].text;

describe('tool groups in compact mode', () => {
  it('pins and finds tools under their tree names, by service', async () => {
    const { client } = await connect();
    expect((await client.listTools()).tools.map((t) => t.name)).toEqual([
      'tv_read_shot',
      'airlock_search_tools',
      'airlock_call_tool',
    ]);
    const search = async (args: Record<string, unknown>) =>
      JSON.parse(
        textOf(await client.callTool({ name: 'airlock_search_tools', arguments: args }))
      ) as { tools: { name: string; provider: string; decision: string }[] };
    const all = await search({});
    expect(all.tools).toEqual([
      expect.objectContaining({ name: 'tv_read_shot', provider: 'tv', decision: 'allow' }),
    ]);
    expect((await search({ provider: 'tv', query: 'shot' })).tools).toHaveLength(1);
    expect(JSON.stringify(all)).not.toContain('jungle');
  });

  it('calls by tree names only, and the tree decides', async () => {
    const { call, callTool } = await connect();
    await callTool('tv_read_shot');
    expect(call).toHaveBeenCalledWith(expect.objectContaining({ tool: 'jungle/tv__shot' }));
    call.mockClear();
    for (const name of ['jungle/tv__shot', 'jungle_tv__shot', 'jungle/tv__install_apk']) {
      await expect(callTool(name)).rejects.toThrow('Tool not available');
    }
    for (const name of ['tv_elevated_install-apk', 'tv_unsorted_new']) {
      await callTool(name).catch(() => undefined);
    }
    expect(call).not.toHaveBeenCalled();
  });
});

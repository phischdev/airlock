import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { loadConfigDetailed } from '../src/config/loader.js';
import { AgentConfig, GatewayConfig } from '../src/config/schema.js';
import { ToolGroupsConfig } from '../src/tool-groups/schema.js';
import { compileTree, parseNode, wireName } from '../src/tool-groups/tree.js';
import { validateToolGroups } from '../src/tool-groups/validate.js';

// Tool groups, config and checks at start.
const groups = (g: unknown) => ToolGroupsConfig.parse(g);
const agent = (a: Record<string, unknown>) => AgentConfig.parse(a);
const tv = {
  match: 'jungle/tv__*',
  levels: {
    read: { tools: ['screenshot', 'get_*'] },
    write: { tools: ['press_key'], includes: ['read'] },
    elevated: { tools: ['install_apk'], includes: ['write'] },
  },
};
const errors = (g: unknown, agents: Record<string, Record<string, unknown>> = {}) =>
  validateToolGroups(
    groups(g),
    Object.fromEntries(Object.entries(agents).map(([k, v]) => [k, agent(v)]))
  )
    .filter((d) => d.level === 'error')
    .map((d) => d.message);

describe('tool groups: config', () => {
  it('compiles levels in order, with what an allow includes', () => {
    const tree = compileTree(groups({ tv, miro: { match: 'jungle/miro__*' } }))!;
    const t = tree.byId.get('tv')!;
    expect(t.prefixes).toEqual(['jungle/tv__']);
    expect(t.levels.map((l) => [l.id, l.covers])).toEqual([
      ['read', ['read']],
      ['write', ['write', 'read']],
      ['elevated', ['elevated', 'write', 'read']],
    ]);
    const m = tree.byId.get('miro')!;
    expect(m.fallback).toBe(true);
    expect(m.levels.map((l) => [l.id, l.covers])).toEqual([
      ['read', ['read']],
      ['write', ['write', 'read']],
      ['destructive', ['destructive', 'write', 'read']],
    ]);
  });

  it('has no tree without tool_groups', () => {
    expect(compileTree(undefined)).toBeUndefined();
    expect(compileTree({})).toBeUndefined();
  });

  it('names nodes and wire names', () => {
    expect(parseNode('tv')).toEqual({ service: 'tv' });
    expect(parseNode('tv:elevated')).toEqual({ service: 'tv', level: 'elevated' });
    expect(parseNode('jungle/tv__x')).toBeUndefined();
    expect(wireName('tv', 'elevated', 'install_apk')).toBe('tv_elevated_install-apk');
  });

  it('accepts a sound tree and agent', () => {
    expect(
      errors(
        { tv },
        {
          'agent-a': {
            services: ['tv'],
            allow: ['tv:read'],
            deny: ['tv:elevated', 'jungle/tv__install_apk'],
          },
        }
      )
    ).toEqual([]);
  });

  it('lets a deny name any one tool exactly, but no pattern, and no allow outside the services', () => {
    expect(
      errors({ tv }, { h: { services: ['tv'], deny: ['airlock/ask_user', 'other/x'] } })
    ).toEqual([]);
    expect(errors({ tv }, { h: { services: ['tv'], deny: ['airlock/*'] } })).toHaveLength(1);
    expect(errors({ tv }, { h: { services: ['tv'], allow: ['airlock/ask_user'] } })).toHaveLength(
      1
    );
  });

  it('refuses bad names and match patterns in the schema', () => {
    expect(() => groups({ tv_x: tv })).toThrow();
    expect(() => groups({ tv: { ...tv, match: 'jungle/tv__*x*' } })).toThrow();
    expect(() => groups({ tv: { ...tv, match: 'tv__*' } })).toThrow();
    expect(() => groups({ tv: { match: 'jungle/tv__*', levels: { 'a:b': {} } } })).toThrow();
  });

  it('refuses cycles, unknown includes, overlaps, doubles and the reserved level', () => {
    const e = errors({
      tv: {
        match: 'jungle/tv__*',
        levels: {
          a: { tools: ['x'], includes: ['b'] },
          b: { tools: ['x', 'y_z', 'y-z'], includes: ['a', 'nope'] },
          unsorted: {},
        },
      },
      tv2: { match: 'jungle/tv__extra*' },
    });
    expect(e.join('\n')).toMatch(/leads back to a/);
    expect(e.join('\n')).toMatch(/no level "nope"/);
    expect(e.join('\n')).toMatch(/match the same tools/);
    expect(e.join('\n')).toMatch(/x is in a too/);
    expect(e.join('\n')).toMatch(/y_z and y-z both become tv_b_y-z/);
    expect(e.join('\n')).toMatch(/"unsorted" is reserved/);
    expect(
      errors({ tv: { match: 'jungle/tv__*', levels: { a: { tools: ['jungle/tv__x'] } } } })
    ).toHaveLength(0);
  });

  it('warns about names longer than 64 characters', () => {
    const d = validateToolGroups(
      groups({ tv: { match: 'jungle/tv__*', levels: { read: { tools: ['x'.repeat(60)] } } } }),
      {}
    );
    expect(d.map((x) => x.level)).toEqual(['warn']);
  });

  it('refuses patterns, profiles, remembered allows and aliases next to services', () => {
    const e = errors(
      { tv },
      {
        a: {
          services: ['tv', 'nope'],
          allow: ['jungle/*', 'tv:nope', 'other'],
          ask: ['tv:read'],
          deny: ['tv:read'],
        },
        b: { services: ['tv'], extends: ['p'], remember_allow: [{ tool: 'jungle/tv__x' }] },
        c: { services: ['tv'], tool_overrides: { x: { alias_of: 'jungle/tv__x' } } },
      }
    );
    expect(e.join('\n')).toMatch(/no tool group "nope"/);
    expect(e.join('\n')).toMatch(/"jungle\/\*" is neither/);
    expect(e.join('\n')).toMatch(/"tv:nope" is neither/);
    expect(e.join('\n')).toMatch(/"other" is neither/);
    expect(e.join('\n')).toMatch(/"tv:read" is in both ask and deny/);
    expect(e.join('\n')).toMatch(/takes no profiles/);
    expect(e.join('\n')).toMatch(/remember_allow/);
    expect(e.join('\n')).toMatch(/alias_of/);
  });

  it('loads a whole config with tool groups without errors', () => {
    const dir = mkdtempSync(join(tmpdir(), 'tg-'));
    try {
      const file = join(dir, 'airlock.yaml');
      writeFileSync(
        file,
        [
          'providers: { jungle: { type: stdio, command: node, args: [x.mjs] } }',
          'tool_groups:',
          '  tv: { match: "jungle/tv__*", levels: { read: { tools: [shot] }, write: { tools: [press], includes: [read] } } }',
          'agents:',
          '  h: { services: [tv], allow: ["tv:read"], ask: [tv], deny: ["jungle/tv__press"] }',
          '  bad: { services: [tv], allow: ["tv:nope"] }',
        ].join('\n')
      );
      const { diagnostics } = loadConfigDetailed(file, { resolveEnv: false });
      const errs = diagnostics.filter((d) => d.level === 'error');
      expect(errs.map((d) => d.message)).toEqual([
        'agents.bad.allow: "tv:nope" is neither a service, a level nor a tool of this agent\'s services.',
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('leaves agents without services alone, and gives them the default profile as before', () => {
    const config = GatewayConfig.parse({
      profiles: { base: { allow: ['x/*'] } },
      default_profile: 'base',
      tool_groups: { tv },
      agents: { old: { allow: ['jungle/*'] }, tree: { services: ['tv'] } },
    });
    expect(config.agents.old.extends).toEqual(['base']);
    expect(config.agents.tree.extends).toEqual([]);
    expect(validateToolGroups(config.tool_groups, config.agents)).toEqual([]);
  });

  it('checks several prefixes of one service, and whole names in levels', () => {
    expect(
      errors({
        tv: {
          match: ['jungle/tv__*', 'jungle/tv-dev__*'],
          levels: { a: { tools: ['jungle/tv-dev__x'] }, b: { tools: ['x'] } },
        },
      })
    ).toEqual([]);
    expect(errors({ tv: { match: ['jungle/tv__*', 'jungle/tv__x*'] } }).join()).toMatch(/overlap/);
    expect(
      errors({
        tv: { match: ['jungle/tv__*'], levels: { a: { tools: ['jungle/other__x'] } } },
      }).join()
    ).toMatch(/starts with none/);
    expect(() => groups({ tv: { match: [] } })).toThrow();
  });
});

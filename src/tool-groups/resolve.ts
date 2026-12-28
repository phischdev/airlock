import type { AgentConfig } from '../config/schema.js';
import { tierFromAnnotations } from '../hitl/grants.js';
import { childLogger } from '../util/logger.js';
import type { ToolGroupsConfig } from './schema.js';
import {
  compileTree,
  entryMatch,
  relativeOf,
  serviceOf,
  UNSORTED,
  wireName,
  type Service,
  type Tree,
} from './tree.js';

const log = childLogger('tool-groups');

/** Where one provider tool sits in the tree, as one agent sees it. */
export interface Placement {
  /** The provider tool (`jungle/tv__install_apk`). Rules, audit and receipts use this. */
  tool: string;
  service: string;
  /** null: the service has levels and the tool is in none of them (or in two). */
  level: string | null;
  /** The name the agent calls it by; undefined when two tools would get the same one. */
  name?: string;
}

export interface AgentTreeView {
  /** Offered tools of the agent's services, by provider name. */
  byTool: Map<string, Placement>;
  /** Agent-facing name to provider name. */
  byName: Map<string, string>;
}

interface OfferedTool {
  name: string;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
}

/**
 * The tree plus the tools the providers currently offer. One per gateway; reloaded with the config
 * and refreshed with the registry. Views are cached per agent until either changes.
 */
export class ToolTree {
  private tree: Tree | undefined;
  private tools: OfferedTool[] = [];
  private views = new Map<string, AgentTreeView>();

  constructor(
    groups: ToolGroupsConfig | undefined,
    private agents: Record<string, AgentConfig>
  ) {
    this.tree = compileTree(groups);
  }

  reload(groups: ToolGroupsConfig | undefined, agents: Record<string, AgentConfig>): void {
    this.tree = compileTree(groups);
    this.agents = agents;
    this.views.clear();
  }

  setTools(tools: OfferedTool[]): void {
    this.tools = tools;
    this.views.clear();
  }

  get compiled(): Tree | undefined {
    return this.tree;
  }

  /** An agent decided by the tree: it lists `services`. */
  isTreeAgent(agentId: string): boolean {
    return this.agents[agentId]?.services !== undefined;
  }

  agentServices(agentId: string): Service[] {
    const ids = this.agents[agentId]?.services ?? [];
    return ids.map((id) => this.tree?.byId.get(id)).filter((s): s is Service => s !== undefined);
  }

  /** The service of a provider tool, if the agent has it. */
  serviceFor(agentId: string, tool: string): Service | undefined {
    if (!this.tree) return undefined;
    const service = serviceOf(this.tree, tool);
    return service && this.agentServices(agentId).includes(service) ? service : undefined;
  }

  /** Where a tool sits for this agent; also for tools not offered right now (by their name). */
  place(agentId: string, tool: string): Placement | undefined {
    const offered = this.view(agentId).byTool.get(tool);
    if (offered) return offered;
    const service = this.serviceFor(agentId, tool);
    if (!service) return undefined;
    return this.placeOne(agentId, service, tool);
  }

  view(agentId: string): AgentTreeView {
    const cached = this.views.get(agentId);
    if (cached) return cached;
    const byTool = new Map<string, Placement>();
    const services = this.agentServices(agentId);
    for (const t of this.tools) {
      const service = this.tree && serviceOf(this.tree, t.name);
      if (!service || !services.includes(service)) continue;
      byTool.set(t.name, this.placeOne(agentId, service, t.name, t));
    }
    // Two tools that would get the same name get none: neither is callable, and the log says why.
    const holders = new Map<string, Placement[]>();
    for (const p of byTool.values()) holders.set(p.name!, [...(holders.get(p.name!) ?? []), p]);
    const byName = new Map<string, string>();
    for (const [name, list] of holders) {
      if (list.length === 1) {
        byName.set(name, list[0].tool);
        continue;
      }
      log.warn({ name, tools: list.map((p) => p.tool) }, 'Tools get the same name; hiding them');
      for (const p of list) byTool.set(p.tool, { ...p, level: null, name: undefined });
    }
    const view = { byTool, byName };
    this.views.set(agentId, view);
    return view;
  }

  private placeOne(
    agentId: string,
    service: Service,
    tool: string,
    offered?: OfferedTool
  ): Placement {
    const relative = relativeOf(service, tool)!;
    let level: string | null;
    if (service.fallback) {
      // As Airlock's tiers: the agent's override, else the server's hints, else destructive.
      const override = this.agents[agentId]?.tool_overrides?.[tool]?.tier;
      const found = offered ?? this.tools.find((t) => t.name === tool);
      level = override ?? tierFromAnnotations(found?.annotations);
    } else {
      // The strongest way a level names the tool decides: its whole name, then its short name,
      // then a pattern. Two levels naming it equally strongly leave it unsorted.
      const strength = { full: 3, exact: 2, pattern: 1 } as const;
      const best = service.levels.map((l) =>
        Math.max(
          0,
          ...l.tools.map((e) => {
            const how = entryMatch(e, tool, relative);
            return how ? strength[how] : 0;
          })
        )
      );
      const top = Math.max(0, ...best);
      const hits = top === 0 ? [] : service.levels.filter((_, i) => best[i] === top);
      if (hits.length > 1) {
        log.warn(
          { tool, levels: hits.map((l) => l.id) },
          'Tool matches two levels; treating it as unsorted'
        );
      }
      level = hits.length === 1 ? hits[0].id : null;
    }
    return {
      tool,
      service: service.id,
      level,
      name: wireName(service.id, level ?? UNSORTED, relative),
    };
  }
}

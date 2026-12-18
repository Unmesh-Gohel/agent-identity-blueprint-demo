/**
 * Q4: How do I respond?
 *
 * Four levers, from narrow to wide:
 *   1. Block one tool for one agent       (stop the bad action, keep the agent)
 *   2. Block one tool for every agent     (a tool itself is the problem)
 *   3. Kill switch for one agent          (suspend it and revoke all its tokens)
 *   4. Global revoke                      (every token in the company dies now)
 *
 * Every lever is written to the audit log, so the response is as traceable as the incident.
 */
import type { AuditLog } from "./audit";
import type { AgentRegistry } from "./registry";
import type { RevocationService } from "./revocation";

export const ANY_AGENT = "*";

export class KillSwitchBoard {
  /** key = `${agentId}|${toolId}`, agentId may be "*" */
  private blocks = new Map<string, string>();

  block(agentId: string, toolId: string, reason: string) {
    this.blocks.set(`${agentId}|${toolId}`, reason);
  }

  unblock(agentId: string, toolId: string) {
    this.blocks.delete(`${agentId}|${toolId}`);
  }

  /** Returns why a call is blocked, or null. */
  isBlocked(agentId: string, toolId: string): string | null {
    return this.blocks.get(`${agentId}|${toolId}`) ?? this.blocks.get(`${ANY_AGENT}|${toolId}`) ?? null;
  }

  list(): { agentId: string; toolId: string; reason: string }[] {
    return [...this.blocks.entries()].map(([k, reason]) => {
      const [agentId, toolId] = k.split("|");
      return { agentId, toolId, reason };
    });
  }
}

export class ResponseService {
  constructor(
    private registry: AgentRegistry,
    private revocation: RevocationService,
    readonly switches: KillSwitchBoard,
    private audit: AuditLog,
  ) {}

  /** Lever 1 and 2. Pass ANY_AGENT to block a tool for everyone. */
  async blockTool(agentId: string, toolId: string, reason: string) {
    this.switches.block(agentId, toolId, reason);
    await this.audit.append({
      type: "kill_switch",
      decision: "info",
      chain: { agent: agentId === ANY_AGENT ? "all agents" : agentId, tool: toolId },
      reason: `tool blocked: ${reason}`,
    });
  }

  async unblockTool(agentId: string, toolId: string) {
    this.switches.unblock(agentId, toolId);
    await this.audit.append({
      type: "restore",
      decision: "info",
      chain: { agent: agentId === ANY_AGENT ? "all agents" : agentId, tool: toolId },
      reason: "tool unblocked",
    });
  }

  /** Lever 3. Suspend the agent AND kill every token it holds right now. */
  async killAgent(agentId: string, reason: string) {
    this.registry.setStatus(agentId, "suspended");
    this.revocation.revokeAgent(agentId);
    await this.audit.append({
      type: "kill_switch",
      decision: "info",
      chain: { agent: agentId },
      reason: `agent suspended and all its tokens revoked: ${reason}`,
    });
  }

  /** Bring a suspended agent back. Old tokens stay dead; it must get fresh ones. */
  async restoreAgent(agentId: string, reason: string) {
    this.registry.setStatus(agentId, "active");
    await this.audit.append({ type: "restore", decision: "info", chain: { agent: agentId }, reason: `agent restored: ${reason}` });
  }

  /** Lever 4. */
  async globalRevoke(reason: string) {
    this.revocation.revokeAll();
    await this.audit.append({
      type: "revoke",
      decision: "info",
      chain: { agent: "all agents" },
      reason: `global token revoke: ${reason}`,
    });
  }

  /** Surgical: kill one token by id. */
  async revokeToken(jti: string, reason: string) {
    this.revocation.revokeToken(jti);
    await this.audit.append({ type: "revoke", decision: "info", chain: {}, reason: `token revoked: ${reason}`, tokenJti: jti });
  }
}

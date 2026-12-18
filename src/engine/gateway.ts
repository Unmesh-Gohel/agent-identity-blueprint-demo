/**
 * Q3: What are they doing?
 *
 * The Agent Gateway. Every tool call goes through here. It is a single choke
 * point that acts like one "virtual MCP server" in front of the real ones.
 *
 * For each call it:
 *   1. Checks the ID-JAG (signed by our IdP, meant for us, not expired, not revoked)
 *   2. Checks the caller really is the agent named in the token
 *   3. Checks kill switches
 *   4. Checks the agent is allowed this tool and the token has the right scope
 *   5. Mints a fresh access token for ONE tool on ONE server, valid 60 seconds
 *   6. Calls the MCP server, which checks that token again
 *   7. Writes the full chain (user -> agent -> MCP server -> tool -> resource) to the audit log
 *   8. Watches for bursts of high-risk calls and raises alerts (and can auto-contain)
 */
import { jwtVerify, SignJWT, type KeyLike } from "jose";
import { ALG, newId, newKeyPair, type KeyPair } from "./crypto";
import { ACCESS_TOKEN_TTL_S, GATEWAY_ISSUER, HIGH_RISK_BURST_LIMIT, HIGH_RISK_WINDOW_MS } from "./constants";
import { GATEWAY_AUDIENCE, ID_JAG_TYP, IDP_ISSUER } from "./idp";
import type { AuditLog } from "./audit";
import type { McpServer } from "./mcp";
import type { AgentRegistry } from "./registry";
import type { KillSwitchBoard } from "./response";
import type { RevocationService } from "./revocation";
import { DeniedError, type AccessChain, type Clock, type Tool, type ToolCallResult } from "./types";

export interface Alert {
  id: string;
  ts: number;
  agentId: string;
  message: string;
  autoContained: boolean;
}

export interface GatewayOptions {
  /** When true, an anomaly alert suspends the agent on the spot. */
  autoContain: boolean;
}

export class AgentGateway {
  private servers = new Map<string, McpServer>();
  private highRiskCalls = new Map<string, number[]>();
  readonly alerts: Alert[] = [];
  options: GatewayOptions = { autoContain: false };
  /** Set by the app so the gateway can pull the kill switch on an alert. */
  onContain?: (agentId: string, reason: string) => Promise<void>;

  private constructor(
    private keys: KeyPair,
    private clock: Clock,
    private idpKey: KeyLike,
    private registry: AgentRegistry,
    private revocation: RevocationService,
    private switches: KillSwitchBoard,
    private audit: AuditLog,
    private tools: Tool[],
  ) {}

  static async create(
    clock: Clock,
    idpKey: KeyLike,
    registry: AgentRegistry,
    revocation: RevocationService,
    switches: KillSwitchBoard,
    audit: AuditLog,
    tools: Tool[],
  ) {
    return new AgentGateway(await newKeyPair("gateway-key-1"), clock, idpKey, registry, revocation, switches, audit, tools);
  }

  get publicKey(): KeyLike {
    return this.keys.publicKey;
  }

  attach(server: McpServer) {
    this.servers.set(server.name, server);
  }

  /** The virtual MCP server: one catalog of every tool behind the gateway. */
  catalog(): Tool[] {
    return this.tools.slice();
  }

  async callTool(req: {
    agentId: string;
    idJag: string;
    toolId: string;
    args?: Record<string, string | number | undefined>;
  }): Promise<ToolCallResult> {
    const tool = this.tools.find((t) => t.id === req.toolId);
    const chain: AccessChain = { agent: req.agentId, tool: req.toolId, mcpServer: tool?.server };
    let parentJti: string | undefined;

    const deny = async (reason: string): Promise<ToolCallResult> => {
      const e = await this.audit.append({ type: "tool_call", decision: "deny", chain, reason, parentJti });
      if (tool?.risk === "high") await this.watch(req.agentId, tool);
      return { decision: "deny", reason, auditSeq: e.seq };
    };

    if (!tool) return deny(`unknown tool ${req.toolId}`);

    // 1. The ID-JAG must be ours, for us, fresh, and not revoked.
    let claims: Record<string, unknown>;
    try {
      const { payload } = await jwtVerify(req.idJag, this.idpKey, {
        issuer: IDP_ISSUER,
        audience: GATEWAY_AUDIENCE,
        typ: ID_JAG_TYP,
        currentDate: new Date(this.clock.now()),
      });
      claims = payload as Record<string, unknown>;
    } catch (e) {
      return deny(`ID-JAG rejected: ${(e as Error).message}`);
    }
    chain.user = String(claims.sub);
    parentJti = String(claims.jti);
    const dead = this.revocation.check(claims as never);
    if (dead) return deny(`ID-JAG rejected: ${dead}`);

    // 2. The token was issued to this agent, and only this agent may use it.
    if (claims.client_id !== req.agentId) return deny("token was issued to a different agent (possible token theft)");
    const agent = this.registry.get(req.agentId);
    if (!agent) return deny("agent is not in the directory");
    if (agent.status !== "active") return deny(`agent is ${agent.status}`);

    // 3. Kill switches.
    const blocked = this.switches.isBlocked(agent.id, tool.id);
    if (blocked) return deny(`kill switch: ${blocked}`);

    // 4. Least privilege: tool must be on the agent's list, and the user must have delegated the scope.
    if (!agent.allowedTools.includes(tool.id)) return deny(`${agent.name} is not allowed to use ${tool.id}`);
    const scopes = String(claims.scope ?? "").split(" ");
    if (!scopes.includes(tool.requiredScope)) {
      return deny(`user did not delegate ${tool.requiredScope} to this agent`);
    }

    // 5. Mint a short-lived token for exactly this one tool.
    const server = this.servers.get(tool.server);
    if (!server) return deny(`no MCP server ${tool.server} behind the gateway`);
    const jti = newId("tok");
    const nowS = Math.floor(this.clock.now() / 1000);
    const accessToken = await new SignJWT({
      scope: tool.requiredScope,
      tool: tool.id,
      act: { sub: agent.id },
      client_id: agent.id,
      parent_jti: parentJti,
      ...this.revocation.stamp(agent.id),
    })
      .setProtectedHeader({ alg: ALG, kid: "gateway-key-1", typ: "at+jwt" })
      .setIssuer(GATEWAY_ISSUER)
      .setSubject(chain.user)
      .setAudience(server.audience)
      .setIssuedAt(nowS)
      .setExpirationTime(nowS + ACCESS_TOKEN_TTL_S)
      .setJti(jti)
      .sign(this.keys.privateKey);

    // 6. Call the MCP server. It checks the token again.
    try {
      const { resource, output } = await server.call(accessToken, tool.id, req.args ?? {});
      chain.resource = resource;
      const e = await this.audit.append({
        type: "tool_call",
        decision: "allow",
        chain,
        reason: `${tool.risk}-risk call allowed`,
        tokenJti: jti,
        parentJti,
      });
      if (tool.risk === "high") await this.watch(agent.id, tool);
      return { decision: "allow", reason: "allowed", output, accessToken, accessTokenJti: jti, auditSeq: e.seq };
    } catch (e) {
      if (e instanceof DeniedError) return deny(e.reason);
      throw e;
    }
  }

  /**
   * Simple anomaly rule: too many high-risk calls (allowed or denied) in a short window.
   * Real systems would add baselines, intent checks and prompt-injection signals.
   */
  private async watch(agentId: string, tool: Tool) {
    const now = this.clock.now();
    const recent = (this.highRiskCalls.get(agentId) ?? []).filter((t) => now - t < HIGH_RISK_WINDOW_MS);
    recent.push(now);
    this.highRiskCalls.set(agentId, recent);
    if (recent.length !== HIGH_RISK_BURST_LIMIT) return;

    const message = `${recent.length} high-risk calls in ${HIGH_RISK_WINDOW_MS / 1000}s (last: ${tool.id})`;
    const contain = this.options.autoContain && !!this.onContain && this.registry.get(agentId)?.status === "active";
    this.alerts.unshift({ id: newId("alr"), ts: now, agentId, message, autoContained: contain });
    await this.audit.append({ type: "alert", decision: "info", chain: { agent: agentId, tool: tool.id }, reason: message });
    if (contain) await this.onContain!(agentId, `auto-contained after alert: ${message}`);
  }
}

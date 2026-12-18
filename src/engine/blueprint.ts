/**
 * One object that wires the whole demo together.
 *
 *   const bp = await Blueprint.create();
 *   bp.scan();                                   // Q1 Where are my agents?
 *   await bp.registerFinding(fp, "u_dana");      // Q1 -> give a shadow agent its own identity
 *   await bp.act(agentId, "u_alice", "crm.read_contacts"); // Q2 + Q3 delegated, gated, logged
 *   await bp.response.killAgent(agentId, "why"); // Q4 How do I respond?
 */
import { AuditLog } from "./audit";
import { DiscoveryService, staticScanner } from "./discovery";
import { AgentGateway } from "./gateway";
import { IdentityProvider } from "./idp";
import { McpServer } from "./mcp";
import { AgentRegistry, type RegisterInput } from "./registry";
import { KillSwitchBoard, ResponseService } from "./response";
import { RevocationService } from "./revocation";
import { AgentRuntime, type ActResult } from "./runtime";
import { PREREGISTERED, sightings, TOOLS, USERS } from "./seed";
import { systemClock, type AgentClass, type AgentRecord, type Clock, type Finding, type Tool, type User } from "./types";

export class Blueprint {
  readonly runtimes = new Map<string, AgentRuntime>();

  private constructor(
    readonly clock: Clock,
    readonly users: User[],
    readonly tools: Tool[],
    readonly audit: AuditLog,
    readonly revocation: RevocationService,
    readonly registry: AgentRegistry,
    readonly discovery: DiscoveryService,
    readonly idp: IdentityProvider,
    readonly gateway: AgentGateway,
    readonly response: ResponseService,
    readonly servers: McpServer[],
  ) {}

  static async create(opts: { clock?: Clock } = {}): Promise<Blueprint> {
    const clock = opts.clock ?? systemClock;
    const audit = new AuditLog(clock);
    const revocation = new RevocationService();
    const registry = new AgentRegistry(clock, new Set(USERS.map((u) => u.id)));
    const all = sightings(clock.now());
    const discovery = new DiscoveryService(
      [staticScanner("endpoint", all), staticScanner("browser-oauth", all), staticScanner("cloud", all)],
      registry,
    );
    const idp = await IdentityProvider.create(clock, USERS, registry, revocation, audit);
    const switches = new KillSwitchBoard();
    const response = new ResponseService(registry, revocation, switches, audit);
    const gateway = await AgentGateway.create(clock, idp.publicKey, registry, revocation, switches, audit, TOOLS);
    gateway.onContain = (agentId, reason) => response.killAgent(agentId, reason);

    const servers = [...new Set(TOOLS.map((t) => t.server))].map(
      (name) => new McpServer(name, TOOLS.filter((t) => t.server === name), gateway.publicKey, revocation, clock),
    );
    servers.forEach((s) => gateway.attach(s));

    const bp = new Blueprint(clock, USERS, TOOLS, audit, revocation, registry, discovery, idp, gateway, response, servers);
    for (const a of PREREGISTERED) await bp.register(a);
    return bp;
  }

  /** Register an agent and start a runtime that holds its private key. */
  async register(input: RegisterInput): Promise<AgentRecord> {
    const { record, credential } = await this.registry.register(input);
    this.runtimes.set(record.id, new AgentRuntime(credential, this.idp, this.gateway, this.tools, this.clock));
    await this.audit.append({
      type: "register",
      decision: "info",
      chain: { user: record.ownerId, agent: record.id },
      reason: `registered "${record.name}" (${record.class}) with tools [${record.allowedTools.join(", ")}]`,
    });
    return record;
  }

  /** Q1: run every scanner. */
  async scan(): Promise<Finding[]> {
    const findings = this.discovery.scan();
    const shadow = findings.filter((f) => f.status === "shadow").length;
    await this.audit.append({
      type: "discovery",
      decision: "info",
      chain: {},
      reason: `scan found ${findings.length} agents: ${findings.length - shadow} registered, ${shadow} shadow`,
    });
    return findings;
  }

  /**
   * Least-privilege suggestion for a shadow agent: keep only the low and
   * medium risk tools that match scopes it already had. High-risk tools must
   * be added on purpose by a human.
   */
  suggestAccess(f: Finding): { allowedTools: string[]; maxScopes: string[]; droppedScopes: string[] } {
    const allowed = this.tools.filter((t) => f.observedScopes.includes(t.requiredScope) && t.risk !== "high");
    const maxScopes = [...new Set(allowed.map((t) => t.requiredScope))];
    return {
      allowedTools: allowed.map((t) => t.id),
      maxScopes,
      droppedScopes: f.observedScopes.filter((s) => !maxScopes.includes(s)),
    };
  }

  /** Q1 -> Q2: bring a shadow agent under management with its own identity and a human owner. */
  async registerFinding(fingerprint: string, ownerId: string, overrides: { class?: AgentClass; allowedTools?: string[]; maxScopes?: string[] } = {}) {
    const f = this.discovery.scan().find((x) => x.fingerprint === fingerprint);
    if (!f) throw new Error(`no finding ${fingerprint}`);
    if (f.status === "registered") throw new Error(`${f.name} is already registered`);
    const s = this.suggestAccess(f);
    const allowedTools = overrides.allowedTools ?? s.allowedTools;
    if (allowedTools.length === 0) {
      throw new Error(`${f.name} only had high-risk scopes. Pick its tools by hand, or decommission it.`);
    }
    return this.register({
      name: f.name,
      class: overrides.class ?? "on-behalf-of",
      ownerId,
      description: `Onboarded from ${f.source} discovery (${f.location}). Old ${f.credentialType} should be revoked at the source.`,
      allowedTools,
      maxScopes: overrides.maxScopes ?? s.maxScopes,
      fingerprint: f.fingerprint,
      source: f.source,
    });
  }

  runtime(agentId: string): AgentRuntime {
    const r = this.runtimes.get(agentId);
    if (!r) throw new Error(`no runtime for ${agentId}`);
    return r;
  }

  agentByName(name: string): AgentRecord {
    const a = this.registry.list().find((x) => x.name === name);
    if (!a) throw new Error(`no agent named ${name}`);
    return a;
  }

  /** Q2 + Q3: one delegated, gated, logged tool call. */
  act(agentId: string, userId: string, toolId: string, args: Record<string, string | number | undefined> = {}, opts?: { scopes?: string[]; reuseIdJag?: string }): Promise<ActResult> {
    return this.runtime(agentId).act(userId, toolId, args, opts);
  }
}

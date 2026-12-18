/**
 * Shared types for the demo.
 *
 * The demo has four parts, one per Blueprint question:
 *   Q1 Where are my agents?    -> discovery.ts + registry.ts
 *   Q2 What can they do?       -> idp.ts (delegated identity, ID-JAG style token exchange)
 *   Q3 What are they doing?    -> gateway.ts + mcp.ts + audit.ts
 *   Q4 How do I respond?       -> response.ts + revocation.ts
 */

/** A clock we can control, so tests and the notebook are repeatable. */
export interface Clock {
  /** Current time in milliseconds. */
  now(): number;
}

export const systemClock: Clock = { now: () => Date.now() };

/** A clock you move by hand. Handy for showing token expiry. */
export class ManualClock implements Clock {
  constructor(private t: number = Date.UTC(2026, 11, 18, 9, 0, 0)) {}
  now() {
    return this.t;
  }
  advance(ms: number) {
    this.t += ms;
  }
}

// ---------------------------------------------------------------------------
// People and tools
// ---------------------------------------------------------------------------

/** A human employee. Entitlements are the scopes this person is allowed to delegate. */
export interface User {
  id: string;
  name: string;
  email: string;
  title: string;
  entitlements: string[];
}

/** One tool exposed by an MCP server, for example "crm.read_contacts". */
export interface Tool {
  id: string;
  server: string;
  name: string;
  description: string;
  /** The one scope a token must carry to call this tool. */
  requiredScope: string;
  risk: "low" | "medium" | "high";
}

// ---------------------------------------------------------------------------
// Q1: discovery and registry
// ---------------------------------------------------------------------------

export type DiscoverySource = "endpoint" | "browser-oauth" | "cloud";

export type CredentialType =
  | "user-oauth-grant"
  | "static-api-key"
  | "shared-service-account"
  | "registered-agent-key";

/** Something a scanner saw that looks like an AI agent. */
export interface Sighting {
  fingerprint: string;
  name: string;
  source: DiscoverySource;
  /** Where we saw it: a laptop path, an OAuth client id, a cloud resource ARN. */
  location: string;
  vendor: string;
  /** Who the scanner thinks is behind it. May be unknown. */
  observedOwnerEmail?: string;
  /** Scopes or permissions the agent holds today, in our scope vocabulary. */
  observedScopes: string[];
  credentialType: CredentialType;
  /** How many people granted this agent access (browser OAuth). */
  grantCount?: number;
  lastSeen: number;
}

export interface Finding extends Sighting {
  status: "registered" | "shadow";
  agentId?: string;
  risk: number;
  riskLevel: "low" | "medium" | "high" | "critical";
  riskReasons: string[];
}

export type AgentClass = "autonomous" | "on-behalf-of" | "orchestrator" | "sub-agent";

export type AgentStatus = "active" | "suspended" | "decommissioned";

/** An entry in the Agent Directory. Every agent gets its own identity. */
export interface AgentRecord {
  id: string;
  name: string;
  class: AgentClass;
  /** Human who is accountable for this agent. Required. */
  ownerId: string;
  description: string;
  /** Tools this agent may ever call, no matter who it acts for. */
  allowedTools: string[];
  /** Ceiling on scopes. A user can delegate less, never more. */
  maxScopes: string[];
  status: AgentStatus;
  /** Public key (JWK) the agent uses to prove who it is. */
  publicJwk: JsonWebKeyLike;
  createdAt: number;
  fingerprint?: string;
  source?: DiscoverySource | "manual";
}

/** jose's JWK type, kept loose so this file has no dependency. */
export type JsonWebKeyLike = Record<string, unknown>;

// ---------------------------------------------------------------------------
// Q3: audit
// ---------------------------------------------------------------------------

export type AuditType =
  | "discovery"
  | "register"
  | "token_exchange"
  | "tool_call"
  | "kill_switch"
  | "revoke"
  | "restore"
  | "alert";

/** The unbroken chain: who asked, which agent did it, through which MCP server, to what. */
export interface AccessChain {
  user?: string;
  agent?: string;
  mcpServer?: string;
  tool?: string;
  resource?: string;
}

export interface AuditEvent {
  seq: number;
  ts: number;
  type: AuditType;
  decision: "allow" | "deny" | "info";
  chain: AccessChain;
  reason: string;
  tokenJti?: string;
  parentJti?: string;
  prevHash: string;
  hash: string;
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

export interface ToolCallResult {
  decision: "allow" | "deny";
  reason: string;
  /** What the MCP server returned, when allowed. */
  output?: unknown;
  accessToken?: string;
  accessTokenJti?: string;
  auditSeq: number;
}

export class DeniedError extends Error {
  constructor(public reason: string) {
    super(reason);
    this.name = "DeniedError";
  }
}

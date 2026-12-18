/**
 * Q1 + Q2: the Agent Directory.
 *
 * Every agent is a first-class identity with:
 *   - its own id and its own signing key (no shared service accounts)
 *   - a named human owner (someone is accountable)
 *   - a ceiling on tools and scopes (least privilege)
 *   - a lifecycle status (active, suspended, decommissioned)
 */
import { newId, newKeyPair } from "./crypto";
import type { KeyLike } from "jose";
import type { AgentClass, AgentRecord, Clock, DiscoverySource } from "./types";

export interface RegisterInput {
  name: string;
  class: AgentClass;
  ownerId: string;
  description: string;
  allowedTools: string[];
  maxScopes: string[];
  fingerprint?: string;
  source?: DiscoverySource | "manual";
}

/** What the agent itself keeps: its id and private key. The registry never stores the private key. */
export interface AgentCredential {
  agentId: string;
  privateKey: KeyLike;
}

export class AgentRegistry {
  private agents = new Map<string, AgentRecord>();

  constructor(private clock: Clock, private knownUserIds: Set<string>) {}

  async register(input: RegisterInput): Promise<{ record: AgentRecord; credential: AgentCredential }> {
    if (!this.knownUserIds.has(input.ownerId)) {
      throw new Error(`Owner ${input.ownerId} is not a known user. Every agent needs a real human owner.`);
    }
    if (input.allowedTools.length === 0) {
      throw new Error("An agent with no allowed tools has no reason to exist. Pick at least one.");
    }
    const id = newId("agt");
    const keys = await newKeyPair(id);
    const record: AgentRecord = {
      id,
      name: input.name,
      class: input.class,
      ownerId: input.ownerId,
      description: input.description,
      allowedTools: [...input.allowedTools],
      maxScopes: [...input.maxScopes],
      status: "active",
      publicJwk: keys.publicJwk,
      createdAt: this.clock.now(),
      fingerprint: input.fingerprint,
      source: input.source ?? "manual",
    };
    this.agents.set(id, record);
    return { record, credential: { agentId: id, privateKey: keys.privateKey } };
  }

  get(id: string): AgentRecord | undefined {
    return this.agents.get(id);
  }

  require(id: string): AgentRecord {
    const a = this.agents.get(id);
    if (!a) throw new Error(`Unknown agent ${id}`);
    return a;
  }

  byFingerprint(fp: string): AgentRecord | undefined {
    for (const a of this.agents.values()) if (a.fingerprint === fp) return a;
    return undefined;
  }

  list(): AgentRecord[] {
    return [...this.agents.values()];
  }

  setStatus(id: string, status: AgentRecord["status"]) {
    this.require(id).status = status;
  }
}

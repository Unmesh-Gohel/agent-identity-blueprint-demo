/**
 * Q3: What are they doing?
 *
 * An append-only, hash-chained audit log. Every event stores the hash of the
 * event before it. If anyone edits or deletes an old event, every hash after
 * it stops matching, and verify() points at the first broken link.
 *
 * Each event carries the full access chain: user -> agent -> MCP server -> tool -> resource.
 */
import { sha256Hex } from "./crypto";
import type { AccessChain, AuditEvent, AuditType, Clock } from "./types";

export const GENESIS_HASH = "0".repeat(64);

export interface AuditInput {
  type: AuditType;
  decision: AuditEvent["decision"];
  chain?: AccessChain;
  reason: string;
  tokenJti?: string;
  parentJti?: string;
}

/** The fields that go into the hash, in a fixed order. */
function canonical(e: Omit<AuditEvent, "hash">): string {
  return JSON.stringify([
    e.seq,
    e.ts,
    e.type,
    e.decision,
    e.chain.user ?? null,
    e.chain.agent ?? null,
    e.chain.mcpServer ?? null,
    e.chain.tool ?? null,
    e.chain.resource ?? null,
    e.reason,
    e.tokenJti ?? null,
    e.parentJti ?? null,
    e.prevHash,
  ]);
}

export class AuditLog {
  private events: AuditEvent[] = [];
  /** Writes are queued so hashes always chain in order, even with async callers. */
  private tail: Promise<unknown> = Promise.resolve();

  constructor(private clock: Clock) {}

  append(input: AuditInput): Promise<AuditEvent> {
    const run = async () => {
      const prev = this.events[this.events.length - 1];
      const draft: Omit<AuditEvent, "hash"> = {
        seq: this.events.length + 1,
        ts: this.clock.now(),
        type: input.type,
        decision: input.decision,
        chain: { ...(input.chain ?? {}) },
        reason: input.reason,
        tokenJti: input.tokenJti,
        parentJti: input.parentJti,
        prevHash: prev ? prev.hash : GENESIS_HASH,
      };
      const event: AuditEvent = { ...draft, hash: await sha256Hex(canonical(draft)) };
      this.events.push(event);
      return event;
    };
    const p = this.tail.then(run);
    this.tail = p.catch(() => undefined);
    return p;
  }

  all(): AuditEvent[] {
    return this.events.slice();
  }

  /** Every event for one agent, oldest first. */
  forAgent(agentId: string): AuditEvent[] {
    return this.events.filter((e) => e.chain.agent === agentId);
  }

  /**
   * Walk the chain and recompute each hash.
   * Returns ok, or the sequence number of the first event that does not match.
   */
  async verify(): Promise<{ ok: true; count: number } | { ok: false; brokenAt: number; why: string }> {
    let prevHash = GENESIS_HASH;
    for (const e of this.events) {
      if (e.prevHash !== prevHash) {
        return { ok: false, brokenAt: e.seq, why: "prevHash does not match the event before it" };
      }
      const { hash, ...rest } = e;
      const expected = await sha256Hex(canonical(rest));
      if (expected !== hash) {
        return { ok: false, brokenAt: e.seq, why: "event content was changed after it was written" };
      }
      prevHash = hash;
    }
    return { ok: true, count: this.events.length };
  }

  /** Demo only: quietly edit an old event, the way an attacker covering tracks would. */
  tamper(seq: number, newReason: string) {
    const e = this.events.find((x) => x.seq === seq);
    if (e) e.reason = newReason;
  }
}

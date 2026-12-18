/**
 * Q4: How do I respond? (the token side)
 *
 * Every token we mint carries two "generation" numbers:
 *   gen  = the global generation when it was minted
 *   agen = that agent's generation when it was minted
 *
 * Revoking is just bumping a number. Any token minted under an older number is
 * dead everywhere at once: at the IdP, at the gateway, and at every MCP server.
 * No need to track every token we ever handed out.
 *
 * We also keep a small deny list of single token ids (jti) for surgical revokes.
 */
export interface RevocationClaims {
  jti?: string;
  gen?: number;
  agen?: number;
  act?: { sub?: string };
  client_id?: string;
}

export class RevocationService {
  private globalGen = 1;
  private agentGen = new Map<string, number>();
  private deniedJtis = new Set<string>();

  currentGlobal() {
    return this.globalGen;
  }

  currentForAgent(agentId: string) {
    return this.agentGen.get(agentId) ?? 1;
  }

  /** Stamp these onto every new token. */
  stamp(agentId: string) {
    return { gen: this.globalGen, agen: this.currentForAgent(agentId) };
  }

  /** Kill every token in the company. */
  revokeAll() {
    this.globalGen += 1;
  }

  /** Kill every token one agent holds (Universal Logout for that agent). */
  revokeAgent(agentId: string) {
    this.agentGen.set(agentId, this.currentForAgent(agentId) + 1);
  }

  /** Kill one token. */
  revokeToken(jti: string) {
    this.deniedJtis.add(jti);
  }

  /** Returns a reason string if the token is dead, or null if it is still good. */
  check(claims: RevocationClaims): string | null {
    if (claims.jti && this.deniedJtis.has(claims.jti)) return "token id is on the revoke list";
    if ((claims.gen ?? 0) < this.globalGen) return "token was minted before a global revoke";
    const agentId = claims.act?.sub ?? claims.client_id;
    if (agentId && (claims.agen ?? 0) < this.currentForAgent(agentId)) {
      return "token was minted before this agent's tokens were revoked";
    }
    return null;
  }
}

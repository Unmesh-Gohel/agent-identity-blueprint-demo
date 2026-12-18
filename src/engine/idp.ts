/**
 * Q2: What can they do?
 *
 * The Identity Provider. This is where delegation happens.
 *
 * The old, bad ways:
 *   - Impersonation: the agent holds the user's own token. Logs say "Alice did it",
 *     even when the agent did it, and the agent can do everything Alice can.
 *   - Service account: one shared, over-privileged key. Logs say "svc-bot did it",
 *     and nobody knows for which user.
 *
 * The Blueprint way (modeled on OAuth Token Exchange and the IETF Identity
 * Assertion JWT Authorization Grant, "ID-JAG", used by Cross App Access):
 *   1. The user signs in and approves the agent. The agent gets an ID token
 *      whose audience is the agent itself.
 *   2. The agent proves who it is with its own key (a signed client assertion)
 *      and trades that ID token for an ID-JAG aimed at the gateway.
 *   3. The ID-JAG says BOTH who the user is (sub) and which agent is acting (act).
 *      Its scopes are the overlap of: what was asked, what the user has, and
 *      the agent's ceiling. Never more than any of the three.
 */
import { decodeJwt, importJWK, jwtVerify, SignJWT, type KeyLike } from "jose";
import { ALG, newId, newKeyPair, type KeyPair } from "./crypto";
import type { AuditLog } from "./audit";
import type { AgentRegistry } from "./registry";
import type { RevocationService } from "./revocation";
import { DeniedError, type Clock, type User } from "./types";

export const IDP_ISSUER = "https://idp.acme.example";
export const GATEWAY_AUDIENCE = "https://agent-gateway.acme.example";

export const TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
export const ID_JAG_TYPE = "urn:ietf:params:oauth:token-type:id-jag";
export const ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token";
export const ID_JAG_TYP = "oauth-id-jag+jwt";

export const ID_TOKEN_TTL_S = 600;
export const ID_JAG_TTL_S = 300;

export interface TokenExchangeRequest {
  grant_type: typeof TOKEN_EXCHANGE;
  requested_token_type: typeof ID_JAG_TYPE;
  audience: string;
  scope: string;
  subject_token: string;
  subject_token_type: typeof ID_TOKEN_TYPE;
  client_assertion: string;
}

export interface TokenExchangeResponse {
  issued_token_type: typeof ID_JAG_TYPE;
  access_token: string;
  token_type: "N_A";
  scope: string;
  expires_in: number;
}

export class IdentityProvider {
  private constructor(
    private keys: KeyPair,
    private clock: Clock,
    private users: Map<string, User>,
    private registry: AgentRegistry,
    private revocation: RevocationService,
    private audit: AuditLog,
  ) {}

  static async create(clock: Clock, users: User[], registry: AgentRegistry, revocation: RevocationService, audit: AuditLog) {
    return new IdentityProvider(await newKeyPair("idp-key-1"), clock, new Map(users.map((u) => [u.id, u])), registry, revocation, audit);
  }

  /** Public key so the gateway can check what we sign. */
  get publicKey(): KeyLike {
    return this.keys.publicKey;
  }

  user(id: string): User | undefined {
    return this.users.get(id);
  }

  private nowS() {
    return Math.floor(this.clock.now() / 1000);
  }

  /**
   * Step 1. The user signs in and approves the agent acting for them.
   * In real life this is an OIDC login. The ID token's audience is the agent.
   */
  async signInAndApprove(userId: string, agentId: string): Promise<string> {
    const user = this.users.get(userId);
    if (!user) throw new DeniedError(`unknown user ${userId}`);
    const agent = this.registry.get(agentId);
    if (!agent) throw new DeniedError(`unknown agent ${agentId}`);
    return new SignJWT({ email: user.email, name: user.name })
      .setProtectedHeader({ alg: ALG, kid: "idp-key-1", typ: "JWT" })
      .setIssuer(IDP_ISSUER)
      .setSubject(userId)
      .setAudience(agentId)
      .setIssuedAt(this.nowS())
      .setExpirationTime(this.nowS() + ID_TOKEN_TTL_S)
      .setJti(newId("idt"))
      .sign(this.keys.privateKey);
  }

  /**
   * Step 2. Token exchange: ID token + agent's proof of identity -> ID-JAG.
   * Returns the response, or throws DeniedError with a plain reason.
   */
  async exchange(req: TokenExchangeRequest): Promise<TokenExchangeResponse> {
    const now = new Date(this.clock.now());
    const deny = async (reason: string, chain: { user?: string; agent?: string } = {}): Promise<never> => {
      await this.audit.append({ type: "token_exchange", decision: "deny", chain, reason });
      throw new DeniedError(reason);
    };

    if (req.grant_type !== TOKEN_EXCHANGE || req.requested_token_type !== ID_JAG_TYPE) {
      return deny("unsupported grant type or token type");
    }
    if (req.audience !== GATEWAY_AUDIENCE) return deny(`audience ${req.audience} is not a trusted resource`);

    // 2a. Who is the agent? It must sign a client assertion with its own registered key.
    let claimedAgent = "";
    try {
      claimedAgent = String(decodeJwt(req.client_assertion).iss);
    } catch {
      return deny("client assertion is not a valid JWT");
    }
    const agent = this.registry.get(claimedAgent);
    if (!agent) return deny("client assertion names an agent that is not in the directory");
    try {
      const key = await importJWK(agent.publicJwk as never, ALG);
      await jwtVerify(req.client_assertion, key, { issuer: agent.id, subject: agent.id, audience: IDP_ISSUER, currentDate: now });
    } catch (e) {
      return deny(`agent could not prove its identity: ${(e as Error).message}`, { agent: agent.id });
    }
    if (agent.status !== "active") return deny(`agent is ${agent.status}`, { agent: agent.id });

    // 2b. Who is the user, and did they approve THIS agent?
    let userId: string;
    try {
      const { payload } = await jwtVerify(req.subject_token, this.keys.publicKey, { issuer: IDP_ISSUER, audience: agent.id, currentDate: now });
      userId = String(payload.sub);
    } catch (e) {
      return deny(`user token rejected: ${(e as Error).message}`, { agent: agent.id });
    }
    const user = this.users.get(userId);
    if (!user) return deny("user no longer exists", { agent: agent.id });

    // 2c. Scopes = asked AND user has AND agent ceiling.
    const asked = req.scope.split(" ").filter(Boolean);
    const granted = asked.filter((s) => user.entitlements.includes(s) && agent.maxScopes.includes(s));
    const dropped = asked.filter((s) => !granted.includes(s));
    if (granted.length === 0) {
      return deny(`none of the requested scopes (${asked.join(", ")}) are allowed for this user and agent`, { user: userId, agent: agent.id });
    }

    const jti = newId("jag");
    const idJag = await new SignJWT({
      client_id: agent.id,
      scope: granted.join(" "),
      act: { sub: agent.id },
      email: user.email,
      ...this.revocation.stamp(agent.id),
    })
      .setProtectedHeader({ alg: ALG, kid: "idp-key-1", typ: ID_JAG_TYP })
      .setIssuer(IDP_ISSUER)
      .setSubject(userId)
      .setAudience(GATEWAY_AUDIENCE)
      .setIssuedAt(this.nowS())
      .setExpirationTime(this.nowS() + ID_JAG_TTL_S)
      .setJti(jti)
      .sign(this.keys.privateKey);

    await this.audit.append({
      type: "token_exchange",
      decision: "allow",
      chain: { user: userId, agent: agent.id },
      reason: `ID-JAG issued with scopes [${granted.join(", ")}]` + (dropped.length ? `, dropped [${dropped.join(", ")}]` : ""),
      tokenJti: jti,
    });

    return { issued_token_type: ID_JAG_TYPE, access_token: idJag, token_type: "N_A", scope: granted.join(" "), expires_in: ID_JAG_TTL_S };
  }
}

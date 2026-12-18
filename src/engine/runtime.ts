/**
 * The agent side. This is what a well-behaved agent does on every task:
 *
 *   1. Get the user's approval (an ID token addressed to this agent)
 *   2. Prove its own identity with its private key (client assertion)
 *   3. Trade both for an ID-JAG with only the scope this task needs
 *   4. Call the tool through the gateway
 *
 * Each step is recorded in a trace so the dashboard and notebook can show it.
 */
import { SignJWT } from "jose";
import { ALG, newId, peekJwt } from "./crypto";
import { GATEWAY_AUDIENCE, ID_JAG_TYPE, ID_TOKEN_TYPE, IDP_ISSUER, TOKEN_EXCHANGE, type IdentityProvider } from "./idp";
import type { AgentGateway } from "./gateway";
import type { AgentCredential } from "./registry";
import { DeniedError, type Clock, type Tool, type ToolCallResult } from "./types";

export interface TraceStep {
  label: string;
  ok: boolean;
  detail: string;
  token?: { header: Record<string, unknown>; payload: Record<string, unknown> };
}

export interface ActResult {
  agentId: string;
  userId: string;
  toolId: string;
  steps: TraceStep[];
  result?: ToolCallResult;
  /** The ID-JAG this run got, kept so the demo can try to replay it later. */
  idJag?: string;
  decision: "allow" | "deny";
  reason: string;
}

export class AgentRuntime {
  constructor(
    private cred: AgentCredential,
    private idp: IdentityProvider,
    private gateway: AgentGateway,
    private tools: Tool[],
    private clock: Clock,
  ) {}

  get agentId() {
    return this.cred.agentId;
  }

  /** Step 2: a short JWT signed with the agent's own private key. */
  async clientAssertion(): Promise<string> {
    const nowS = Math.floor(this.clock.now() / 1000);
    return new SignJWT({})
      .setProtectedHeader({ alg: ALG, kid: this.cred.agentId })
      .setIssuer(this.cred.agentId)
      .setSubject(this.cred.agentId)
      .setAudience(IDP_ISSUER)
      .setIssuedAt(nowS)
      .setExpirationTime(nowS + 60)
      .setJti(newId("ca"))
      .sign(this.cred.privateKey);
  }

  /** Steps 1 to 3. Returns the ID-JAG or throws DeniedError. */
  async getIdJag(userId: string, scopes: string[], steps: TraceStep[]): Promise<string> {
    const idToken = await this.idp.signInAndApprove(userId, this.agentId);
    steps.push({ label: "User approves agent", ok: true, detail: `${userId} signed in; ID token audience is this agent`, token: peekJwt(idToken) });

    const assertion = await this.clientAssertion();
    steps.push({ label: "Agent proves identity", ok: true, detail: "client assertion signed with the agent's own private key", token: peekJwt(assertion) });

    const res = await this.idp.exchange({
      grant_type: TOKEN_EXCHANGE,
      requested_token_type: ID_JAG_TYPE,
      audience: GATEWAY_AUDIENCE,
      scope: scopes.join(" "),
      subject_token: idToken,
      subject_token_type: ID_TOKEN_TYPE,
      client_assertion: assertion,
    });
    steps.push({
      label: "Token exchange (ID-JAG)",
      ok: true,
      detail: `asked for [${scopes.join(", ")}], granted [${res.scope.split(" ").join(", ")}], expires in ${res.expires_in}s`,
      token: peekJwt(res.access_token),
    });
    return res.access_token;
  }

  /**
   * Do one task: call `toolId` on behalf of `userId`.
   * By default the agent asks only for the one scope the tool needs (just-in-time, least privilege).
   */
  async act(userId: string, toolId: string, args: Record<string, string | number | undefined> = {}, opts: { scopes?: string[]; reuseIdJag?: string } = {}): Promise<ActResult> {
    const steps: TraceStep[] = [];
    const tool = this.tools.find((t) => t.id === toolId);
    const base = { agentId: this.agentId, userId, toolId, steps };
    if (!tool) return { ...base, decision: "deny", reason: `unknown tool ${toolId}` };

    let idJag = opts.reuseIdJag;
    if (!idJag) {
      try {
        idJag = await this.getIdJag(userId, opts.scopes ?? [tool.requiredScope], steps);
      } catch (e) {
        if (!(e instanceof DeniedError)) throw e;
        steps.push({ label: "Token exchange (ID-JAG)", ok: false, detail: e.reason });
        return { ...base, decision: "deny", reason: `IdP said no: ${e.reason}` };
      }
    } else {
      steps.push({ label: "Reuse earlier ID-JAG", ok: true, detail: "no new token exchange", token: peekJwt(idJag) });
    }

    const result = await this.gateway.callTool({ agentId: this.agentId, idJag, toolId, args });
    steps.push({
      label: "Gateway call",
      ok: result.decision === "allow",
      detail: result.decision === "allow" ? `gateway minted a 60s token for ${toolId} only; MCP server checked it and ran the tool` : result.reason,
      token: result.accessToken ? peekJwt(result.accessToken) : undefined,
    });
    return { ...base, result, idJag, decision: result.decision, reason: result.decision === "allow" ? "allowed" : `Gateway said no: ${result.reason}` };
  }
}

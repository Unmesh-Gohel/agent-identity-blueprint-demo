/**
 * Fake MCP servers (CRM, Drive, Email, Finance).
 *
 * They are fake in what they do (no real CRM), but real in how they check
 * access. Each server checks every token itself, even though the gateway
 * already did. That is defense in depth: a token stolen from the gateway's
 * output still only works for one tool, on one server, for about a minute,
 * and dies the moment it is revoked.
 */
import { jwtVerify, type KeyLike } from "jose";
import { GATEWAY_ISSUER } from "./constants";
import type { RevocationService } from "./revocation";
import { DeniedError, type Clock, type Tool } from "./types";

type Args = Record<string, string | number | undefined>;
type Handler = (args: Args, ctx: { userId: string; agentId: string }) => { resource: string; output: unknown };

const CONTACTS: Record<string, { name: string; email: string }[]> = {
  globex: [
    { name: "Hank Scorpio", email: "hank@globex.example" },
    { name: "Mindy Simmons", email: "mindy@globex.example" },
  ],
  initech: [{ name: "Bill Lumbergh", email: "bill@initech.example" }],
};

const HANDLERS: Record<string, Handler> = {
  "crm.read_contacts": (a) => {
    const account = String(a.account ?? "globex");
    return { resource: `crm/accounts/${account}`, output: CONTACTS[account] ?? [] };
  },
  "crm.update_deal": (a) => {
    const deal = String(a.dealId ?? "D-1001");
    return { resource: `crm/deals/${deal}`, output: { dealId: deal, stage: a.stage ?? "negotiation", updated: true } };
  },
  "drive.read_file": (a) => {
    const file = String(a.fileId ?? "Q4-forecast.xlsx");
    return { resource: `drive/files/${file}`, output: { fileId: file, bytes: 48213, preview: "Revenue forecast by region..." } };
  },
  "drive.share_external": (a) => {
    const file = String(a.fileId ?? "customer-list.csv");
    return { resource: `drive/files/${file}`, output: { fileId: file, sharedWith: a.email ?? "someone@gmail.example", link: "https://drive.acme.example/s/abc" } };
  },
  "email.send": (a) => {
    const to = String(a.to ?? "hank@globex.example");
    return { resource: `email/outbox/to:${to}`, output: { to, subject: a.subject ?? "Following up", queued: true } };
  },
  "finance.approve_payment": (a) => {
    const inv = String(a.invoiceId ?? "INV-2041");
    return { resource: `finance/invoices/${inv}`, output: { invoiceId: inv, amount: a.amount ?? 1200, approved: true } };
  },
};

export class McpServer {
  readonly audience: string;

  constructor(
    readonly name: string,
    private tools: Tool[],
    private gatewayKey: KeyLike,
    private revocation: RevocationService,
    private clock: Clock,
  ) {
    this.audience = `mcp://${name}`;
  }

  listTools(): Tool[] {
    return this.tools.slice();
  }

  /** Check the token, then run the tool. Throws DeniedError if anything is off. */
  async call(accessToken: string, toolId: string, args: Args) {
    const tool = this.tools.find((t) => t.id === toolId);
    if (!tool) throw new DeniedError(`${this.name} has no tool ${toolId}`);

    let payload;
    try {
      ({ payload } = await jwtVerify(accessToken, this.gatewayKey, {
        issuer: GATEWAY_ISSUER,
        audience: this.audience,
        currentDate: new Date(this.clock.now()),
      }));
    } catch (e) {
      throw new DeniedError(`MCP server ${this.name} rejected the token: ${(e as Error).message}`);
    }
    const dead = this.revocation.check(payload as never);
    if (dead) throw new DeniedError(`MCP server ${this.name} rejected the token: ${dead}`);
    if (payload.tool !== toolId) throw new DeniedError(`token is for ${String(payload.tool)}, not ${toolId}`);
    const scopes = String(payload.scope ?? "").split(" ");
    if (!scopes.includes(tool.requiredScope)) throw new DeniedError(`token is missing scope ${tool.requiredScope}`);

    const userId = String(payload.sub);
    const agentId = String((payload.act as { sub?: string } | undefined)?.sub ?? "");
    return HANDLERS[toolId](args, { userId, agentId });
  }
}

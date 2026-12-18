import { beforeEach, describe, expect, it } from "vitest";
import { ANY_AGENT, Blueprint, ManualClock, peekJwt } from "@/engine";

let clock: ManualClock;
let bp: Blueprint;
let sales: string;
let invoice: string;

beforeEach(async () => {
  clock = new ManualClock();
  bp = await Blueprint.create({ clock });
  sales = bp.agentByName("Sales Assistant").id;
  invoice = bp.agentByName("Invoice Bot").id;
});

describe("Q1 Where are my agents?", () => {
  it("finds agents in all three places and flags shadow ones", async () => {
    const f = await bp.scan();
    expect(f).toHaveLength(6);
    expect(new Set(f.map((x) => x.source))).toEqual(new Set(["endpoint", "browser-oauth", "cloud"]));
    expect(f.filter((x) => x.status === "registered").map((x) => x.name).sort()).toEqual(["Invoice Bot", "Sales Assistant"]);
    expect(f.filter((x) => x.status === "shadow")).toHaveLength(4);
    // sorted by risk, and every point of risk has a reason
    expect(f[0].risk).toBeGreaterThanOrEqual(f[f.length - 1].risk);
    expect(f[0].riskReasons.length).toBeGreaterThan(0);
  });

  it("registers a shadow agent with its own identity and drops high-risk access", async () => {
    const rec = await bp.registerFinding("fp_endpoint_claude_desktop_dana", "u_dana");
    expect(rec.allowedTools).toEqual(["drive.read_file"]);
    expect(rec.maxScopes).toEqual(["drive:read"]);
    expect(rec.publicJwk.kty).toBe("EC");
    const after = await bp.scan();
    expect(after.find((x) => x.fingerprint === "fp_endpoint_claude_desktop_dana")?.status).toBe("registered");
  });

  it("refuses an agent without a real owner", async () => {
    await expect(bp.registerFinding("fp_cloud_hr_screener", "u_nobody", { allowedTools: ["drive.read_file"] })).rejects.toThrow(/owner/);
  });
});

describe("Q2 What can they do?", () => {
  it("issues an ID-JAG that names both the user and the agent", async () => {
    const r = await bp.act(sales, "u_alice", "crm.read_contacts", { account: "globex" });
    expect(r.decision).toBe("allow");
    const jag = peekJwt(r.idJag!);
    expect(jag.header.typ).toBe("oauth-id-jag+jwt");
    expect(jag.payload.sub).toBe("u_alice");
    expect(jag.payload.act).toEqual({ sub: sales });
    expect(jag.payload.scope).toBe("crm:read");
  });

  it("never grants more than the user has", async () => {
    const r = await bp.act(sales, "u_bob", "crm.read_contacts");
    expect(r.decision).toBe("deny");
    expect(r.reason).toMatch(/IdP said no/);
  });

  it("never grants more than the agent's ceiling", async () => {
    const r = await bp.act(sales, "u_bob", "finance.approve_payment");
    expect(r.decision).toBe("deny");
  });

  it("drops extra scopes the agent asks for", async () => {
    const r = await bp.act(sales, "u_alice", "crm.read_contacts", {}, { scopes: ["crm:read", "drive:share"] });
    expect(r.decision).toBe("allow");
    expect(peekJwt(r.idJag!).payload.scope).toBe("crm:read");
  });
});

describe("Q3 What are they doing?", () => {
  it("mints a 60 second token for one tool and logs the full chain", async () => {
    const r = await bp.act(sales, "u_alice", "crm.update_deal", { dealId: "D-7" });
    expect(r.decision).toBe("allow");
    const at = peekJwt(r.result!.accessToken!).payload;
    expect(at.aud).toBe("mcp://crm");
    expect(at.tool).toBe("crm.update_deal");
    expect(Number(at.exp) - Number(at.iat)).toBe(60);
    const e = bp.audit.all().find((x) => x.seq === r.result!.auditSeq)!;
    expect(e.chain).toEqual({ user: "u_alice", agent: sales, mcpServer: "crm", tool: "crm.update_deal", resource: "crm/deals/D-7" });
    expect(e.parentJti).toBe(peekJwt(r.idJag!).payload.jti);
  });

  it("denies a scope the user did not delegate for this task", async () => {
    const first = await bp.act(sales, "u_alice", "crm.read_contacts");
    const r = await bp.act(sales, "u_alice", "crm.update_deal", {}, { reuseIdJag: first.idJag });
    expect(r.decision).toBe("deny");
    expect(r.reason).toMatch(/did not delegate crm:write/);
  });

  it("blocks a stolen token used by another agent", async () => {
    const first = await bp.act(sales, "u_alice", "crm.read_contacts");
    const r = await bp.act(invoice, "u_alice", "crm.read_contacts", {}, { reuseIdJag: first.idJag });
    expect(r.reason).toMatch(/different agent/);
  });

  it("rejects expired tokens", async () => {
    const first = await bp.act(sales, "u_alice", "crm.read_contacts");
    clock.advance(6 * 60_000);
    const r = await bp.act(sales, "u_alice", "crm.read_contacts", {}, { reuseIdJag: first.idJag });
    expect(r.reason).toMatch(/exp/);
  });

  it("has a tamper-evident audit log", async () => {
    await bp.act(sales, "u_alice", "crm.read_contacts");
    await bp.act(sales, "u_bob", "crm.read_contacts");
    expect((await bp.audit.verify()).ok).toBe(true);
    bp.audit.tamper(3, "nothing to see here");
    const v = await bp.audit.verify();
    expect(v).toMatchObject({ ok: false, brokenAt: 3 });
  });

  it("raises an alert on a burst of high-risk calls and can auto-contain", async () => {
    bp.gateway.options.autoContain = true;
    for (let i = 0; i < 3; i++) await bp.act(invoice, "u_bob", "finance.approve_payment", { invoiceId: `INV-${i}` });
    expect(bp.gateway.alerts).toHaveLength(1);
    expect(bp.registry.get(invoice)?.status).toBe("suspended");
    const r = await bp.act(invoice, "u_bob", "finance.approve_payment");
    expect(r.decision).toBe("deny");
  });
});

describe("Q4 How do I respond?", () => {
  it("kill switch for one agent stops new and old tokens everywhere", async () => {
    const before = await bp.act(sales, "u_alice", "crm.read_contacts");
    await bp.response.killAgent(sales, "test");
    // new token: IdP refuses
    expect((await bp.act(sales, "u_alice", "crm.read_contacts")).decision).toBe("deny");
    // old ID-JAG at the gateway: refused
    expect((await bp.act(sales, "u_alice", "crm.read_contacts", {}, { reuseIdJag: before.idJag })).decision).toBe("deny");
    // old access token straight to the MCP server, skipping the gateway: refused
    const crm = bp.servers.find((s) => s.name === "crm")!;
    await expect(crm.call(before.result!.accessToken!, "crm.read_contacts", {})).rejects.toThrow(/revoked/);
    // other agents keep working
    expect((await bp.act(invoice, "u_bob", "drive.read_file")).decision).toBe("allow");
  });

  it("restored agents need fresh tokens", async () => {
    const before = await bp.act(sales, "u_alice", "crm.read_contacts");
    await bp.response.killAgent(sales, "test");
    await bp.response.restoreAgent(sales, "fixed");
    expect((await bp.act(sales, "u_alice", "crm.read_contacts", {}, { reuseIdJag: before.idJag })).decision).toBe("deny");
    expect((await bp.act(sales, "u_alice", "crm.read_contacts")).decision).toBe("allow");
  });

  it("can block one tool for one agent or for everyone", async () => {
    await bp.response.blockTool(sales, "email.send", "phishing reports");
    expect((await bp.act(sales, "u_alice", "email.send")).reason).toMatch(/kill switch/);
    expect((await bp.act(sales, "u_alice", "crm.read_contacts")).decision).toBe("allow");
    await bp.response.blockTool(ANY_AGENT, "drive.read_file", "data leak");
    expect((await bp.act(invoice, "u_bob", "drive.read_file")).reason).toMatch(/kill switch/);
  });

  it("global revoke kills every outstanding token", async () => {
    const a = await bp.act(sales, "u_alice", "crm.read_contacts");
    const b = await bp.act(invoice, "u_bob", "drive.read_file");
    await bp.response.globalRevoke("key compromise");
    expect((await bp.act(sales, "u_alice", "crm.read_contacts", {}, { reuseIdJag: a.idJag })).decision).toBe("deny");
    expect((await bp.act(invoice, "u_bob", "drive.read_file", {}, { reuseIdJag: b.idJag })).decision).toBe("deny");
    expect((await bp.act(sales, "u_alice", "crm.read_contacts")).decision).toBe("allow");
  });
});

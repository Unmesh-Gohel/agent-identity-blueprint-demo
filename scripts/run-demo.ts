/**
 * Run the whole story in the terminal:  npm run demo
 */
import { Blueprint, ManualClock } from "../src/engine";

const line = (s = "") => console.log(s);
const head = (s: string) => line(`\n=== ${s} ===`);

const clock = new ManualClock();
const bp = await Blueprint.create({ clock });
const sales = bp.agentByName("Sales Assistant").id;
const invoice = bp.agentByName("Invoice Bot").id;

head("Q1 Where are my agents?");
for (const f of await bp.scan()) {
  line(`${f.status.padEnd(10)} ${f.riskLevel.padEnd(8)} ${String(f.risk).padStart(3)}  ${f.name}  (${f.source})`);
}
const dana = await bp.registerFinding("fp_endpoint_claude_desktop_dana", "u_dana");
line(`\nRegistered "${dana.name}" with tools [${dana.allowedTools}] (drive:share dropped)`);

head("Q2 What can they do?");
const ok = await bp.act(sales, "u_alice", "crm.read_contacts", { account: "globex" });
ok.steps.forEach((s) => line(`${s.ok ? "ok  " : "NO  "} ${s.label}: ${s.detail}`));
const over = await bp.act(sales, "u_bob", "crm.read_contacts");
line(`Sales Assistant for Bob -> ${over.decision}: ${over.reason}`);

head("Q3 What are they doing?");
const stolen = await bp.act(invoice, "u_alice", "crm.read_contacts", {}, { reuseIdJag: ok.idJag });
line(`Invoice Bot replays Sales Assistant's token -> ${stolen.decision}: ${stolen.reason}`);
bp.gateway.options.autoContain = true;
for (let i = 1; i <= 3; i++) await bp.act(invoice, "u_bob", "finance.approve_payment", { invoiceId: `INV-${i}` });
line(`Alert: ${bp.gateway.alerts[0]?.message} (auto-contained: ${bp.gateway.alerts[0]?.autoContained})`);

head("Q4 How do I respond?");
await bp.response.killAgent(sales, "suspicious email volume");
const crm = bp.servers.find((s) => s.name === "crm")!;
try {
  await crm.call(ok.result!.accessToken!, "crm.read_contacts", {});
} catch (e) {
  line(`Old access token sent straight to the CRM MCP server -> ${(e as Error).message}`);
}
await bp.response.globalRevoke("drill");
line("Global revoke done. Every token minted before now is dead.");

head("Audit log");
for (const e of bp.audit.all()) {
  const c = e.chain;
  line(`#${String(e.seq).padStart(2)} ${e.type.padEnd(14)} ${e.decision.padEnd(5)} ${[c.user, c.agent, c.mcpServer, c.tool, c.resource].filter(Boolean).join(" -> ")} | ${e.reason}`);
}
line(`\nChain check: ${JSON.stringify(await bp.audit.verify())}`);

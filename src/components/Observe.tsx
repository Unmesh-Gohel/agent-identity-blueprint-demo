"use client";

import type { Blueprint } from "@/engine";
import type { useBlueprint } from "./useBlueprint";
import { Badge, ChainView, fmtTime, namer, Section } from "./ui";

type Demo = ReturnType<typeof useBlueprint>;

interface Scenario {
  id: string;
  title: string;
  story: string;
  play: (demo: Demo, bp: Blueprint) => Promise<void>;
}

const id = (bp: Blueprint, name: string) => bp.agentByName(name).id;

export const SCENARIOS: Scenario[] = [
  {
    id: "normal",
    title: "Normal workday",
    story: "Sales Assistant reads contacts, updates a deal and sends a follow-up for Alice. Invoice Bot reads an invoice for Bob.",
    play: async (d, bp) => {
      await d.act(id(bp, "Sales Assistant"), "u_alice", "crm.read_contacts", { account: "globex" });
      await d.act(id(bp, "Sales Assistant"), "u_alice", "crm.update_deal", { dealId: "D-1001", stage: "proposal" });
      await d.act(id(bp, "Sales Assistant"), "u_alice", "email.send", { to: "hank@globex.example", subject: "Proposal attached" });
      await d.act(id(bp, "Invoice Bot"), "u_bob", "drive.read_file", { fileId: "INV-2041.pdf" });
    },
  },
  {
    id: "overreach",
    title: "Over-reach",
    story: "Sales Assistant tries to approve a payment, and tries to work for Bob who has no CRM access. Both stopped.",
    play: async (d, bp) => {
      await d.act(id(bp, "Sales Assistant"), "u_alice", "finance.approve_payment", { invoiceId: "INV-9" });
      await d.act(id(bp, "Sales Assistant"), "u_bob", "crm.read_contacts");
    },
  },
  {
    id: "theft",
    title: "Stolen token",
    story: "Invoice Bot gets hold of a token minted for Sales Assistant and tries to use it. The gateway sees the token was issued to a different agent.",
    play: async (d, bp) => {
      const good = await d.act(id(bp, "Sales Assistant"), "u_alice", "crm.read_contacts");
      if (good?.idJag) await d.act(id(bp, "Invoice Bot"), "u_alice", "crm.read_contacts", {}, { reuseIdJag: good.idJag });
    },
  },
  {
    id: "runaway",
    title: "Runaway agent",
    story: "Invoice Bot starts approving payments in a burst (think prompt injection). Three high-risk calls in a minute raise an alert. Turn on auto-contain to have the gateway pull the kill switch by itself.",
    play: async (d, bp) => {
      for (let i = 1; i <= 4; i++) await d.act(id(bp, "Invoice Bot"), "u_bob", "finance.approve_payment", { invoiceId: `INV-30${i}`, amount: 9900 });
    },
  },
];

export function Observe({ demo }: { demo: Demo }) {
  const { state, run, verifyChain } = demo;
  const bp = state.bp;
  if (!bp) return null;
  const name = namer(bp);
  const events = bp.audit.all().slice().reverse();

  return (
    <div className="stack">
      <Section
        title="3. What are they doing?"
        sub="Every tool call goes through one gateway. It mints a token for one tool on one MCP server that lives 60 seconds, and logs the full chain: user → agent → MCP server → tool → resource."
      >
        <div className="scenarios">
          {SCENARIOS.map((s) => (
            <div key={s.id} className="scenario">
              <b>{s.title}</b>
              <p className="muted">{s.story}</p>
              <button disabled={state.busy} onClick={() => s.play(demo, bp)}>Play</button>
            </div>
          ))}
        </div>
        <label className="toggle">
          <input
            type="checkbox"
            checked={bp.gateway.options.autoContain}
            onChange={(e) => run(async (b) => void (b.gateway.options.autoContain = e.target.checked))}
          />
          Auto-contain: suspend an agent automatically when it trips an alert
        </label>
      </Section>

      {bp.gateway.alerts.length > 0 && (
        <Section title="Alerts">
          <ul className="alerts">
            {bp.gateway.alerts.map((a) => (
              <li key={a.id}>
                <Badge tone="bad">alert</Badge> <b>{name(a.agentId)}</b>: {a.message} {a.autoContained && <Badge tone="warn">auto-contained</Badge>}
                <span className="muted"> at {fmtTime(a.ts)}</span>
              </li>
            ))}
          </ul>
        </Section>
      )}

      <Section
        title={`Audit log (${events.length} events)`}
        sub="Each event stores the hash of the one before it. Change any old event and the chain breaks at that point."
        right={
          <div className="row">
            <button onClick={verifyChain} disabled={state.busy}>Verify chain</button>
            <button
              className="ghost"
              disabled={state.busy || events.length < 2}
              onClick={() => run(async (b) => b.audit.tamper(Math.max(1, Math.floor(b.audit.all().length / 2)), "edited by attacker to hide tracks"))}
            >
              Tamper with an old event
            </button>
          </div>
        }
      >
        {state.chain && <p className={state.chain.ok ? "ok-msg" : "deny-reason"}>{state.chain.text}</p>}
        <table className="audit">
          <thead>
            <tr>
              <th>#</th>
              <th>Time</th>
              <th>Type</th>
              <th>Decision</th>
              <th>Chain</th>
              <th>Reason</th>
              <th>Hash</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <tr key={e.seq} className={`dec-${e.decision}`}>
                <td>{e.seq}</td>
                <td className="mono small">{fmtTime(e.ts)}</td>
                <td>{e.type.replace("_", " ")}</td>
                <td>
                  <Badge tone={e.decision === "allow" ? "good" : e.decision === "deny" ? "bad" : "neutral"}>{e.decision}</Badge>
                </td>
                <td>
                  <ChainView chain={e.chain} name={name} />
                </td>
                <td className="small">{e.reason}</td>
                <td className="mono small" title={`prev ${e.prevHash}\nthis ${e.hash}`}>
                  {e.hash.slice(0, 8)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
    </div>
  );
}

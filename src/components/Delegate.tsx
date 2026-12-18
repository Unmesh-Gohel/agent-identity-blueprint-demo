"use client";

import { useEffect, useState } from "react";
import { SCOPES } from "@/engine";
import type { useBlueprint } from "./useBlueprint";
import { Badge, namer, Section, TokenView } from "./ui";

type Demo = ReturnType<typeof useBlueprint>;

export function Delegate({ demo }: { demo: Demo }) {
  const { state, act } = demo;
  const bp = state.bp;
  const agents = bp?.registry.list() ?? [];
  const [agentId, setAgentId] = useState("");
  const [userId, setUserId] = useState("u_alice");
  const [toolId, setToolId] = useState("crm.read_contacts");
  const [extra, setExtra] = useState<string[]>([]);

  useEffect(() => {
    if (!agentId && agents[0]) setAgentId(agents[0].id);
  }, [agentId, agents]);

  if (!bp) return null;
  const name = namer(bp);
  const agent = bp.registry.get(agentId);
  const user = bp.idp.user(userId);
  const tool = bp.tools.find((t) => t.id === toolId);
  const asked = [...new Set([tool?.requiredScope ?? "", ...extra].filter(Boolean))];
  const granted = asked.filter((s) => user?.entitlements.includes(s) && agent?.maxScopes.includes(s));
  const run = state.lastRun;

  return (
    <div className="stack">
      <Section
        title="2. What can they do?"
        sub="Agents act for a user with delegated access. Not by holding the user's password or token (impersonation), and not with a shared service account. The token names both: sub = the user, act = the agent."
      >
        <div className="compare">
          <div>
            <h4>Impersonation</h4>
            <p>Agent holds the user's own token. Logs say “Alice did it”. Agent can do anything Alice can.</p>
            <Badge tone="bad">no</Badge>
          </div>
          <div>
            <h4>Shared service account</h4>
            <p>One powerful key for every task. Logs say “svc-bot did it”. Nobody knows for whom.</p>
            <Badge tone="bad">no</Badge>
          </div>
          <div>
            <h4>Delegated agent identity</h4>
            <p>Agent signs in as itself, user approves, scopes are the overlap of user, agent and task. Logs say “Sales Assistant did it for Alice”.</p>
            <Badge tone="good">yes</Badge>
          </div>
        </div>
      </Section>

      <Section title="Try it" sub="Pick an agent, a user and a tool. Watch every step, with real signed tokens.">
        <div className="form">
          <label>
            Agent
            <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} {a.status !== "active" ? `(${a.status})` : ""}
                </option>
              ))}
            </select>
          </label>
          <label>
            Acting for
            <select value={userId} onChange={(e) => setUserId(e.target.value)}>
              {bp.users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.name}, {u.title}
                </option>
              ))}
            </select>
          </label>
          <label>
            Tool
            <select value={toolId} onChange={(e) => setToolId(e.target.value)}>
              {bp.tools.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.id} ({t.risk} risk)
                </option>
              ))}
            </select>
          </label>
          <label>
            Greedy agent: also ask for
            <select multiple value={extra} onChange={(e) => setExtra([...e.target.selectedOptions].map((o) => o.value))} size={3}>
              {Object.entries(SCOPES).map(([s, label]) => (
                <option key={s} value={s} title={label}>{s}</option>
              ))}
            </select>
          </label>
          <button className="primary" disabled={state.busy || !agent} onClick={() => act(agentId, userId, toolId, {}, { scopes: asked })}>
            Run tool call
          </button>
        </div>

        <div className="scope-math">
          <div><span className="muted">Agent asks for</span> {asked.map((s) => <span key={s} className="tag">{s}</span>)}</div>
          <div><span className="muted">{user?.name} has</span> {user?.entitlements.map((s) => <span key={s} className={`tag ${asked.includes(s) ? "" : "dim"}`}>{s}</span>)}</div>
          <div><span className="muted">{agent?.name} ceiling</span> {agent?.maxScopes.map((s) => <span key={s} className={`tag ${asked.includes(s) ? "" : "dim"}`}>{s}</span>)}</div>
          <div>
            <span className="muted">Token will get</span>{" "}
            {granted.length ? granted.map((s) => <span key={s} className="tag good">{s}</span>) : <Badge tone="bad">nothing, so the IdP says no</Badge>}
          </div>
        </div>
      </Section>

      {run && (
        <Section
          title={`Result: ${run.decision === "allow" ? "allowed" : "denied"}`}
          sub={`${name(run.agentId)} for ${name(run.userId)} calling ${run.toolId}`}
          right={<Badge tone={run.decision === "allow" ? "good" : "bad"}>{run.decision}</Badge>}
        >
          <ol className="steps">
            {run.steps.map((s, i) => (
              <li key={i} className={s.ok ? "ok" : "fail"}>
                <b>{s.label}</b>
                <div>{s.detail}</div>
                {s.token && <TokenView token={s.token} />}
              </li>
            ))}
          </ol>
          {run.result?.output !== undefined && (
            <>
              <h4>What the MCP server returned</h4>
              <pre>{JSON.stringify(run.result.output, null, 2)}</pre>
            </>
          )}
          {run.decision === "deny" && <p className="deny-reason">{run.reason}</p>}
        </Section>
      )}
    </div>
  );
}


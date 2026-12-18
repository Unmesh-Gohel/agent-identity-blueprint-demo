"use client";

import { useState } from "react";
import { ANY_AGENT, DeniedError, type ActResult } from "@/engine";
import type { useBlueprint } from "./useBlueprint";
import { Badge, namer, Section } from "./ui";

type Demo = ReturnType<typeof useBlueprint>;

export function Respond({ demo }: { demo: Demo }) {
  const { state, run, act } = demo;
  const bp = state.bp;
  const [replay, setReplay] = useState<{ label: string; ok: boolean; text: string }[]>([]);
  if (!bp) return null;
  const name = namer(bp);
  const agents = bp.registry.list();
  const blocks = bp.response.switches;
  const withTokens = state.runs.filter((r) => r.decision === "allow" && r.idJag && r.result?.accessToken);

  async function replayGateway(r: ActResult) {
    const out = await act(r.agentId, r.userId, r.toolId, {}, { reuseIdJag: r.idJag });
    if (out) setReplay((x) => [{ label: `Replay ID-JAG at gateway (${name(r.agentId)})`, ok: out.decision === "allow", text: out.reason }, ...x]);
  }

  async function replayMcp(r: ActResult) {
    await run(async (b) => {
      const tool = b.tools.find((t) => t.id === r.toolId)!;
      const server = b.servers.find((s) => s.name === tool.server)!;
      try {
        await server.call(r.result!.accessToken!, r.toolId, {});
        setReplay((x) => [{ label: `Access token straight to ${server.name} MCP (${name(r.agentId)})`, ok: true, text: "MCP server accepted it" }, ...x]);
      } catch (e) {
        const text = e instanceof DeniedError ? e.reason : String(e);
        setReplay((x) => [{ label: `Access token straight to ${server.name} MCP (${name(r.agentId)})`, ok: false, text }, ...x]);
      }
    });
  }

  return (
    <div className="stack">
      <Section
        title="4. How do I respond?"
        sub="Four levers, from narrow to wide. Each one is logged. Revoking works by bumping a generation number that every token carries, so old tokens die at the IdP, the gateway and every MCP server at the same moment."
      >
        <div className="levers">
          <div className="lever">
            <h4>Global revoke</h4>
            <p className="muted">Every token in the company dies now. Agents must get fresh ones. Current generation: <b>{bp.revocation.currentGlobal()}</b></p>
            <button className="danger" disabled={state.busy} onClick={() => run((b) => b.response.globalRevoke("pressed in dashboard"))}>
              Revoke all tokens
            </button>
          </div>
        </div>
      </Section>

      <Section title="Kill switch per agent" sub="Suspends the agent and revokes every token it holds (universal logout for that agent).">
        <table>
          <thead>
            <tr>
              <th>Agent</th>
              <th>Owner</th>
              <th>Status</th>
              <th>Token generation</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {agents.map((a) => (
              <tr key={a.id}>
                <td><b>{a.name}</b></td>
                <td>{name(a.ownerId)}</td>
                <td><Badge tone={a.status === "active" ? "good" : "bad"}>{a.status}</Badge></td>
                <td className="mono">{bp.revocation.currentForAgent(a.id)}</td>
                <td>
                  {a.status === "active" ? (
                    <button className="danger" disabled={state.busy} onClick={() => run((b) => b.response.killAgent(a.id, "pressed in dashboard"))}>
                      Kill switch
                    </button>
                  ) : (
                    <button disabled={state.busy} onClick={() => run((b) => b.response.restoreAgent(a.id, "cleared in dashboard"))}>
                      Restore
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>

      <Section title="Kill switch per tool" sub="Block one tool for one agent, or for every agent. The agent keeps working on everything else.">
        <div className="matrix-wrap">
          <table className="matrix">
            <thead>
              <tr>
                <th />
                {bp.tools.map((t) => (
                  <th key={t.id} className="small">{t.id}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {[{ id: ANY_AGENT, name: "All agents" }, ...agents].map((a) => (
                <tr key={a.id}>
                  <td><b>{a.name}</b></td>
                  {bp.tools.map((t) => {
                    const own = blocks.list().some((x) => x.agentId === a.id && x.toolId === t.id);
                    const inherited = a.id !== ANY_AGENT && blocks.list().some((x) => x.agentId === ANY_AGENT && x.toolId === t.id);
                    return (
                      <td key={t.id}>
                        <input
                          type="checkbox"
                          aria-label={`Block ${t.id} for ${a.name}`}
                          checked={own || inherited}
                          disabled={inherited || state.busy}
                          onChange={(e) =>
                            run((b) => (e.target.checked ? b.response.blockTool(a.id, t.id, "blocked in dashboard") : b.response.unblockTool(a.id, t.id)))
                          }
                        />
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted small">Ticked means blocked.</p>
      </Section>

      <Section title="Prove it: replay old tokens" sub="Pick a token from an earlier allowed call. Pull a lever above, then try to use the old token again.">
        {!withTokens.length ? (
          <p className="empty">Run a few allowed calls first (tab 2 or the Normal workday scenario in tab 3).</p>
        ) : (
          <table>
            <tbody>
              {withTokens.slice(0, 6).map((r, i) => (
                <tr key={i}>
                  <td>{name(r.agentId)} for {name(r.userId)}</td>
                  <td className="mono small">{r.toolId}</td>
                  <td className="row">
                    <button disabled={state.busy} onClick={() => replayGateway(r)}>Replay ID-JAG at gateway</button>
                    <button disabled={state.busy} onClick={() => replayMcp(r)}>Send access token straight to MCP server</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {replay.length > 0 && (
          <ul className="replays">
            {replay.map((x, i) => (
              <li key={i}>
                <Badge tone={x.ok ? "warn" : "good"}>{x.ok ? "still works" : "blocked"}</Badge> {x.label}: <span className="muted">{x.text}</span>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}

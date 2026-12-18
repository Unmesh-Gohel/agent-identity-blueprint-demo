"use client";

import { useState } from "react";
import type { Finding } from "@/engine";
import type { useBlueprint } from "./useBlueprint";
import { Badge, riskTone, Section } from "./ui";

type Demo = ReturnType<typeof useBlueprint>;

const SOURCE_LABEL: Record<string, string> = {
  endpoint: "Laptop",
  "browser-oauth": "Browser OAuth",
  cloud: "Cloud",
};

export function Discover({ demo }: { demo: Demo }) {
  const { state, scan } = demo;
  const { bp, findings } = state;
  const shadow = findings.filter((f) => f.status === "shadow");

  return (
    <div className="stack">
      <Section
        title="1. Where are my agents?"
        sub="Three scanners look on laptops (MCP config files), in the browser (OAuth consent grants) and on cloud platforms. Anything not in the Agent Directory is a shadow agent."
        right={
          <button className="primary" onClick={scan} disabled={state.busy}>
            {findings.length ? "Scan again" : "Run discovery scan"}
          </button>
        }
      >
        {!findings.length ? (
          <p className="empty">Press “Run discovery scan” to see what is out there.</p>
        ) : (
          <>
            <div className="kpis small">
              <div><b>{findings.length}</b><span>agents found</span></div>
              <div><b className="bad">{shadow.length}</b><span>shadow</span></div>
              <div><b>{findings.filter((f) => f.riskLevel === "critical").length}</b><span>critical risk</span></div>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Where</th>
                  <th>Access it holds today</th>
                  <th>Credential</th>
                  <th>Risk</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <FindingRow key={f.fingerprint} f={f} demo={demo} />
                ))}
              </tbody>
            </table>
          </>
        )}
      </Section>
      {bp && (
        <Section title="Agent Directory" sub="Every agent has its own identity, its own key, a human owner, and a ceiling on tools and scopes.">
          <div className="grid">
            {bp.registry.list().map((a) => (
              <div key={a.id} className="agent-card">
                <div className="row">
                  <b>{a.name}</b>
                  <Badge tone={a.status === "active" ? "good" : "bad"}>{a.status}</Badge>
                </div>
                <div className="muted mono">{a.id}</div>
                <div>Owner: {bp.idp.user(a.ownerId)?.name}</div>
                <div>Class: {a.class}</div>
                <div className="tags">
                  {a.allowedTools.map((t) => (
                    <span key={t} className="tag">{t}</span>
                  ))}
                </div>
                <div className="muted">Key: ES256 public key {String(a.publicJwk.x).slice(0, 10)}…</div>
              </div>
            ))}
          </div>
        </Section>
      )}
    </div>
  );
}

function FindingRow({ f, demo }: { f: Finding; demo: Demo }) {
  const { state, run, scan } = demo;
  const bp = state.bp!;
  const [owner, setOwner] = useState(bp.users.find((u) => u.email === f.observedOwnerEmail)?.id ?? "");
  const suggestion = bp.suggestAccess(f);

  async function register() {
    if (!owner) return;
    await run((b) => b.registerFinding(f.fingerprint, owner));
    await scan();
  }

  return (
    <tr>
      <td>
        <b>{f.name}</b>
        <div className="muted">{f.vendor}</div>
      </td>
      <td>
        <Badge tone="info">{SOURCE_LABEL[f.source]}</Badge>
        <div className="muted mono small">{f.location}</div>
      </td>
      <td>
        <div className="tags">
          {f.observedScopes.map((s) => (
            <span key={s} className="tag">{s}</span>
          ))}
        </div>
        {f.grantCount ? <div className="muted">{f.grantCount} people granted it</div> : null}
      </td>
      <td className="small">{f.credentialType}</td>
      <td>
        <Badge tone={riskTone(f.riskLevel)}>
          {f.riskLevel} {f.risk}
        </Badge>
        <details>
          <summary className="muted">why</summary>
          <ul className="reasons">
            {f.riskReasons.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </details>
      </td>
      <td>
        {f.status === "registered" ? (
          <Badge tone="good">registered</Badge>
        ) : (
          <div className="register">
            <Badge tone="bad">shadow</Badge>
            {suggestion.allowedTools.length ? (
              <>
                <select value={owner} onChange={(e) => setOwner(e.target.value)} aria-label="Owner">
                  <option value="">Pick an owner…</option>
                  {bp.users.map((u) => (
                    <option key={u.id} value={u.id}>{u.name}</option>
                  ))}
                </select>
                <button onClick={register} disabled={!owner || state.busy}>Register with least privilege</button>
                <div className="muted small">
                  Keeps [{suggestion.allowedTools.join(", ")}]
                  {suggestion.droppedScopes.length ? `, drops [${suggestion.droppedScopes.join(", ")}]` : ""}
                </div>
              </>
            ) : (
              <div className="muted small">Only high-risk access. Needs a human review or should be shut off at the source.</div>
            )}
          </div>
        )}
      </td>
    </tr>
  );
}

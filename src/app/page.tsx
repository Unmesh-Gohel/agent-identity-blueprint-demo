"use client";

import { useEffect, useState } from "react";
import { Delegate } from "@/components/Delegate";
import { Discover } from "@/components/Discover";
import { Observe } from "@/components/Observe";
import { Respond } from "@/components/Respond";
import { useBlueprint } from "@/components/useBlueprint";

const TABS = [
  { id: "where", q: "1", label: "Where are my agents?" },
  { id: "can", q: "2", label: "What can they do?" },
  { id: "doing", q: "3", label: "What are they doing?" },
  { id: "respond", q: "4", label: "How do I respond?" },
] as const;

type TabId = (typeof TABS)[number]["id"];

export default function Home() {
  const demo = useBlueprint();
  const { state, reset } = demo;
  const [tab, setTab] = useState<TabId>("where");
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    const on = (e: Event) => {
      setToast((e as CustomEvent<string>).detail);
      setTimeout(() => setToast(null), 5000);
    };
    window.addEventListener("demo-error", on);
    return () => window.removeEventListener("demo-error", on);
  }, []);

  const bp = state.bp;
  const events = bp?.audit.all() ?? [];
  const calls = events.filter((e) => e.type === "tool_call");
  const kpis = [
    { label: "Agents in directory", value: bp?.registry.list().length ?? 0 },
    { label: "Shadow agents found", value: state.findings.filter((f) => f.status === "shadow").length, tone: "bad" },
    { label: "Tool calls", value: calls.length },
    { label: "Denied", value: calls.filter((e) => e.decision === "deny").length + events.filter((e) => e.type === "token_exchange" && e.decision === "deny").length, tone: "warn" },
    { label: "Alerts", value: bp?.gateway.alerts.length ?? 0, tone: "bad" },
    { label: "Audit events", value: events.length },
  ];

  return (
    <main>
      <header className="top">
        <div>
          <div className="eyebrow">AI agent identity and security</div>
          <h1>Secure Agentic Enterprise: a working demo</h1>
          <p className="muted">
            Four questions from the Blueprint for the Secure Agentic Enterprise, each answered with running code. Every token below is really signed
            (ES256) and checked in your browser. Nothing leaves this tab.
          </p>
        </div>
        <button className="ghost" onClick={reset} disabled={state.busy}>
          Reset demo
        </button>
      </header>

      <div className="kpis">
        {kpis.map((k) => (
          <div key={k.label}>
            <b className={k.tone ?? ""}>{k.value}</b>
            <span>{k.label}</span>
          </div>
        ))}
      </div>

      <nav className="tabs" role="tablist">
        {TABS.map((t) => (
          <button key={t.id} role="tab" aria-selected={tab === t.id} className={tab === t.id ? "active" : ""} onClick={() => setTab(t.id)}>
            <span className="qnum">{t.q}</span> {t.label}
          </button>
        ))}
      </nav>

      {!bp ? (
        <p className="empty">Starting the identity provider, gateway and MCP servers…</p>
      ) : (
        <>
          {tab === "where" && <Discover demo={demo} />}
          {tab === "can" && <Delegate demo={demo} />}
          {tab === "doing" && <Observe demo={demo} />}
          {tab === "respond" && <Respond demo={demo} />}
        </>
      )}

      {toast && <div className="toast">{toast}</div>}

      <footer>
        <p>
          Based on the Blueprint for the Secure Agentic Enterprise as discussed by Harish Peri (Okta) with host Jon Krohn on the Super Data Science podcast,
          episode 1052. Independent portfolio project, not affiliated with Okta. {" "}
          <a href="https://github.com/Unmesh-Gohel/agent-identity-blueprint-demo">Source on GitHub</a>
        </p>
      </footer>
    </main>
  );
}

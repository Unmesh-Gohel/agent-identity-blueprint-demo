"use client";

import { useState, type ReactNode } from "react";
import type { AccessChain, Blueprint } from "@/engine";

export function Badge({ tone = "neutral", children }: { tone?: "neutral" | "good" | "bad" | "warn" | "info"; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export function riskTone(level: string) {
  return level === "critical" || level === "high" ? "bad" : level === "medium" ? "warn" : "good";
}

/** Turn ids into names for display. */
export function namer(bp: Blueprint | null) {
  return (id?: string) => {
    if (!id || !bp) return id ?? "";
    return bp.registry.get(id)?.name ?? bp.idp.user(id)?.name ?? id;
  };
}

/** user -> agent -> MCP server -> tool -> resource */
export function ChainView({ chain, name }: { chain: AccessChain; name: (id?: string) => string }) {
  const parts: [string, string | undefined][] = [
    ["user", chain.user && name(chain.user)],
    ["agent", chain.agent && name(chain.agent)],
    ["mcp", chain.mcpServer],
    ["tool", chain.tool],
    ["resource", chain.resource],
  ];
  const shown = parts.filter(([, v]) => v);
  if (!shown.length) return <span className="muted">-</span>;
  return (
    <span className="chain">
      {shown.map(([k, v], i) => (
        <span key={k} className="chain-part">
          {i > 0 && <span className="arrow">→</span>}
          <span className={`chip chip-${k}`} title={k}>
            {v}
          </span>
        </span>
      ))}
    </span>
  );
}

export function TokenView({ token }: { token: { header: Record<string, unknown>; payload: Record<string, unknown> } }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="token">
      <button className="link" onClick={() => setOpen(!open)}>
        {open ? "Hide token" : "Show decoded token"}
      </button>
      {open && (
        <pre>
          {JSON.stringify(token.header, null, 2)}
          {"\n"}
          {JSON.stringify(token.payload, null, 2)}
        </pre>
      )}
    </div>
  );
}

export function Section({ title, sub, children, right }: { title: string; sub?: string; children: ReactNode; right?: ReactNode }) {
  return (
    <section className="card">
      <div className="card-head">
        <div>
          <h3>{title}</h3>
          {sub && <p className="muted">{sub}</p>}
        </div>
        {right}
      </div>
      {children}
    </section>
  );
}

export function fmtTime(ms: number) {
  return new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

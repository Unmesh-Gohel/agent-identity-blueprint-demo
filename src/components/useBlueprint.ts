"use client";

/**
 * Runs the whole engine inside the browser. No server, no database:
 * every token is really signed and checked with Web Crypto in your tab.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Blueprint, type ActResult, type Finding } from "@/engine";

export interface DemoState {
  bp: Blueprint | null;
  findings: Finding[];
  lastRun: ActResult | null;
  /** Recent runs, newest first, so Q4 can try to replay old tokens. */
  runs: ActResult[];
  chain: { ok: boolean; text: string } | null;
  busy: boolean;
  version: number;
}

export function useBlueprint() {
  const bpRef = useRef<Blueprint | null>(null);
  const [state, setState] = useState<DemoState>({ bp: null, findings: [], lastRun: null, runs: [], chain: null, busy: true, version: 0 });

  const bump = useCallback((patch: Partial<DemoState> = {}) => {
    setState((s) => ({ ...s, ...patch, bp: bpRef.current, version: s.version + 1 }));
  }, []);

  const reset = useCallback(async () => {
    setState((s) => ({ ...s, busy: true }));
    bpRef.current = await Blueprint.create();
    bump({ findings: [], lastRun: null, runs: [], chain: null, busy: false });
  }, [bump]);

  useEffect(() => {
    reset();
  }, [reset]);

  /** Wrap any engine action so the UI refreshes after it. */
  const run = useCallback(
    async <T,>(fn: (bp: Blueprint) => Promise<T>): Promise<T | undefined> => {
      const bp = bpRef.current;
      if (!bp) return undefined;
      setState((s) => ({ ...s, busy: true }));
      try {
        const out = await fn(bp);
        bump({ busy: false });
        return out;
      } catch (e) {
        bump({ busy: false });
        alertError(e);
        return undefined;
      }
    },
    [bump],
  );

  const act = useCallback(
    async (agentId: string, userId: string, toolId: string, args: Record<string, string | number> = {}, opts?: { scopes?: string[]; reuseIdJag?: string }) => {
      const r = await run((bp) => bp.act(agentId, userId, toolId, args, opts));
      if (r) setState((s) => ({ ...s, lastRun: r, runs: [r, ...s.runs].slice(0, 25) }));
      return r;
    },
    [run],
  );

  const scan = useCallback(async () => {
    const f = await run((bp) => bp.scan());
    if (f) setState((s) => ({ ...s, findings: f }));
  }, [run]);

  const verifyChain = useCallback(async () => {
    const v = await run((bp) => bp.audit.verify());
    if (!v) return;
    setState((s) => ({
      ...s,
      chain: v.ok ? { ok: true, text: `All ${v.count} events check out. Chain is unbroken.` } : { ok: false, text: `Broken at event #${v.brokenAt}: ${v.why}` },
    }));
  }, [run]);

  return { state, run, act, scan, reset, verifyChain };
}

function alertError(e: unknown) {
  // Errors are shown in the page's toast area by the caller; console keeps the detail.
  console.warn(e);
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("demo-error", { detail: (e as Error).message ?? String(e) }));
  }
}

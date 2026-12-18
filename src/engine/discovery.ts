/**
 * Q1: Where are my agents?
 *
 * Three scanners look in three places:
 *   endpoint       MCP config files and agent processes on laptops
 *   browser-oauth  OAuth consent grants people clicked "Allow" on
 *   cloud          agent runtimes on AWS, Google Cloud, Azure
 *
 * Each sighting is matched against the Agent Directory by fingerprint.
 * No match means a shadow agent. Every finding gets a risk score so you know
 * which shadow agent to deal with first.
 */
import { HIGH_RISK_SCOPES } from "./seed";
import type { AgentRegistry } from "./registry";
import type { Finding, Sighting } from "./types";

export interface Scanner {
  source: Sighting["source"];
  scan(): Sighting[];
}

/** A scanner that returns a fixed list. Swap for a real API client in production. */
export function staticScanner(source: Sighting["source"], all: Sighting[]): Scanner {
  return { source, scan: () => all.filter((s) => s.source === source) };
}

/** Plain-English risk scoring. Every point has a reason you can show a person. */
export function scoreRisk(s: Sighting, isShadow: boolean): Pick<Finding, "risk" | "riskLevel" | "riskReasons"> {
  let risk = 0;
  const reasons: string[] = [];
  const add = (points: number, why: string) => {
    risk += points;
    reasons.push(`+${points} ${why}`);
  };

  const dangerous = s.observedScopes.filter((x) => HIGH_RISK_SCOPES.includes(x));
  if (dangerous.length) add(15 * dangerous.length, `high-risk scopes: ${dangerous.join(", ")}`);
  if (s.credentialType === "static-api-key") add(20, "long-lived API key sitting in a config file");
  if (s.credentialType === "shared-service-account") add(25, "uses a shared service account, so actions can't be tied to a person");
  if (s.credentialType === "user-oauth-grant") add(10, "acts with the user's own OAuth grant (impersonation)");
  if (!s.observedOwnerEmail) add(20, "no known owner");
  if ((s.grantCount ?? 0) >= 10) add(15, `${s.grantCount} people granted it access (big blast radius)`);
  if (isShadow) add(10, "not in the Agent Directory");

  risk = Math.min(100, risk);
  const riskLevel = risk >= 75 ? "critical" : risk >= 50 ? "high" : risk >= 25 ? "medium" : "low";
  return { risk, riskLevel, riskReasons: reasons };
}

export class DiscoveryService {
  constructor(private scanners: Scanner[], private registry: AgentRegistry) {}

  /** Run every scanner and classify what we find. Highest risk first. */
  scan(): Finding[] {
    const seen = new Map<string, Sighting>();
    for (const scanner of this.scanners) {
      for (const s of scanner.scan()) seen.set(s.fingerprint, s);
    }
    const findings: Finding[] = [];
    for (const s of seen.values()) {
      const known = this.registry.byFingerprint(s.fingerprint);
      const isShadow = !known || known.status === "decommissioned";
      findings.push({
        ...s,
        status: isShadow ? "shadow" : "registered",
        agentId: known?.id,
        ...scoreRisk(s, isShadow),
      });
    }
    return findings.sort((a, b) => b.risk - a.risk);
  }
}

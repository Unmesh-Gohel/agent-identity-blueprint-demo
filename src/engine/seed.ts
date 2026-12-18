/**
 * Demo data: a small company with four people, six tools on three MCP servers,
 * two agents that IT already knows about, and a handful of agents that people
 * set up on their own (shadow agents).
 *
 * In a real deployment these would come from your IdP, an EDR tool on laptops,
 * Google Workspace / Microsoft 365 OAuth grant reports, and cloud APIs.
 */
import type { Sighting, Tool, User } from "./types";

export const SCOPES = {
  "crm:read": "Read CRM contacts and deals",
  "crm:write": "Change CRM deals",
  "drive:read": "Read files",
  "drive:share": "Share files outside the company",
  "email:send": "Send email as the user",
  "finance:approve": "Approve payments",
  "hr:read": "Read HR records",
} as const;

/** Scopes that can do real damage if an agent goes wrong. */
export const HIGH_RISK_SCOPES = ["crm:write", "drive:share", "email:send", "finance:approve", "hr:read"];

export const USERS: User[] = [
  {
    id: "u_alice",
    name: "Alice Chen",
    email: "alice@acme.example",
    title: "Head of Sales",
    entitlements: ["crm:read", "crm:write", "drive:read", "email:send"],
  },
  {
    id: "u_bob",
    name: "Bob Okafor",
    email: "bob@acme.example",
    title: "Finance Manager",
    entitlements: ["finance:approve", "drive:read", "email:send"],
  },
  {
    id: "u_dana",
    name: "Dana Ruiz",
    email: "dana@acme.example",
    title: "VP Operations",
    entitlements: ["crm:read", "drive:read", "drive:share", "hr:read"],
  },
  {
    id: "u_sam",
    name: "Sam Patel",
    email: "sam@acme.example",
    title: "Security Admin",
    entitlements: ["crm:read", "drive:read"],
  },
];

export const TOOLS: Tool[] = [
  {
    id: "crm.read_contacts",
    server: "crm",
    name: "read_contacts",
    description: "List contacts for an account",
    requiredScope: "crm:read",
    risk: "low",
  },
  {
    id: "crm.update_deal",
    server: "crm",
    name: "update_deal",
    description: "Change a deal's stage or amount",
    requiredScope: "crm:write",
    risk: "medium",
  },
  {
    id: "drive.read_file",
    server: "drive",
    name: "read_file",
    description: "Read a document",
    requiredScope: "drive:read",
    risk: "low",
  },
  {
    id: "drive.share_external",
    server: "drive",
    name: "share_external",
    description: "Share a document with someone outside the company",
    requiredScope: "drive:share",
    risk: "high",
  },
  {
    id: "email.send",
    server: "email",
    name: "send",
    description: "Send an email as the user",
    requiredScope: "email:send",
    risk: "medium",
  },
  {
    id: "finance.approve_payment",
    server: "finance",
    name: "approve_payment",
    description: "Approve an outgoing payment",
    requiredScope: "finance:approve",
    risk: "high",
  },
];

/** Agents IT already registered on day one. Fingerprints match what scanners see. */
export const PREREGISTERED = [
  {
    name: "Sales Assistant",
    class: "on-behalf-of" as const,
    ownerId: "u_alice",
    description: "Drafts follow-ups and keeps CRM deals current for the sales team.",
    allowedTools: ["crm.read_contacts", "crm.update_deal", "email.send"],
    maxScopes: ["crm:read", "crm:write", "email:send"],
    fingerprint: "fp_oauth_sales_assistant",
    source: "browser-oauth" as const,
  },
  {
    name: "Invoice Bot",
    class: "on-behalf-of" as const,
    ownerId: "u_bob",
    description: "Reads invoices and queues payments for Finance to approve.",
    allowedTools: ["drive.read_file", "finance.approve_payment"],
    maxScopes: ["drive:read", "finance:approve"],
    fingerprint: "fp_cloud_invoice_bot",
    source: "cloud" as const,
  },
];

/** What the three scanners find. Times are offsets from "now" in minutes. */
export function sightings(now: number): Sighting[] {
  const raw: (Omit<Sighting, "lastSeen"> & { minutesAgo: number })[] = [
    // ---- Laptops (EDR / endpoint scan of MCP config files) ----
    {
      fingerprint: "fp_endpoint_claude_desktop_dana",
      name: "Desktop assistant with Drive MCP",
      source: "endpoint",
      location: "dana-macbook:~/Library/Application Support/Claude/claude_desktop_config.json",
      vendor: "Local MCP client",
      observedOwnerEmail: "dana@acme.example",
      observedScopes: ["drive:read", "drive:share"],
      credentialType: "static-api-key",
      minutesAgo: 12,
    },
    {
      fingerprint: "fp_endpoint_ide_agent_alice",
      name: "IDE coding agent with CRM MCP",
      source: "endpoint",
      location: "alice-thinkpad:~/.cursor/mcp.json",
      vendor: "IDE agent",
      observedOwnerEmail: "alice@acme.example",
      observedScopes: ["crm:read", "crm:write"],
      credentialType: "static-api-key",
      minutesAgo: 45,
    },
    // ---- Browser (OAuth consent grants from the workspace admin report) ----
    {
      fingerprint: "fp_oauth_sales_assistant",
      name: "Sales Assistant",
      source: "browser-oauth",
      location: "oauth-client:sales-assistant.apps.acme.example",
      vendor: "Internal",
      observedOwnerEmail: "alice@acme.example",
      observedScopes: ["crm:read", "crm:write", "email:send"],
      credentialType: "registered-agent-key",
      grantCount: 6,
      minutesAgo: 3,
    },
    {
      fingerprint: "fp_oauth_meeting_notes",
      name: "MeetingNotes AI",
      source: "browser-oauth",
      location: "oauth-client:88412.apps.googleusercontent.com",
      vendor: "Third-party SaaS",
      observedScopes: ["email:send", "drive:read", "drive:share"],
      credentialType: "user-oauth-grant",
      grantCount: 14,
      minutesAgo: 30,
    },
    // ---- Cloud platforms ----
    {
      fingerprint: "fp_cloud_invoice_bot",
      name: "Invoice Bot",
      source: "cloud",
      location: "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/invoice-bot",
      vendor: "AWS Bedrock AgentCore",
      observedOwnerEmail: "bob@acme.example",
      observedScopes: ["drive:read", "finance:approve"],
      credentialType: "registered-agent-key",
      minutesAgo: 8,
    },
    {
      fingerprint: "fp_cloud_hr_screener",
      name: "Resume Screener",
      source: "cloud",
      location: "projects/acme-hr/locations/us-central1/reasoningEngines/hr-screener",
      vendor: "Google Vertex AI Agent Engine",
      observedScopes: ["hr:read", "drive:share"],
      credentialType: "shared-service-account",
      minutesAgo: 90,
    },
  ];
  return raw.map(({ minutesAgo, ...rest }) => ({ ...rest, lastSeen: now - minutesAgo * 60_000 }));
}

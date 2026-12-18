# Research notes: the Blueprint and the tools around it

Short notes from the research behind this demo. Sources are linked at the bottom.

## The Blueprint for the Secure Agentic Enterprise

Okta published the Blueprint as a vendor-neutral reference, written with a group of founding members called the
**Blueprint Alliance**. It is built on four questions. Each one maps to a pillar.

| Question | Pillar | What the Blueprint lists under it |
|----------|--------|-----------------------------------|
| 1. Where are my agents? | Development, Discovery and Identity | Shadow AI discovery, agent import, AI agent security posture management, an Agent Directory with agent classes (autonomous, on-behalf-of, orchestrator, sub-agent and more) |
| 2. What can they do? | Access and Entitlements | Coarse, fine-grained, relationship and intent-based policies, time-bound access, cross-app access, delegation and inheritance, access reviews, joiner-mover-leaver |
| 3. What are they doing? | Runtime Authorization and Control | AI, MCP, agent and API gateways, tool and data inspection, anomaly detection, prompt-injection scanning, DLP, tracing |
| 4. How do I respond? | Active Containment | Token and session revocation, continuous authorization, process termination, quarantine, throttling, then access recovery and audit trail closure |

Cross-cutting: execution context and risk signals, plus telemetry, logging and observability.

Standards the Blueprint points to: **MCP**, **OAuth Token Exchange**, **Shared Signals Framework (SSF) and CAEP**,
**OCSF** for logs, **HTTP Message Signatures (RFC 9421)**, **WIMSE** for workload identity, and **SLSA** attestations.

## The podcast

Super Data Science episode 1052, host Jon Krohn with Harish Peri (Okta). The core idea: agents are a new kind of
identity. They are not users and they are not classic service accounts. Treat each one as its own identity, give
it only delegated access, watch every action, and be able to cut it off fast.

## Key standard: ID-JAG (Cross App Access)

The IETF draft *Identity Assertion JWT Authorization Grant* is what lets an agent get access to another app on a
user's behalf, with the company IdP in control instead of a consent screen.

1. The client (our agent) sends a **Token Exchange** request to the IdP with the user's ID token as
   `subject_token`, `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, an `audience`, and scopes.
   It authenticates with a signed `client_assertion`.
2. The IdP applies policy and returns an **ID-JAG**: a JWT with header `typ: oauth-id-jag+jwt` and claims
   `iss`, `sub`, `aud`, `client_id`, `jti`, `exp`, `iat`, plus optional `scope`, `act` and more.
3. The client sends the ID-JAG to the resource's authorization server with the JWT bearer grant and gets back a
   normal access token.

This demo follows that shape. Our gateway plays the resource authorization server and mints the final, tool-scoped
access token. We add `act` (the acting agent) and two revocation generation numbers.

## Existing tools (landscape)

| Tool / product | Which question it helps with |
|----------------|------------------------------|
| Okta for AI Agents (shadow agent discovery, Universal Directory for agents, Agent Gateway with a virtual MCP server, Universal Logout for AI agents) | All four |
| Okta / Auth0 Cross App Access (XAA), based on ID-JAG | 2 |
| Auth0 for AI Agents | 2 |
| AWS Bedrock AgentCore Identity (paired with Okta in Okta's own write-up) | 1 and 2 |
| WorkOS Cross App Access support | 2 |
| LiteLLM MCP gateway with ID-JAG support | 3 |
| SIEMs fed by agent system logs (OCSF) | 3 |
| Shared Signals / CAEP receivers | 4 |

## What this demo models, and what it leaves out

Modeled for real: ES256 signing and checking for every token, token exchange with scope intersection, a client
assertion signed by each agent's own key, audience-bound 60 second tool tokens, defense-in-depth checks at each
MCP server, generation-based revocation, hash-chained audit.

Simulated: the scanners (fixed data instead of EDR and SaaS APIs), the MCP servers (fake data), and the anomaly
rule (one simple burst rule).

Left out, and worth adding next: sender-constrained tokens (DPoP), human approval for high-risk tools, SSF/CAEP
events to push revocations to other vendors, OCSF log export.

## Sources

- Okta, The blueprint for the secure agentic enterprise: https://www.okta.com/en-gb/solutions/secure-ai/agentic-enterprise-blueprint/
- Okta press release, Okta announces new blueprint for the secure agentic enterprise: https://www.okta.com/newsroom/press-releases/showcase-2026/
- IETF draft, Identity Assertion JWT Authorization Grant: https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-04.html
- Okta developer docs, Cross App Access: https://developer.okta.com/docs/concepts/xaa
- Okta blog, Using Amazon Bedrock AgentCore with Okta: https://www.okta.com/blog/ai/okta-amazon-bedrock-agentcore-security/
- Auth0 docs, Cross App Access: https://auth0.com/docs/ai-agents-mcp/cross-app-access.md
- WorkOS, Cross App Access: https://workos.com/blog/id-jag-cross-app-access
- LiteLLM, MCP ID-JAG: https://docs.litellm.ai/docs/mcp_id_jag

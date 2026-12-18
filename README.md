# Agent Identity Blueprint Demo

**Live demo:** https://agent-identity-blueprint-demo.vercel.app

A portfolio demo of AI agent identity and security.

AI agents now read email, call APIs, and move data on behalf of people. Most companies cannot say how many agents they have, what those agents can touch, or how to stop one that goes wrong. This project shows one way to fix that.

It is based on the Blueprint for the Secure Agentic Enterprise, as discussed by Okta's Harish Peri on the Super Data Science podcast (episode 1052). The Blueprint is built on four simple questions.

## The four questions

### 1. Where are my agents?

Find every agent, including the "shadow" ones nobody approved. That means agents running on laptops, agents connected through browser OAuth consent grants, and agents running on cloud platforms. Each one found gets registered with its own identity.

### 2. What can they do?

Every agent gets its own identity with access delegated from a real user. No impersonating the user. No shared, over-privileged service accounts. The agent gets only the access the task needs.

### 3. What are they doing?

Every tool call goes through a gateway. The gateway hands out short-lived, scoped tokens and writes an unbroken audit trail: user, then agent, then MCP server, then resource. You can always answer "who did this, and for whom?"

### 4. How do I respond?

When something goes wrong, you can act fast. A kill switch can stop one agent or one tool call. A global revoke can kill every token at once.

## What is in this repo

- **A working engine** (`src/engine/`) that answers all four questions with real signed tokens
- **A dashboard** (Next.js, deployed on Vercel) with one tab per question, guided attack scenarios, live audit log and kill switches
- **17 tests** (`tests/`) grouped by question
- **A Jupyter notebook** (`notebooks/agent_identity_walkthrough.ipynb`) that tells the whole story in Python, with output
- **A code walkthrough** ([docs/WALKTHROUGH.md](docs/WALKTHROUGH.md)) with diagrams, talking points and a 5 minute demo script
- **Research notes** ([docs/RESEARCH.md](docs/RESEARCH.md)) on the Blueprint, the ID-JAG standard and existing tools

## How each question is answered

| Question | How the demo answers it | Code |
|----------|-------------------------|------|
| 1. Where are my agents? | Scans laptops (MCP config files), browser OAuth grants and cloud platforms. Flags shadow agents, scores risk with plain reasons, registers them with their own key and a human owner | `discovery.ts`, `registry.ts` |
| 2. What can they do? | Token exchange to an ID-JAG. The token names the user (`sub`) and the agent (`act`). Scopes are the overlap of what was asked, what the user has, and the agent's ceiling | `idp.ts`, `runtime.ts` |
| 3. What are they doing? | Every call goes through a gateway that mints a 60 second token for one tool on one MCP server, and logs user, agent, MCP server, tool and resource in a hash-chained log | `gateway.ts`, `mcp.ts`, `audit.ts` |
| 4. How do I respond? | Kill switch per agent or per tool, and global revoke. Revocation uses generation numbers, so old tokens die at the IdP, the gateway and every MCP server at once | `response.ts`, `revocation.ts` |

## Quick start

```bash
npm install
npm test          # 17 tests
npm run demo      # the whole story in your terminal
npm run dev       # dashboard at http://localhost:3000
```

Notebook:

```bash
pip install -r python/requirements.txt
jupyter notebook notebooks/agent_identity_walkthrough.ipynb
```

## Tech

TypeScript, Next.js 15, React 19, `jose` for ES256 JWTs (Web Crypto, so the same engine runs in Node and the
browser), Vitest. Python twin uses PyJWT and cryptography. No server or database: the dashboard is static and
runs the whole system in your browser tab.

## Credits

- Harish Peri (Okta), who laid out the Blueprint for the Secure Agentic Enterprise
- Jon Krohn, host of the Super Data Science podcast
- Super Data Science podcast, episode 1052

This repo is an independent portfolio project and is not affiliated with Okta.

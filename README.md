# Agent Identity Blueprint Demo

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

## What this demo will include

- A discovery view that lists agents and flags the ones that are not registered
- An agent registry with per-agent identity and delegated scopes
- A gateway that issues short-lived tokens and logs each call end to end
- An audit log you can trace from user to resource
- Kill switch and global token revoke controls
- A dashboard that ties all four questions together

## Status

Planning. The build has not started yet.

## Deployment

The demo dashboard will be deployed on Vercel.

## Credits

- Harish Peri (Okta), who laid out the Blueprint for the Secure Agentic Enterprise
- Jon Krohn, host of the Super Data Science podcast
- Super Data Science podcast, episode 1052

This repo is an independent portfolio project and is not affiliated with Okta.

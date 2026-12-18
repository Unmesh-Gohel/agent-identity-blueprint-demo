# Code walkthrough

This doc explains how the demo works, file by file, so you can show it to someone and answer "how does that part
work?" with the code open. Read it top to bottom once, then use the section headings as a map.

If you would rather run code while you read, open [`notebooks/agent_identity_walkthrough.ipynb`](../notebooks/agent_identity_walkthrough.ipynb).
It tells the same story in Python, with real output.

## The big picture

```mermaid
flowchart LR
    subgraph Q1[1. Where are my agents?]
        S1[Laptop scanner] --> D[Discovery]
        S2[Browser OAuth scanner] --> D
        S3[Cloud scanner] --> D
        D --> R[(Agent Directory)]
    end
    subgraph Q2[2. What can they do?]
        U[User signs in and approves] --> IDP[Identity Provider]
        A[Agent runtime with its own key] -->|client assertion + ID token| IDP
        IDP -->|ID-JAG: sub=user, act=agent| A
    end
    subgraph Q3[3. What are they doing?]
        A -->|ID-JAG + tool call| GW[Agent Gateway]
        GW -->|60s token for one tool| MCP[MCP servers]
        GW --> LOG[(Hash-chained audit log)]
    end
    subgraph Q4[4. How do I respond?]
        K[Kill switches + global revoke] --> REV[Revocation generations]
        REV -.checked by.-> IDP
        REV -.checked by.-> GW
        REV -.checked by.-> MCP
    end
```

One tool call, end to end:

```mermaid
sequenceDiagram
    participant User as Alice
    participant Agent as Sales Assistant
    participant IdP
    participant GW as Agent Gateway
    participant CRM as CRM MCP server
    User->>IdP: sign in, approve Sales Assistant
    IdP-->>Agent: ID token (aud = agent)
    Agent->>IdP: token exchange: ID token + client assertion signed with agent key, scope crm:read
    IdP->>IdP: scope = asked AND Alice has AND agent ceiling
    IdP-->>Agent: ID-JAG (typ oauth-id-jag+jwt, sub Alice, act agent, 5 min)
    Agent->>GW: call crm.read_contacts with ID-JAG
    GW->>GW: verify, same agent?, kill switch?, tool allowed?, scope delegated?
    GW->>CRM: access token (aud mcp://crm, tool crm.read_contacts, 60s)
    CRM->>CRM: verify again, not revoked?
    CRM-->>GW: contacts
    GW->>GW: audit: Alice -> Sales Assistant -> crm -> read_contacts -> crm/accounts/globex
    GW-->>Agent: result
```

## File map

| File | Question | What it does |
|------|----------|--------------|
| `src/engine/types.ts` | all | Shared types and a `ManualClock` for repeatable tests |
| `src/engine/seed.ts` | all | Demo company: 4 people, 6 tools, 2 known agents, 6 scanner sightings |
| `src/engine/discovery.ts` | 1 | Scanners, shadow detection, risk scoring with reasons |
| `src/engine/registry.ts` | 1, 2 | Agent Directory. Each agent gets its own key pair and a human owner |
| `src/engine/idp.ts` | 2 | Identity provider. Token exchange that issues the ID-JAG |
| `src/engine/runtime.ts` | 2 | The agent side. Signs client assertions and records a step-by-step trace |
| `src/engine/gateway.ts` | 3 | The choke point. Checks, mints 60s tool tokens, logs, watches for bursts |
| `src/engine/mcp.ts` | 3 | Fake MCP servers that still check every token themselves |
| `src/engine/audit.ts` | 3 | Append-only, hash-chained audit log with `verify()` |
| `src/engine/revocation.ts` | 4 | Generation-number revocation |
| `src/engine/response.ts` | 4 | Kill switches and global revoke |
| `src/engine/blueprint.ts` | all | Wires everything together |
| `src/components/*` | all | The dashboard. One panel per question |
| `tests/blueprint.test.ts` | all | 17 tests, grouped by question |
| `python/agent_blueprint.py` | all | Python twin of the engine, used by the notebook |

The engine has no server and no database. It runs in Node for tests and in the browser for the dashboard, using
Web Crypto through the `jose` library. That is why the Vercel deploy is just static files.

## 1. Where are my agents?

**Files:** `discovery.ts`, `registry.ts`, `seed.ts`

Three scanners each return a list of `Sighting`s. A sighting is "something that looks like an agent" with where we
saw it, what access it holds today, and what kind of credential it uses.

```ts
// discovery.ts
const known = this.registry.byFingerprint(s.fingerprint);
const isShadow = !known || known.status === "decommissioned";
```

If the fingerprint is not in the Agent Directory, it is a shadow agent. Then `scoreRisk` adds points, and every
point has a reason you can show a person:

```ts
if (s.credentialType === "static-api-key") add(20, "long-lived API key sitting in a config file");
if (!s.observedOwnerEmail) add(20, "no known owner");
if ((s.grantCount ?? 0) >= 10) add(15, `${s.grantCount} people granted it access (big blast radius)`);
```

**Registering an agent** (`registry.ts`) refuses to create an agent without a known human owner or without at
least one tool. It generates a fresh ES256 key pair, keeps the public key, and hands the private key to the agent
runtime. The directory never stores the private key.

`Blueprint.registerFinding()` suggests least privilege for a shadow agent: keep the low and medium risk tools that
match the scopes it already had, and drop high-risk ones. In the demo, Dana's desktop assistant had
`drive:read` and `drive:share`. It comes out with only `drive.read_file`.

**Talking point:** "Most companies find their first shadow agent in an OAuth grant report, not in a ticket. The
fix is not to block it. It is to give it an identity and an owner, then shrink its access."

## 2. What can they do?

**Files:** `idp.ts`, `runtime.ts`

Three steps happen every time an agent works for someone (`runtime.ts`, `getIdJag`):

1. `idp.signInAndApprove(user, agent)` gives an ID token whose **audience is the agent**. That is the user saying
   "this agent may work for me".
2. `clientAssertion()` is a short JWT the agent signs with **its own private key**. That is the agent proving who
   it is. No shared secret.
3. `idp.exchange()` checks both, then issues the ID-JAG.

The heart of least privilege is one line in `idp.ts`:

```ts
const granted = asked.filter((s) => user.entitlements.includes(s) && agent.maxScopes.includes(s));
```

The token gets the overlap of what the agent asked for, what the user has, and the agent's ceiling. Never more
than any of the three. By default the agent only asks for the one scope the current tool needs.

The ID-JAG names both parties:

```json
{ "typ": "oauth-id-jag+jwt" }
{ "sub": "u_alice", "act": { "sub": "agt_..." }, "client_id": "agt_...", "scope": "crm:read", "gen": 1, "agen": 1 }
```

**Talking point:** "With impersonation the log says Alice did it. With a service account the log says a bot did
it. Here the token itself says the Sales Assistant did it, for Alice, with read access to the CRM, for 5 minutes."

## 3. What are they doing?

**Files:** `gateway.ts`, `mcp.ts`, `audit.ts`

`AgentGateway.callTool()` runs these checks in order. The first one that fails ends the call and writes a `deny`
event with the reason.

1. ID-JAG signature, issuer, audience, `typ`, expiry
2. Not revoked (`revocation.check`)
3. `client_id` in the token equals the agent making the call. This is what catches a stolen token.
4. Agent is active
5. No kill switch on this agent and tool
6. Tool is on the agent's allowed list
7. The user delegated the tool's scope

Then it mints an access token for **one tool**, with audience `mcp://<server>`, a `parent_jti` linking back to the
ID-JAG, and a 60 second life. The MCP server (`mcp.ts`) checks that token again: signature, audience, expiry,
revocation, tool name and scope. If someone grabs that token and goes straight to the MCP server, they still hit
every check.

**The audit log** (`audit.ts`) stores the hash of the previous event in each new one:

```ts
prevHash: prev ? prev.hash : GENESIS_HASH,
hash: await sha256Hex(canonical(draft)),
```

`verify()` walks the chain and recomputes each hash. The dashboard has a "Tamper with an old event" button so you
can show the chain breaking at the exact event that was changed.

**Anomaly rule:** three high-risk calls by one agent inside 60 seconds raises an alert. With auto-contain on, the
gateway calls the kill switch itself.

**Talking point:** "Every arrow in that chain, user to agent to MCP server to tool to resource, is in one log line.
And you can prove nobody edited it."

## 4. How do I respond?

**Files:** `revocation.ts`, `response.ts`

The trick that makes revocation instant everywhere: every token carries two numbers, `gen` (global) and `agen`
(per agent). Revoking just bumps a number.

```ts
if ((claims.gen ?? 0) < this.globalGen) return "token was minted before a global revoke";
if ((claims.agen ?? 0) < this.currentForAgent(agentId)) return "token was minted before this agent's tokens were revoked";
```

The IdP, the gateway, and each MCP server all call the same `check()`. So one button press kills tokens at all
three, without keeping a list of every token ever issued. In a multi-vendor world you would push the same signal
out with the Shared Signals Framework (CAEP).

The levers in `response.ts`:

| Lever | Method | Effect |
|-------|--------|--------|
| Block one tool for one agent | `blockTool(agentId, toolId)` | That call is denied. Everything else keeps working |
| Block one tool for everyone | `blockTool(ANY_AGENT, toolId)` | No agent can use that tool |
| Kill switch for one agent | `killAgent(agentId)` | Agent suspended, all its tokens dead |
| Global revoke | `globalRevoke()` | Every token in the company dead |

`restoreAgent()` brings an agent back, but its old tokens stay dead. It has to get fresh ones.

**Talking point:** "When something goes wrong at 2 a.m., you don't want to hunt for which API keys to rotate.
You press one button and every token that agent holds stops working at every hop."

## How to run it

```bash
npm install
npm test          # 17 tests, grouped by question
npm run demo      # the whole story in your terminal
npm run dev       # dashboard at http://localhost:3000

pip install -r python/requirements.txt
jupyter notebook notebooks/agent_identity_walkthrough.ipynb
```

## A 5 minute demo script

1. **Tab 1.** Press "Run discovery scan". Point at the two critical shadow agents and open "why" on one. Register
   Dana's desktop assistant and show `drive:share` getting dropped.
2. **Tab 2.** Run Sales Assistant for Alice on `crm.read_contacts`. Open the decoded ID-JAG and point at `sub` and
   `act`. Switch the user to Bob and run again: denied at the IdP.
3. **Tab 3.** Play "Stolen token", then "Runaway agent" with auto-contain on. Scroll the audit log. Press
   "Verify chain", then "Tamper", then "Verify chain" again.
4. **Tab 4.** Play "Normal workday" first (tab 3) so there are tokens. Press the kill switch on Sales Assistant,
   then "Send access token straight to MCP server". It is blocked at the server, not just the gateway.

## Limits, said plainly

- Scanners and MCP servers use fixed fake data.
- State lives in memory. Refreshing the page starts over.
- Tokens are bearer tokens. A real system should bind them to the agent with DPoP or mTLS.
- The anomaly rule is one simple rule, not a model.

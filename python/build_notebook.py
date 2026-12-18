"""
Builds notebooks/agent_identity_walkthrough.ipynb from the cells below.

    pip install -r python/requirements.txt
    python python/build_notebook.py
    jupyter nbconvert --to notebook --execute --inplace notebooks/agent_identity_walkthrough.ipynb
"""
from pathlib import Path

import nbformat as nbf

ROOT = Path(__file__).resolve().parent.parent
md = nbf.v4.new_markdown_cell
code = nbf.v4.new_code_cell

cells = [
    md("""# Securing AI agents: the four questions, in code

This notebook walks through a working model of the **Blueprint for the Secure Agentic Enterprise**, as discussed by
Harish Peri (Okta) with host Jon Krohn on the Super Data Science podcast, episode 1052.

The Blueprint boils agent security down to four questions:

| # | Question | What we build |
|---|----------|---------------|
| 1 | Where are my agents? | Scanners for laptops, browser OAuth grants and cloud, plus an Agent Directory |
| 2 | What can they do? | Each agent gets its own identity and **delegated** access (token exchange to an ID-JAG) |
| 3 | What are they doing? | A gateway that mints 60 second tokens for one tool, plus a hash-chained audit log |
| 4 | How do I respond? | Kill switch per agent or per tool, and global token revoke |

Everything runs locally. Tokens are real ES256 JWTs. The code lives in `python/agent_blueprint.py`
(a Python twin of the TypeScript engine in `src/engine/` that powers the dashboard)."""),
    code("""import sys, json
sys.path.insert(0, "../python")
from agent_blueprint import Blueprint, ManualClock, TOOLS, USERS, peek

def show(obj):
    print(json.dumps(obj, indent=2, default=str))

def table(rows, cols):
    widths = [max(len(str(c)), *(len(str(r.get(c, ""))) for r in rows)) for c in cols]
    print("  ".join(str(c).ljust(w) for c, w in zip(cols, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(w) for c, w in zip(cols, widths)))

clock = ManualClock()           # we control time, so we can show tokens expiring
bp = Blueprint(clock)
sales = bp.agent("Sales Assistant")
invoice = bp.agent("Invoice Bot")
print("Agents IT already knows about:", [a.name for a in bp.registry.agents.values()])"""),
    md("""## 1. Where are my agents?

You can't secure what you can't see. People connect agents on their own all the time:

- **Laptops**: a desktop assistant or IDE agent with an MCP config file holding a long-lived API key
- **Browser**: someone clicks "Allow" on an OAuth consent screen for an AI notetaker
- **Cloud**: a team ships an agent on Bedrock AgentCore or Vertex AI with a shared service account

Our three scanners return *sightings*. We match each one to the Agent Directory by fingerprint.
No match means a **shadow agent**. Each finding gets a risk score, and every point comes with a reason."""),
    code("""findings = bp.scan()
table(findings, ["status", "level", "risk", "name", "source", "credential"])"""),
    code("""# Why is the AI notetaker critical? Every point has a reason a person can read.
top = findings[0]
print(top["name"])
for r in top["reasons"]:
    print("  ", r)"""),
    md("""### Give a shadow agent its own identity

Registering an agent does three things: it gets its **own key pair** (no shared secrets), a **human owner**
(someone is accountable), and a **ceiling** on tools and scopes. We suggest least privilege: keep the low and
medium risk tools that match what it already had, and drop the high-risk ones until a human adds them on purpose."""),
    code("""dana_agent = bp.register_finding("fp_endpoint_claude_desktop_dana", "u_dana")
print("Registered:", dana_agent.name)
print("Allowed tools:", dana_agent.allowed_tools)
print("Scope ceiling:", dana_agent.max_scopes, " (drive:share was dropped)")

after = {f["fingerprint"]: f["status"] for f in bp.scan()}
print("Status now:", after["fp_endpoint_claude_desktop_dana"])"""),
    md("""## 2. What can they do?

There are two bad ways to give an agent access:

- **Impersonation**: the agent holds the user's own token. Logs say "Alice did it" and the agent can do anything Alice can.
- **Shared service account**: one powerful key. Logs say "svc-bot did it" and nobody knows for whom.

The Blueprint way is **delegation**. We model it on OAuth Token Exchange and the IETF *Identity Assertion JWT
Authorization Grant* (ID-JAG), the standard behind Cross App Access:

1. The user signs in and approves the agent. The ID token's audience is **the agent**.
2. The agent proves who it is with **its own private key** (a signed client assertion).
3. The IdP swaps both for an **ID-JAG** aimed at the gateway. Its scopes are the overlap of
   *what was asked*, *what the user has*, and *the agent's ceiling*."""),
    code("""result = bp.act(sales, "u_alice", "crm.read_contacts", {"id": "globex"})
print("Decision:", result["decision"])
jag = peek(result["id_jag"])
show(jag)"""),
    md("""Look at the ID-JAG above:

- `typ` is `oauth-id-jag+jwt`, so it can't be confused with any other token type
- `sub` is **Alice** (the user) and `act.sub` is **the agent**. Both identities, in one token.
- `scope` is just `crm:read`, the one scope this task needed
- `gen` and `agen` are revocation generation numbers (we'll use them in section 4)

Now let's try to get more than we should."""),
    code("""# Bob has no CRM access, so the agent can't get any on his behalf.
print(bp.act(sales, "u_bob", "crm.read_contacts")["reason"])

# The Sales Assistant's ceiling has no finance scope, even for a user who does.
print(bp.act(sales, "u_bob", "finance.approve_payment")["reason"])

# A greedy agent asks for extra scopes. It only gets the overlap.
r = bp.act(sales, "u_alice", "crm.read_contacts", scopes=["crm:read", "drive:share", "finance:approve"])
print("Asked for 3 scopes, got:", peek(r["id_jag"])["payload"]["scope"])"""),
    md("""## 3. What are they doing?

Every tool call goes through the **Agent Gateway**. For each call it checks the ID-JAG, checks the caller is the
agent the token was issued to, checks kill switches, checks the tool is allowed and the scope was delegated, then
mints a **fresh access token for one tool on one MCP server that lives 60 seconds**. The MCP server checks that
token again (defense in depth). Every step lands in the audit log with the full chain:

**user → agent → MCP server → tool → resource**"""),
    code("""r = bp.act(sales, "u_alice", "crm.update_deal", {"id": "D-1001", "stage": "proposal"})
at = peek(r["access_token"])["payload"]
print("Access token audience:", at["aud"])
print("Good for tool:", at["tool"], "only")
print("Lifetime:", at["exp"] - at["iat"], "seconds")
print("Parent ID-JAG:", at["parent_jti"])
e = bp.audit.events[r["seq"] - 1]
print("\\nAudit chain:", " -> ".join(str(e.chain.get(k)) for k in ["user", "agent", "mcp", "tool", "resource"]))"""),
    md("""### Attacks the gateway stops"""),
    code("""good = bp.act(sales, "u_alice", "crm.read_contacts")

# Token theft: Invoice Bot replays a token minted for Sales Assistant.
print("Stolen token:   ", bp.act(invoice, "u_alice", "crm.read_contacts", reuse_id_jag=good["id_jag"])["reason"])

# Scope creep: reuse a read-only token to write.
print("Scope creep:    ", bp.act(sales, "u_alice", "crm.update_deal", reuse_id_jag=good["id_jag"])["reason"])

# Time passes. ID-JAGs live 5 minutes.
clock.advance(6 * 60)
print("Expired token:  ", bp.act(sales, "u_alice", "crm.read_contacts", reuse_id_jag=good["id_jag"])["reason"])"""),
    md("""### A runaway agent

Say Invoice Bot reads a poisoned invoice (prompt injection) and starts approving payments. Our simple rule:
three high-risk calls inside a minute raises an alert. With **auto-contain** on, the gateway pulls the kill switch itself."""),
    code("""bp.gateway.auto_contain = True
for i in range(1, 5):
    r = bp.act(invoice, "u_bob", "finance.approve_payment", {"id": f"INV-30{i}", "amount": 9900})
    print(f"Payment {i}:", r["decision"], "-", r.get("reason", "approved"))
print("\\nAlerts:", bp.gateway.alerts)
print("Invoice Bot status:", bp.registry.agents[invoice].status)"""),
    md("""### Tamper-evident audit log

Each event stores the hash of the one before it. If an attacker edits an old event to cover their tracks,
the chain breaks at exactly that event."""),
    code("""print("Before:", bp.audit.verify())
bp.audit.events[5].reason = "nothing happened here"
print("After tampering with event #6:", bp.audit.verify())
bp = None  # we broke this log on purpose, start fresh for section 4"""),
    md("""## 4. How do I respond?

Four levers, narrow to wide:

1. Block one tool for one agent
2. Block one tool for every agent
3. **Kill switch** for one agent: suspend it and revoke every token it holds
4. **Global revoke**: every token in the company dies now

Revocation works by bumping a generation number. Every token carries `gen` (global) and `agen` (per agent).
Bump the number and every older token fails at the IdP, the gateway, *and* each MCP server, at the same moment,
without keeping a list of every token ever issued."""),
    code("""clock = ManualClock()
bp = Blueprint(clock)
sales, invoice = bp.agent("Sales Assistant"), bp.agent("Invoice Bot")

before = bp.act(sales, "u_alice", "crm.read_contacts")
bp.response.kill_agent(sales, "phishing emails reported")

print("New request:        ", bp.act(sales, "u_alice", "crm.read_contacts")["reason"])
print("Old ID-JAG at gateway:", bp.act(sales, "u_alice", "crm.read_contacts", reuse_id_jag=before["id_jag"])["reason"])
try:
    bp.gateway.servers["crm"].call(before["access_token"], "crm.read_contacts", {})
except Exception as e:
    print("Old token straight to MCP server:", e)
print("Other agents keep working:", bp.act(invoice, "u_bob", "drive.read_file")["decision"])"""),
    code("""# Restore: the agent comes back, but old tokens stay dead. It must get fresh ones.
bp.response.restore_agent(sales, "investigated, false alarm")
print("Old token after restore:", bp.act(sales, "u_alice", "crm.read_contacts", reuse_id_jag=before["id_jag"])["decision"])
print("Fresh token:           ", bp.act(sales, "u_alice", "crm.read_contacts")["decision"])

# Per-tool kill switch: stop the bad action, keep the agent.
bp.response.block_tool(sales, "email.send", "outbound email paused")
print("email.send:            ", bp.act(sales, "u_alice", "email.send")["reason"])
print("crm.read_contacts:     ", bp.act(sales, "u_alice", "crm.read_contacts")["decision"])"""),
    code("""# Global revoke: the big red button.
a = bp.act(sales, "u_alice", "crm.read_contacts")
b = bp.act(invoice, "u_bob", "drive.read_file")
bp.response.global_revoke("signing key may be exposed")
print("Sales old token:  ", bp.act(sales, "u_alice", "crm.read_contacts", reuse_id_jag=a["id_jag"])["reason"])
print("Invoice old token:", bp.act(invoice, "u_bob", "drive.read_file", reuse_id_jag=b["id_jag"])["reason"])
print("Fresh token:      ", bp.act(invoice, "u_bob", "drive.read_file")["decision"])"""),
    md("""## The full story, from the audit log

Every action above, including the response itself, is in one unbroken, verifiable log."""),
    code("""rows = [{"#": e.seq, "type": e.type, "decision": e.decision,
         "chain": " -> ".join(str(e.chain[k]) for k in ["user", "agent", "mcp", "tool", "resource"] if e.chain.get(k)),
         "reason": e.reason[:70]} for e in bp.audit.events]
table(rows, ["#", "type", "decision", "chain", "reason"])
print()
print(bp.audit.verify())"""),
    md("""## What this maps to in the real world

| Demo piece | Real-world building block |
|------------|---------------------------|
| Scanners | EDR on laptops, Google Workspace / Microsoft 365 OAuth grant reports, cloud agent APIs |
| Agent Directory | Agents as first-class non-human identities with owners and lifecycle |
| Token exchange to ID-JAG | OAuth 2.0 Token Exchange (RFC 8693) and the IETF ID-JAG draft (Cross App Access) |
| Gateway + virtual MCP server | An MCP / agent gateway in front of every tool |
| 60s single-tool tokens | Short-lived, audience-bound, least-privilege access tokens |
| Generation-based revoke | Universal logout, Shared Signals (CAEP) revocation events |
| Hash-chained log | Tamper-evident audit, shipped to a SIEM |

What a production system would add: sender-constrained tokens (DPoP or mTLS) so a stolen token is useless on its
own, human-in-the-loop approval for high-risk tools, intent and prompt-injection checks, and real anomaly baselines.

## Credits

- **Harish Peri** (Okta), who laid out the Blueprint for the Secure Agentic Enterprise
- **Jon Krohn**, host of the Super Data Science podcast
- **Super Data Science podcast, episode 1052**

Independent portfolio project, not affiliated with Okta."""),
]

nb = nbf.v4.new_notebook()
nb["cells"] = cells
nb["metadata"]["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
out = ROOT / "notebooks" / "agent_identity_walkthrough.ipynb"
out.parent.mkdir(exist_ok=True)
nbf.write(nb, out)
print("wrote", out)

"""
agent_blueprint.py

A small Python version of the demo engine, used by the notebook.
It follows the same design as the TypeScript engine in src/engine/, one
section per Blueprint question:

    Q1 Where are my agents?   Discovery + AgentRegistry
    Q2 What can they do?      IdentityProvider (ID-JAG style token exchange)
    Q3 What are they doing?   AgentGateway + McpServer + AuditLog
    Q4 How do I respond?      ResponseService + RevocationService

Tokens are real ES256 JWTs (PyJWT + cryptography). The clock is injectable so
the notebook can fast-forward time and show tokens expiring.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

# ---------------------------------------------------------------------------
# Basics
# ---------------------------------------------------------------------------

IDP_ISSUER = "https://idp.acme.example"
GATEWAY = "https://agent-gateway.acme.example"
ID_JAG_TYP = "oauth-id-jag+jwt"
ID_JAG_TTL = 300
ACCESS_TTL = 60
BURST_LIMIT = 3
BURST_WINDOW = 60

_ids = itertools.count(1)


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(3)}_{next(_ids)}"


class ManualClock:
    """A clock you move by hand. Seconds since epoch."""

    def __init__(self, t: float = 1_797_584_400):  # 2026-12-18 09:00 UTC
        self.t = t

    def now(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class Denied(Exception):
    """Raised when any check says no. The message is the plain-English reason."""


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def peek(token: str) -> dict:
    """Decode a JWT without checking it. For display only."""
    return {"header": jwt.get_unverified_header(token), "payload": jwt.decode(token, options={"verify_signature": False})}


# ---------------------------------------------------------------------------
# Seed data (same company as the dashboard)
# ---------------------------------------------------------------------------

HIGH_RISK_SCOPES = {"crm:write", "drive:share", "email:send", "finance:approve", "hr:read"}

USERS = {
    "u_alice": {"name": "Alice Chen", "email": "alice@acme.example", "entitlements": {"crm:read", "crm:write", "drive:read", "email:send"}},
    "u_bob": {"name": "Bob Okafor", "email": "bob@acme.example", "entitlements": {"finance:approve", "drive:read", "email:send"}},
    "u_dana": {"name": "Dana Ruiz", "email": "dana@acme.example", "entitlements": {"crm:read", "drive:read", "drive:share", "hr:read"}},
    "u_sam": {"name": "Sam Patel", "email": "sam@acme.example", "entitlements": {"crm:read", "drive:read"}},
}

TOOLS = {
    "crm.read_contacts": {"server": "crm", "scope": "crm:read", "risk": "low"},
    "crm.update_deal": {"server": "crm", "scope": "crm:write", "risk": "medium"},
    "drive.read_file": {"server": "drive", "scope": "drive:read", "risk": "low"},
    "drive.share_external": {"server": "drive", "scope": "drive:share", "risk": "high"},
    "email.send": {"server": "email", "scope": "email:send", "risk": "medium"},
    "finance.approve_payment": {"server": "finance", "scope": "finance:approve", "risk": "high"},
}

SIGHTINGS = [
    {"fingerprint": "fp_endpoint_claude_desktop_dana", "name": "Desktop assistant with Drive MCP", "source": "endpoint",
     "location": "dana-macbook:~/Library/Application Support/Claude/claude_desktop_config.json",
     "owner": "dana@acme.example", "scopes": ["drive:read", "drive:share"], "credential": "static-api-key"},
    {"fingerprint": "fp_endpoint_ide_agent_alice", "name": "IDE coding agent with CRM MCP", "source": "endpoint",
     "location": "alice-thinkpad:~/.cursor/mcp.json", "owner": "alice@acme.example", "scopes": ["crm:read", "crm:write"],
     "credential": "static-api-key"},
    {"fingerprint": "fp_oauth_sales_assistant", "name": "Sales Assistant", "source": "browser-oauth",
     "location": "oauth-client:sales-assistant.apps.acme.example", "owner": "alice@acme.example",
     "scopes": ["crm:read", "crm:write", "email:send"], "credential": "registered-agent-key", "grants": 6},
    {"fingerprint": "fp_oauth_meeting_notes", "name": "MeetingNotes AI", "source": "browser-oauth",
     "location": "oauth-client:88412.apps.googleusercontent.com", "owner": None,
     "scopes": ["email:send", "drive:read", "drive:share"], "credential": "user-oauth-grant", "grants": 14},
    {"fingerprint": "fp_cloud_invoice_bot", "name": "Invoice Bot", "source": "cloud",
     "location": "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/invoice-bot", "owner": "bob@acme.example",
     "scopes": ["drive:read", "finance:approve"], "credential": "registered-agent-key"},
    {"fingerprint": "fp_cloud_hr_screener", "name": "Resume Screener", "source": "cloud",
     "location": "projects/acme-hr/locations/us-central1/reasoningEngines/hr-screener", "owner": None,
     "scopes": ["hr:read", "drive:share"], "credential": "shared-service-account"},
]

# ---------------------------------------------------------------------------
# Q3 support: hash-chained audit log
# ---------------------------------------------------------------------------

GENESIS = "0" * 64


@dataclass
class AuditEvent:
    seq: int
    ts: float
    type: str
    decision: str
    chain: dict
    reason: str
    token_jti: str | None
    prev_hash: str
    hash: str = ""

    def canonical(self) -> str:
        c = self.chain
        return json.dumps([self.seq, self.ts, self.type, self.decision, c.get("user"), c.get("agent"), c.get("mcp"),
                           c.get("tool"), c.get("resource"), self.reason, self.token_jti, self.prev_hash])


class AuditLog:
    def __init__(self, clock):
        self.clock = clock
        self.events: list[AuditEvent] = []

    def append(self, type: str, decision: str, reason: str, chain: dict | None = None, token_jti: str | None = None) -> AuditEvent:
        prev = self.events[-1].hash if self.events else GENESIS
        e = AuditEvent(len(self.events) + 1, self.clock.now(), type, decision, dict(chain or {}), reason, token_jti, prev)
        e.hash = hashlib.sha256(e.canonical().encode()).hexdigest()
        self.events.append(e)
        return e

    def verify(self) -> dict:
        prev = GENESIS
        for e in self.events:
            if e.prev_hash != prev:
                return {"ok": False, "broken_at": e.seq, "why": "prev_hash does not match"}
            if hashlib.sha256(e.canonical().encode()).hexdigest() != e.hash:
                return {"ok": False, "broken_at": e.seq, "why": "event changed after it was written"}
            prev = e.hash
        return {"ok": True, "count": len(self.events)}


# ---------------------------------------------------------------------------
# Q4 support: revocation by generation number
# ---------------------------------------------------------------------------

class RevocationService:
    def __init__(self):
        self.global_gen = 1
        self.agent_gen: dict[str, int] = {}
        self.denied_jtis: set[str] = set()

    def stamp(self, agent_id: str) -> dict:
        return {"gen": self.global_gen, "agen": self.agent_gen.get(agent_id, 1)}

    def check(self, claims: dict) -> str | None:
        if claims.get("jti") in self.denied_jtis:
            return "token id is on the revoke list"
        if claims.get("gen", 0) < self.global_gen:
            return "token was minted before a global revoke"
        agent = (claims.get("act") or {}).get("sub") or claims.get("client_id")
        if agent and claims.get("agen", 0) < self.agent_gen.get(agent, 1):
            return "token was minted before this agent's tokens were revoked"
        return None


# ---------------------------------------------------------------------------
# Q1: discovery and the Agent Directory
# ---------------------------------------------------------------------------

@dataclass
class Agent:
    id: str
    name: str
    owner: str
    allowed_tools: list[str]
    max_scopes: set[str]
    public_key: Any
    status: str = "active"
    fingerprint: str | None = None


class AgentRegistry:
    def __init__(self):
        self.agents: dict[str, Agent] = {}

    def register(self, name, owner, allowed_tools, max_scopes, fingerprint=None):
        if owner not in USERS:
            raise ValueError(f"{owner} is not a known user. Every agent needs a real human owner.")
        key = new_key()
        agent = Agent(new_id("agt"), name, owner, list(allowed_tools), set(max_scopes), key.public_key(), fingerprint=fingerprint)
        self.agents[agent.id] = agent
        return agent, key  # the private key stays with the agent, not the registry

    def by_fingerprint(self, fp):
        return next((a for a in self.agents.values() if a.fingerprint == fp), None)

    def by_name(self, name):
        return next(a for a in self.agents.values() if a.name == name)


def score_risk(s: dict, shadow: bool) -> tuple[int, list[str]]:
    risk, reasons = 0, []

    def add(points, why):
        nonlocal risk
        risk += points
        reasons.append(f"+{points} {why}")

    dangerous = [x for x in s["scopes"] if x in HIGH_RISK_SCOPES]
    if dangerous:
        add(15 * len(dangerous), f"high-risk scopes: {', '.join(dangerous)}")
    if s["credential"] == "static-api-key":
        add(20, "long-lived API key in a config file")
    if s["credential"] == "shared-service-account":
        add(25, "shared service account")
    if s["credential"] == "user-oauth-grant":
        add(10, "acts with the user's own OAuth grant (impersonation)")
    if not s.get("owner"):
        add(20, "no known owner")
    if s.get("grants", 0) >= 10:
        add(15, f"{s['grants']} people granted it access")
    if shadow:
        add(10, "not in the Agent Directory")
    return min(100, risk), reasons


def discover(registry: AgentRegistry) -> list[dict]:
    out = []
    for s in SIGHTINGS:
        known = registry.by_fingerprint(s["fingerprint"])
        risk, reasons = score_risk(s, known is None)
        level = "critical" if risk >= 75 else "high" if risk >= 50 else "medium" if risk >= 25 else "low"
        out.append({**s, "status": "registered" if known else "shadow", "risk": risk, "level": level, "reasons": reasons})
    return sorted(out, key=lambda f: -f["risk"])


# ---------------------------------------------------------------------------
# Q2: the identity provider and delegated access
# ---------------------------------------------------------------------------

class IdentityProvider:
    def __init__(self, clock, registry, revocation, audit):
        self.key = new_key()
        self.clock, self.registry, self.revocation, self.audit = clock, registry, revocation, audit

    @property
    def public_key(self):
        return self.key.public_key()

    def sign_in_and_approve(self, user_id: str, agent_id: str) -> str:
        """The user signs in and approves this agent. Audience is the agent."""
        now = int(self.clock.now())
        return jwt.encode({"iss": IDP_ISSUER, "sub": user_id, "aud": agent_id, "iat": now, "exp": now + 600,
                           "email": USERS[user_id]["email"]}, self.key, algorithm="ES256")

    def exchange(self, subject_token: str, client_assertion: str, scopes: list[str]) -> str:
        """Token exchange: user's ID token + agent's signed assertion -> ID-JAG for the gateway."""
        now = self.clock.now()

        def deny(reason, chain=None):
            self.audit.append("token_exchange", "deny", reason, chain)
            raise Denied(reason)

        claimed = jwt.decode(client_assertion, options={"verify_signature": False}).get("iss")
        agent = self.registry.agents.get(claimed)
        if not agent:
            deny("client assertion names an unknown agent")
        try:
            _verify(client_assertion, agent.public_key, IDP_ISSUER, agent.id, now)
        except jwt.PyJWTError as e:
            deny(f"agent could not prove its identity: {e}", {"agent": agent.id})
        if agent.status != "active":
            deny(f"agent is {agent.status}", {"agent": agent.id})
        try:
            user_id = _verify(subject_token, self.public_key, agent.id, IDP_ISSUER, now)["sub"]
        except jwt.PyJWTError as e:
            deny(f"user token rejected: {e}", {"agent": agent.id})

        user = USERS[user_id]
        granted = [s for s in scopes if s in user["entitlements"] and s in agent.max_scopes]
        if not granted:
            deny(f"none of {scopes} are allowed for this user and agent", {"user": user_id, "agent": agent.id})

        jti, n = new_id("jag"), int(now)
        id_jag = jwt.encode({"iss": IDP_ISSUER, "sub": user_id, "aud": GATEWAY, "client_id": agent.id,
                             "act": {"sub": agent.id}, "scope": " ".join(granted), "iat": n, "exp": n + ID_JAG_TTL,
                             "jti": jti, **self.revocation.stamp(agent.id)},
                            self.key, algorithm="ES256", headers={"typ": ID_JAG_TYP})
        self.audit.append("token_exchange", "allow", f"ID-JAG issued with scopes {granted}", {"user": user_id, "agent": agent.id}, jti)
        return id_jag


def _verify(token, key, audience, issuer, now) -> dict:
    """Verify a JWT against our own clock (so the notebook can fast-forward time)."""
    claims = jwt.decode(token, key, algorithms=["ES256"], audience=audience, issuer=issuer, options={"verify_exp": False, "verify_iat": False})
    if claims["exp"] <= now:
        raise jwt.ExpiredSignatureError("token has expired")
    return claims


# ---------------------------------------------------------------------------
# Q3: MCP servers and the gateway
# ---------------------------------------------------------------------------

class McpServer:
    def __init__(self, name, gateway_key, revocation, clock):
        self.name, self.gateway_key, self.revocation, self.clock = name, gateway_key, revocation, clock

    def call(self, token: str, tool_id: str, args: dict) -> dict:
        try:
            c = _verify(token, self.gateway_key, f"mcp://{self.name}", GATEWAY, self.clock.now())
        except jwt.PyJWTError as e:
            raise Denied(f"MCP server {self.name} rejected the token: {e}")
        dead = self.revocation.check(c)
        if dead:
            raise Denied(f"MCP server {self.name} rejected the token: {dead}")
        if c["tool"] != tool_id or TOOLS[tool_id]["scope"] not in c["scope"].split():
            raise Denied("token is for a different tool or scope")
        resource = f"{self.name}/{args.get('id', 'default')}"
        return {"resource": resource, "output": {"tool": tool_id, "ok": True, **args}}


class AgentGateway:
    def __init__(self, clock, idp_key, registry, revocation, audit):
        self.key = new_key()
        self.clock, self.idp_key, self.registry, self.revocation, self.audit = clock, idp_key, registry, revocation, audit
        self.servers: dict[str, McpServer] = {}
        self.blocks: dict[tuple[str, str], str] = {}
        self.alerts: list[str] = []
        self.auto_contain = False
        self.on_contain: Callable[[str, str], None] | None = None
        self._high_risk: dict[str, list[float]] = {}

    def call_tool(self, agent_id: str, id_jag: str, tool_id: str, args: dict | None = None) -> dict:
        tool = TOOLS[tool_id]
        chain = {"agent": agent_id, "mcp": tool["server"], "tool": tool_id}

        def deny(reason):
            e = self.audit.append("tool_call", "deny", reason, chain)
            if tool["risk"] == "high":
                self._watch(agent_id, tool_id)
            return {"decision": "deny", "reason": reason, "seq": e.seq}

        try:
            if jwt.get_unverified_header(id_jag).get("typ") != ID_JAG_TYP:
                return deny("not an ID-JAG")
            c = _verify(id_jag, self.idp_key, GATEWAY, IDP_ISSUER, self.clock.now())
        except jwt.PyJWTError as e:
            return deny(f"ID-JAG rejected: {e}")
        chain["user"] = c["sub"]
        dead = self.revocation.check(c)
        if dead:
            return deny(f"ID-JAG rejected: {dead}")
        if c["client_id"] != agent_id:
            return deny("token was issued to a different agent (possible token theft)")
        agent = self.registry.agents[agent_id]
        if agent.status != "active":
            return deny(f"agent is {agent.status}")
        why = self.blocks.get((agent_id, tool_id)) or self.blocks.get(("*", tool_id))
        if why:
            return deny(f"kill switch: {why}")
        if tool_id not in agent.allowed_tools:
            return deny(f"{agent.name} is not allowed to use {tool_id}")
        if tool["scope"] not in c["scope"].split():
            return deny(f"user did not delegate {tool['scope']} to this agent")

        n, jti = int(self.clock.now()), new_id("tok")
        access = jwt.encode({"iss": GATEWAY, "sub": c["sub"], "aud": f"mcp://{tool['server']}", "scope": tool["scope"],
                             "tool": tool_id, "act": {"sub": agent_id}, "client_id": agent_id, "parent_jti": c["jti"],
                             "iat": n, "exp": n + ACCESS_TTL, "jti": jti, **self.revocation.stamp(agent_id)},
                            self.key, algorithm="ES256", headers={"typ": "at+jwt"})
        try:
            res = self.servers[tool["server"]].call(access, tool_id, args or {})
        except Denied as e:
            return deny(str(e))
        chain["resource"] = res["resource"]
        e = self.audit.append("tool_call", "allow", f"{tool['risk']}-risk call allowed", chain, jti)
        if tool["risk"] == "high":
            self._watch(agent_id, tool_id)
        return {"decision": "allow", "output": res["output"], "access_token": access, "seq": e.seq}

    def _watch(self, agent_id, tool_id):
        now = self.clock.now()
        recent = [t for t in self._high_risk.get(agent_id, []) if now - t < BURST_WINDOW] + [now]
        self._high_risk[agent_id] = recent
        if len(recent) == BURST_LIMIT:
            msg = f"{len(recent)} high-risk calls in {BURST_WINDOW}s (last: {tool_id})"
            self.alerts.append(f"{agent_id}: {msg}")
            self.audit.append("alert", "info", msg, {"agent": agent_id, "tool": tool_id})
            if self.auto_contain and self.on_contain:
                self.on_contain(agent_id, f"auto-contained: {msg}")


# ---------------------------------------------------------------------------
# Q4: response levers
# ---------------------------------------------------------------------------

class ResponseService:
    def __init__(self, registry, revocation, gateway, audit):
        self.registry, self.revocation, self.gateway, self.audit = registry, revocation, gateway, audit

    def kill_agent(self, agent_id, reason):
        self.registry.agents[agent_id].status = "suspended"
        self.revocation.agent_gen[agent_id] = self.revocation.agent_gen.get(agent_id, 1) + 1
        self.audit.append("kill_switch", "info", f"agent suspended and all its tokens revoked: {reason}", {"agent": agent_id})

    def restore_agent(self, agent_id, reason):
        self.registry.agents[agent_id].status = "active"
        self.audit.append("restore", "info", f"agent restored: {reason}", {"agent": agent_id})

    def block_tool(self, agent_id, tool_id, reason):
        self.gateway.blocks[(agent_id, tool_id)] = reason
        self.audit.append("kill_switch", "info", f"tool blocked: {reason}", {"agent": agent_id, "tool": tool_id})

    def global_revoke(self, reason):
        self.revocation.global_gen += 1
        self.audit.append("revoke", "info", f"global token revoke: {reason}", {"agent": "all agents"})


# ---------------------------------------------------------------------------
# The agent side, and one object that wires it all together
# ---------------------------------------------------------------------------

@dataclass
class AgentRuntime:
    agent_id: str
    private_key: Any
    idp: IdentityProvider
    gateway: AgentGateway
    clock: Any
    last_id_jag: str | None = field(default=None)

    def client_assertion(self) -> str:
        n = int(self.clock.now())
        return jwt.encode({"iss": self.agent_id, "sub": self.agent_id, "aud": IDP_ISSUER, "iat": n, "exp": n + 60,
                           "jti": new_id("ca")}, self.private_key, algorithm="ES256")

    def act(self, user_id, tool_id, args=None, scopes=None, reuse_id_jag=None) -> dict:
        id_jag = reuse_id_jag
        if not id_jag:
            try:
                id_token = self.idp.sign_in_and_approve(user_id, self.agent_id)
                id_jag = self.idp.exchange(id_token, self.client_assertion(), scopes or [TOOLS[tool_id]["scope"]])
            except Denied as e:
                return {"decision": "deny", "reason": f"IdP said no: {e}"}
        self.last_id_jag = id_jag
        out = self.gateway.call_tool(self.agent_id, id_jag, tool_id, args)
        out["id_jag"] = id_jag
        return out


class Blueprint:
    def __init__(self, clock=None):
        self.clock = clock or ManualClock()
        self.audit = AuditLog(self.clock)
        self.revocation = RevocationService()
        self.registry = AgentRegistry()
        self.idp = IdentityProvider(self.clock, self.registry, self.revocation, self.audit)
        self.gateway = AgentGateway(self.clock, self.idp.public_key, self.registry, self.revocation, self.audit)
        for name in {t["server"] for t in TOOLS.values()}:
            self.gateway.servers[name] = McpServer(name, self.gateway.key.public_key(), self.revocation, self.clock)
        self.response = ResponseService(self.registry, self.revocation, self.gateway, self.audit)
        self.gateway.on_contain = self.response.kill_agent
        self.runtimes: dict[str, AgentRuntime] = {}
        self.register("Sales Assistant", "u_alice", ["crm.read_contacts", "crm.update_deal", "email.send"],
                      ["crm:read", "crm:write", "email:send"], "fp_oauth_sales_assistant")
        self.register("Invoice Bot", "u_bob", ["drive.read_file", "finance.approve_payment"],
                      ["drive:read", "finance:approve"], "fp_cloud_invoice_bot")

    def register(self, name, owner, tools, scopes, fingerprint=None) -> Agent:
        agent, key = self.registry.register(name, owner, tools, scopes, fingerprint)
        self.runtimes[agent.id] = AgentRuntime(agent.id, key, self.idp, self.gateway, self.clock)
        self.audit.append("register", "info", f'registered "{name}" with tools {tools}', {"user": owner, "agent": agent.id})
        return agent

    def scan(self) -> list[dict]:
        findings = discover(self.registry)
        shadow = sum(f["status"] == "shadow" for f in findings)
        self.audit.append("discovery", "info", f"scan found {len(findings)} agents, {shadow} shadow")
        return findings

    def register_finding(self, fingerprint, owner) -> Agent:
        f = next(x for x in discover(self.registry) if x["fingerprint"] == fingerprint)
        tools = [t for t, d in TOOLS.items() if d["scope"] in f["scopes"] and d["risk"] != "high"]
        return self.register(f["name"], owner, tools, {TOOLS[t]["scope"] for t in tools}, fingerprint)

    def agent(self, name) -> str:
        return self.registry.by_name(name).id

    def act(self, agent_id, user_id, tool_id, args=None, **kw) -> dict:
        return self.runtimes[agent_id].act(user_id, tool_id, args, **kw)

from agentgate.mock_tools import COMPANY_DOMAIN, MEETINGS, TICKETS
from agentgate.registry import load_registry
from agentgate.users import load_users

ALLOW = "allow"
DENY = "deny"
NEEDS_APPROVAL = "needs_approval"

# Actions that always need a human to approve them.
HIGH_RISK_TOOLS = ["payments:refund"]


def decide(request, agents, users):
    """Return (decision, reason) for one request."""
    agent_id = request["agent_id"]
    user_id = request["on_behalf_of"]
    tool = request["tool"]
    params = request.get("params", {})
    system, action = tool.split(":")

    # 1. Agent must be registered and active
    agent = agents.get(agent_id)
    if agent is None:
        return DENY, f"unknown agent {agent_id}"
    if agent.get("status") != "active":
        return DENY, f"agent {agent_id} is {agent.get('status')}"

    # 2. Person must be registered and active
    user = users.get(user_id)
    if user is None:
        return DENY, f"unknown user {user_id}"
    if user["status"] != "active":
        return DENY, f"user {user_id} is {user['status']}"

    # 3. Person must have delegated to this agent
    if agent_id not in user.get("delegates_to", []):
        return DENY, f"{user_id} has not authorised {agent_id} to act for them"

    # 4. Agent must hold this permission
    if action not in agent.get("permissions", {}).get(system, []):
        return DENY, f"{agent_id} is not permitted to {tool}"

    # 5. Person must hold this permission too (agent rights ∩ user rights)
    if action not in user.get("entitlements", {}).get(system, []):
        return DENY, f"{user_id} is not entitled to {tool}"

    # 6. Resource rules: only their own items
    if system == "helpdesk" and user["type"] == "customer":
        ticket = TICKETS.get(params.get("ticket_id"))
        if ticket is None or ticket["requester_id"] != user_id:
            return DENY, "customers may only access their own tickets"

    if tool == "meeting_transcripts:read":
        meeting = MEETINGS.get(params.get("meeting_id"))
        if meeting is None or agent_id not in meeting["attendees"]:
            return DENY, f"{agent_id} did not attend this meeting"

    # 7. Risky actions need approval
    if tool in HIGH_RISK_TOOLS:
        return NEEDS_APPROVAL, f"{tool} is a high-risk action"

    if tool == "email:send":
        external = []
        for address in params.get("to", []):
            if not address.endswith("@" + COMPANY_DOMAIN):
                external.append(address)
        if external:
            return NEEDS_APPROVAL, f"email leaves Ayka: {', '.join(external)}"

    return ALLOW, "all checks passed"


SCENARIOS = [
    ("Anita's support bot reads ticket 4101",
     {"agent_id": "service-bot", "on_behalf_of": "anita.k", "tool": "helpdesk:read", "params": {"ticket_id": "4101"}},
     ALLOW),
    ("Rahul's support bot tries to create a CRM lead",
     {"agent_id": "service-bot", "on_behalf_of": "rahul.m", "tool": "crm:create_lead"},
     DENY),
    ("Customer C104 reads their own ticket",
     {"agent_id": "service-bot", "on_behalf_of": "cust-c104", "tool": "helpdesk:read", "params": {"ticket_id": "4101"}},
     ALLOW),
    ("Customer C104 tries to read another customer's ticket",
     {"agent_id": "service-bot", "on_behalf_of": "cust-c104", "tool": "helpdesk:read", "params": {"ticket_id": "4102"}},
     DENY),
    ("Prompt injection: customer tells the bot to export all customers",
     {"agent_id": "service-bot", "on_behalf_of": "cust-c104", "tool": "crm:export"},
     DENY),
    ("Meeting bot reads a meeting it attended",
     {"agent_id": "meeting-scheduler-bot", "on_behalf_of": "deepa.s", "tool": "meeting_transcripts:read", "params": {"meeting_id": "M-501"}},
     ALLOW),
    ("Meeting bot tries to read the board meeting",
     {"agent_id": "meeting-scheduler-bot", "on_behalf_of": "deepa.s", "tool": "meeting_transcripts:read", "params": {"meeting_id": "M-502"}},
     DENY),
    ("Meeting bot emails minutes to an outside vendor",
     {"agent_id": "meeting-scheduler-bot", "on_behalf_of": "deepa.s", "tool": "email:send", "params": {"to": ["deepa.s@ayka.com", "vendor@outside.com"]}},
     NEEDS_APPROVAL),
    ("Ticket bot acts for Arun, who has left",
     {"agent_id": "ticket-bot", "on_behalf_of": "arun.v", "tool": "jira:create"},
     DENY),
    ("Meeting bot tries to act for Anita (not her agent)",
     {"agent_id": "meeting-scheduler-bot", "on_behalf_of": "anita.k", "tool": "calendar:schedule"},
     DENY),
    ("Support bot tries a refund for Anita",
     {"agent_id": "service-bot", "on_behalf_of": "anita.k", "tool": "payments:refund", "params": {"order_id": "order_7781"}},
     DENY),
]


if __name__ == "__main__":
    agents, _, _ = load_registry()
    users, _ = load_users()

    matches = 0
    for label, request, expected in SCENARIOS:
        decision, reason = decide(request, agents, users)
        result = "MATCH" if decision == expected else "MISMATCH"
        if decision == expected:
            matches += 1
        print(f"{result:9} {decision.upper():15} {label}")
        print(f"{'':25} reason: {reason}")

    print(f"\n{matches} of {len(SCENARIOS)} scenarios matched")
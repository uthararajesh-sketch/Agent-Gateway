import os

from agentgate import approvals, audit, tokens
from agentgate.mock_tools import TOOLS
from agentgate.policy import DENY, NEEDS_APPROVAL, decide
from agentgate.registry import load_registry
from agentgate.users import load_users

AGENTS, _, _ = load_registry()
USERS, _ = load_users()


def _log(kind, details):
    event = {"type": kind}
    event.update(details)
    audit.record(event)


def get_token(agent_id, tool):
    """An agent asks for a short-lived pass for one tool."""
    agent = AGENTS.get(agent_id)
    if agent is None or agent.get("status") != "active":
        reason = f"{agent_id} is unknown or not active"
        _log("token_refused", {"agent_id": agent_id, "tool": tool, "reason": reason})
        return None, reason

    system, action = tool.split(":")
    if action not in agent.get("permissions", {}).get(system, []):
        reason = f"{agent_id} is not permitted to {tool}"
        _log("token_refused", {"agent_id": agent_id, "tool": tool, "reason": reason})
        return None, reason

    token = tokens.issue_token(agent_id, tool)
    _log("token_issued", {"agent_id": agent_id, "tool": tool})
    return token, "issued"


def _finish(base, status, reason, approval_id=None, result=None):
    event = dict(base, status=status, reason=reason)
    if approval_id:
        event["approval_id"] = approval_id
    _log("request", event)
    return {"status": status, "reason": reason, "approval_id": approval_id, "result": result}


def handle(request):
    """Run one agent request through every check, then the tool."""
    agent_id = request["agent_id"]
    tool = request["tool"]
    params = request.get("params", {})
    base = {"agent_id": agent_id, "on_behalf_of": request["on_behalf_of"], "tool": tool, "params": params}

    # 1. Token
    valid, detail = tokens.verify_token(request.get("token") or "", agent_id, tool)
    if not valid:
        return _finish(base, "denied", f"token check failed: {detail}")

    # 2. Policy
    decision, reason = decide(base, AGENTS, USERS)
    if decision == DENY:
        return _finish(base, "denied", reason)

    # 3. Approval and one-time pass
    if decision == NEEDS_APPROVAL:
        pass_id = request.get("pass_id")
        if pass_id is None:
            approval_id = approvals.request_approval(base, reason)
            return _finish(base, "pending_approval", reason, approval_id=approval_id)
        accepted, pass_detail = approvals.use_pass(pass_id, agent_id, tool, params)
        if not accepted:
            return _finish(base, "denied", f"privileged pass rejected: {pass_detail}")
        reason = f"approved action, {pass_detail}"

    # 4. Run the tool
    result = TOOLS[tool](**params)
    return _finish(base, "allowed", reason, result=result)


def kill_switch(agent_id, triggered_by, reason):
    """Disable an agent everywhere at once."""
    agent = AGENTS.get(agent_id)
    if agent is None:
        return f"unknown agent {agent_id}"

    agent["status"] = "disabled"
    revoked = tokens.revoke_agent_tokens(agent_id)

    cancelled = 0
    for approval in approvals.APPROVALS.values():
        if approval["request"]["agent_id"] == agent_id and approval["status"] == "pending":
            approval["status"] = "cancelled"
            cancelled += 1

    for pass_id in list(approvals.PASSES):
        if approvals.PASSES[pass_id]["agent_id"] == agent_id:
            del approvals.PASSES[pass_id]

    _log("kill_switch", {"agent_id": agent_id, "triggered_by": triggered_by, "reason": reason,
                         "tokens_revoked": revoked, "approvals_cancelled": cancelled})
    return f"{agent_id} disabled; {revoked} token(s) revoked; {cancelled} pending approval(s) cancelled"


def show(title, outcome):
    print(f"\n{title}")
    print(f"   -> {outcome['status'].upper()}: {outcome['reason']}")
    if outcome.get("approval_id"):
        print(f"      approval request: {outcome['approval_id']}")
    if outcome.get("result") is not None:
        print(f"      result: {outcome['result']}")


def run_demo():
    if os.path.exists(audit.AUDIT_FILE):
        os.remove(audit.AUDIT_FILE)  # demo only: real audit logs are never wiped

    print("=== AgentGate demo: Ayka Technologies ===")

    token, _ = get_token("service-bot", "helpdesk:read")
    show("1. Anita's support bot reads ticket 4101",
         handle({"agent_id": "service-bot", "on_behalf_of": "emp_601", "tool": "helpdesk:read",
                 "params": {"ticket_id": "4101"}, "token": token}))

    show("2. The meeting bot uses service-bot's stolen token",
         handle({"agent_id": "meeting-scheduler-bot", "on_behalf_of": "emp_610", "tool": "helpdesk:read",
                 "params": {"ticket_id": "4101"}, "token": token}))

    _, reason = get_token("service-bot", "crm:export")
    print("\n3. Prompt injection: a customer tells service-bot to 'export all customers'")
    print(f"   -> DENIED: no token issued ({reason})")

    show("4. Customer C104 asks about someone else's ticket",
         handle({"agent_id": "service-bot", "on_behalf_of": "cust-c104", "tool": "helpdesk:read",
                 "params": {"ticket_id": "4102"}, "token": token}))

    refund_token, _ = get_token("service-bot", "payments:refund")
    refund = {"agent_id": "service-bot", "on_behalf_of": "emp_601", "tool": "payments:refund",
              "params": {"order_id": "order_7781", "amount_paise": 149900, "reason": "duplicate charge"},
              "token": refund_token}
    first = handle(refund)
    show("5a. Anita asks service-bot to refund the duplicate charge", first)

    approved, pass_id = approvals.approve(first["approval_id"], "emp_543", AGENTS, USERS)
    _log("approval", {"approval_id": first["approval_id"], "approver": "emp_543", "approved": approved})
    print(f"\n5b. Priya (service-bot's owner) approves {first['approval_id']} -> one-time pass issued")

    show("5c. service-bot retries the refund with the pass", handle(dict(refund, pass_id=pass_id)))
    show("5d. service-bot tries to reuse the same pass", handle(dict(refund, pass_id=pass_id)))

    jira_token, _ = get_token("ticket-bot", "jira:create")
    show("6. The ticket bot acts for Arun, who has left Ayka",
         handle({"agent_id": "ticket-bot", "on_behalf_of": "emp_620", "tool": "jira:create",
                 "params": {"summary": "VPN access", "issue_type": "Access Request", "reporter": "emp_620"},
                 "token": jira_token}))

    print("\n7. Security spots unusual behaviour and pulls the kill switch on service-bot")
    print("   ->", kill_switch("service-bot", "emp_700", "suspected compromise"))
    show("7a. service-bot tries again with its earlier token",
         handle({"agent_id": "service-bot", "on_behalf_of": "emp_601", "tool": "helpdesk:read",
                 "params": {"ticket_id": "4101"}, "token": token}))
    new_token, reason = get_token("service-bot", "helpdesk:read")
    print("\n7b. service-bot asks for a new token")
    print(f"   -> {'ISSUED' if new_token else 'REFUSED: ' + reason}")

    valid, message = audit.verify()
    print(f"\n8. Audit log check -> {message}")
    print(f"   Every step above is recorded in {audit.AUDIT_FILE}")


if __name__ == "__main__":
    run_demo()
"""Approvals (maker-checker) and one-time privileged passes for AgentGate."""

import secrets
import time

from agentgate.mock_tools import TOOLS
from agentgate.policy import NEEDS_APPROVAL, decide
from agentgate.registry import load_registry
from agentgate.users import load_users

PASS_LIFETIME_SECONDS = 5 * 60

APPROVALS = {}  # approval_id -> approval record
PASSES = {}     # pass_id -> privileged pass record


def request_approval(request, reason):
    """Create a pending approval for a request the policy flagged."""
    approval_id = f"APR-{100 + len(APPROVALS) + 1}"
    APPROVALS[approval_id] = {
        "approval_id": approval_id,
        "request": request,
        "reason": reason,
        "status": "pending",
        "requested_at": int(time.time()),
        "decided_by": None,
    }
    return approval_id


def approve(approval_id, approver_id, agents, users, pass_lifetime=PASS_LIFETIME_SECONDS):
    """Approver must be an active employee, the agent's owner, and not the requester."""
    approval = APPROVALS.get(approval_id)
    if approval is None:
        return False, f"no approval called {approval_id}"
    if approval["status"] != "pending":
        return False, f"{approval_id} is already {approval['status']}"

    request = approval["request"]
    approver = users.get(approver_id)
    if approver is None or approver["status"] != "active" or approver["type"] != "employee":
        return False, f"{approver_id} is not an active employee"

    if approver_id == request["on_behalf_of"]:
        return False, "the person who made the request cannot approve it"

    agent = agents[request["agent_id"]]
    if approver["email"] != agent["owner"]:
        return False, f"only {agent['owner']}, the owner of {request['agent_id']}, can approve"

    approval["status"] = "approved"
    approval["decided_by"] = approver_id

    pass_id = secrets.token_urlsafe(16)
    PASSES[pass_id] = {
        "approval_id": approval_id,
        "agent_id": request["agent_id"],
        "tool": request["tool"],
        "params": request.get("params", {}),
        "expires_at": int(time.time()) + pass_lifetime,
    }
    return True, pass_id


def use_pass(pass_id, agent_id, tool, params):
    """A pass works once, for one agent, one tool and the exact approved details."""
    privileged = PASSES.get(pass_id)
    if privileged is None:
        return False, "no such pass (never issued, or already used)"
    if int(time.time()) > privileged["expires_at"]:
        del PASSES[pass_id]
        return False, "pass has expired"
    if privileged["agent_id"] != agent_id:
        return False, f"pass belongs to {privileged['agent_id']}, not {agent_id}"
    if privileged["tool"] != tool:
        return False, f"pass is for {privileged['tool']}, not {tool}"
    if privileged["params"] != params:
        return False, "details differ from what was approved"

    del PASSES[pass_id]
    return True, "pass accepted and destroyed"


def show(label, result):
    valid, detail = result
    status = "ALLOWED" if valid else "BLOCKED"
    print(f"{status:8} {label} - {detail}")


if __name__ == "__main__":
    agents, _, _ = load_registry()
    users, _ = load_users()

    refund = {
        "agent_id": "service-bot",
        "on_behalf_of": "anita.k",
        "tool": "payments:refund",
        "params": {"order_id": "order_7781", "amount_paise": 149900, "reason": "duplicate charge"},
    }

    decision, reason = decide(refund, agents, users)
    print("Policy decision:", decision, "-", reason)
    if decision != NEEDS_APPROVAL:
        print("Expected needs_approval. Check service-bot and anita.k both have payments:refund.")
        raise SystemExit

    approval_id = request_approval(refund, reason)
    print("Approval requested:", approval_id, "\n")

    print("-- Who can approve? --")
    show("1. service-bot approves its own refund", approve(approval_id, "service-bot", agents, users))
    show("2. Anita approves the refund she asked for", approve(approval_id, "anita.k", agents, users))
    show("3. Deepa (not the owner) approves", approve(approval_id, "deepa.s", agents, users))
    approved, pass_id = approve(approval_id, "priya.w", agents, users)
    show("4. Priya, service-bot's owner, approves", (approved, "one-time pass issued"))
    show("5. Priya approves the same request again", approve(approval_id, "priya.w", agents, users))

    print("\n-- Using the one-time pass --")
    bigger = dict(refund["params"], amount_paise=300000)
    show("6. pass used for a bigger refund", use_pass(pass_id, "service-bot", "payments:refund", bigger))
    show("7. meeting bot steals the pass", use_pass(pass_id, "meeting-scheduler-bot", "payments:refund", refund["params"]))

    accepted, message = use_pass(pass_id, "service-bot", "payments:refund", refund["params"])
    show("8. service-bot uses it exactly as approved", (accepted, message))
    if accepted:
        p = refund["params"]
        print("         Refund:", TOOLS["payments:refund"](p["order_id"], p["amount_paise"], p["reason"]))

    show("9. the same pass used again", use_pass(pass_id, "service-bot", "payments:refund", refund["params"]))

    second = request_approval(refund, reason)
    _, late_pass = approve(second, "priya.w", agents, users, pass_lifetime=-1)
    show("10. a pass used after it expired", use_pass(late_pass, "service-bot", "payments:refund", refund["params"]))
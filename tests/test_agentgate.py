import json

import pytest

from agentgate import approvals, audit, gateway, tokens
from agentgate.mock_tools import ORDERS
from agentgate.policy import ALLOW, DENY, NEEDS_APPROVAL, decide
from agentgate.registry import load_registry
from agentgate.review import build_review
from agentgate.users import check_delegations, check_owners


@pytest.fixture(autouse=True)
def clean_room(tmp_path, monkeypatch):
    """Before every test: fresh agents, no approvals or revocations, and a temporary audit log."""
    monkeypatch.setattr(audit, "AUDIT_FILE", str(tmp_path / "audit.jsonl"))
    gateway.AGENTS, _, _ = load_registry()
    approvals.APPROVALS.clear()
    approvals.PASSES.clear()
    tokens.REVOKED.clear()
    ORDERS["order_7781"]["refunded_paise"] = 0


# ---------- Helpers ----------

TEST_AGENT = {
    "agent_id": "test-bot", "owner": "priya.warrior@ayka.com", "purpose": "testing",
    "permissions": {"helpdesk": ["read"]}, "risk_tier": "low",
    "certified_on": "2026-12-01", "status": "active",
}

REFUND = {"order_id": "order_7781", "amount_paise": 149900, "reason": "duplicate charge"}


def write_agents(tmp_path, agents):
    path = tmp_path / "agents.json"
    path.write_text(json.dumps(agents), encoding="utf-8")
    return str(path)


def policy(agent_id, user_id, tool, params=None):
    request = {"agent_id": agent_id, "on_behalf_of": user_id, "tool": tool, "params": params or {}}
    return decide(request, gateway.AGENTS, gateway.USERS)[0]


def request(agent_id, user_id, tool, params=None, token=None, pass_id=None):
    if token is None:
        token, _ = gateway.get_token(agent_id, tool)
    req = {"agent_id": agent_id, "on_behalf_of": user_id, "tool": tool, "params": params or {}, "token": token}
    if pass_id:
        req["pass_id"] = pass_id
    return req


def pending_refund():
    outcome = gateway.handle(request("service-bot", "emp_601", "payments:refund", REFUND))
    assert outcome["status"] == "pending_approval"
    return outcome["approval_id"]


# ---------- Registry ----------

def test_registry_rejects_agent_without_owner(tmp_path):
    approved, rejected, _ = load_registry(write_agents(tmp_path, [dict(TEST_AGENT, owner="")]))
    assert "test-bot" not in approved
    assert "owner" in rejected[0]["missing"]


def test_registry_flags_overdue_certification(tmp_path):
    approved, _, overdue = load_registry(write_agents(tmp_path, [dict(TEST_AGENT, certified_on="2020-01-01")]))
    assert "test-bot" in approved
    assert overdue[0]["agent_id"] == "test-bot"


# ---------- User directory ----------

def test_owner_using_own_agent_is_sod_conflict():
    agents = {"service-bot": {"owner": "priya.warrior@ayka.com"}}
    users = {"emp_543": {"user_id": "emp_543", "email": "priya.warrior@ayka.com", "delegates_to": ["service-bot"]}}
    assert any("SoD" in issue for issue in check_delegations(users, agents))


def test_owner_who_left_orphans_the_agent():
    agents = {"service-bot": {"owner": "priya.warrior@ayka.com"}}
    users = {"emp_543": {"user_id": "emp_543", "email": "priya.warrior@ayka.com", "status": "terminated", "type": "employee"}}
    assert any("orphaned" in issue for issue in check_owners(users, agents))


# ---------- Tokens ----------

def test_token_works_only_for_its_agent_and_tool():
    token = tokens.issue_token("service-bot", "helpdesk:read")
    assert tokens.verify_token(token, "service-bot", "helpdesk:read")[0] is True
    assert tokens.verify_token(token, "service-bot", "crm:export")[0] is False
    assert tokens.verify_token(token, "meeting-scheduler-bot", "helpdesk:read")[0] is False


def test_edited_token_is_rejected():
    token = tokens.issue_token("service-bot", "helpdesk:read")
    details, signature = token.split(".")
    forged = tokens._encode(dict(tokens._decode(details), tool="crm:export")) + "." + signature
    valid, reason = tokens.verify_token(forged, "service-bot", "crm:export")
    assert valid is False
    assert "signature" in reason


def test_expired_token_is_rejected():
    token = tokens.issue_token("service-bot", "helpdesk:read", lifetime=-1)
    valid, reason = tokens.verify_token(token, "service-bot", "helpdesk:read")
    assert valid is False
    assert "expired" in reason


# ---------- Policy ----------

def test_agent_cannot_exceed_the_user_it_serves():
    assert policy("service-bot", "emp_876", "crm:create_lead") == DENY


def test_customer_sees_only_their_own_ticket():
    assert policy("service-bot", "cust-c104", "helpdesk:read", {"ticket_id": "4101"}) == ALLOW
    assert policy("service-bot", "cust-c104", "helpdesk:read", {"ticket_id": "4102"}) == DENY


def test_meeting_bot_reads_only_meetings_it_attended():
    assert policy("meeting-scheduler-bot", "emp_610", "meeting_transcripts:read", {"meeting_id": "M-501"}) == ALLOW
    assert policy("meeting-scheduler-bot", "emp_610", "meeting_transcripts:read", {"meeting_id": "M-502"}) == DENY


def test_no_agent_can_act_for_a_leaver():
    assert policy("ticket-bot", "emp_620", "jira:create") == DENY


def test_external_email_needs_approval():
    assert policy("meeting-scheduler-bot", "emp_610", "email:send", {"to": ["vendor@outside.com"]}) == NEEDS_APPROVAL


# ---------- Approvals ----------

def test_only_the_agent_owner_can_approve():
    approval_id = pending_refund()
    assert approvals.approve(approval_id, "service-bot", gateway.AGENTS, gateway.USERS)[0] is False
    assert approvals.approve(approval_id, "emp_601", gateway.AGENTS, gateway.USERS)[0] is False
    assert approvals.approve(approval_id, "emp_610", gateway.AGENTS, gateway.USERS)[0] is False
    assert approvals.approve(approval_id, "emp_543", gateway.AGENTS, gateway.USERS)[0] is True


def test_approved_refund_runs_exactly_once_for_exact_amount():
    approval_id = pending_refund()
    _, pass_id = approvals.approve(approval_id, "emp_543", gateway.AGENTS, gateway.USERS)
    bigger = dict(REFUND, amount_paise=300000)
    assert gateway.handle(request("service-bot", "emp_601", "payments:refund", bigger, pass_id=pass_id))["status"] == "denied"
    assert gateway.handle(request("service-bot", "emp_601", "payments:refund", REFUND, pass_id=pass_id))["status"] == "allowed"
    assert gateway.handle(request("service-bot", "emp_601", "payments:refund", REFUND, pass_id=pass_id))["status"] == "denied"


# ---------- Gateway ----------

def test_prompt_injection_cannot_get_an_export_token():
    token, reason = gateway.get_token("service-bot", "crm:export")
    assert token is None
    assert "not permitted" in reason


def test_kill_switch_stops_the_agent_immediately():
    token, _ = gateway.get_token("service-bot", "helpdesk:read")
    gateway.kill_switch("service-bot", "emp_700", "test")
    outcome = gateway.handle(request("service-bot", "emp_601", "helpdesk:read", {"ticket_id": "4101"}, token=token))
    assert outcome["status"] == "denied"
    assert gateway.get_token("service-bot", "helpdesk:read")[0] is None


# ---------- Audit ----------

def test_audit_log_detects_tampering():
    gateway.handle(request("service-bot", "emp_601", "helpdesk:read", {"ticket_id": "4101"}))
    assert audit.verify()[0] is True
    entries = audit.read_log()
    entries[-1]["event"]["status"] = "denied"
    audit.write_log(entries, audit.AUDIT_FILE)
    assert audit.verify()[0] is False


# ---------- Access review ----------

def test_review_reports_used_and_unused_access():
    gateway.handle(request("service-bot", "emp_601", "helpdesk:read", {"ticket_id": "4101"}))
    rows = build_review(gateway.AGENTS, gateway.USERS, audit.read_log())
    service = next(row for row in rows if row["agent_id"] == "service-bot")
    assert "helpdesk:read" in service["used"]
    assert "crm:create_lead" in service["unused"]
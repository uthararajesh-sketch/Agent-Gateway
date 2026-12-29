"""
AgentGate dashboard (Streamlit).

Big picture:
- This file is ONLY the screen. Every decision you see (allow, deny,
  needs approval, pass accepted or rejected) comes from the real gateway
  code in the agentgate/ folder. Nothing here re-implements the rules.
- The numbers on the Overview page are counted from the real audit log
  (logs/audit.jsonl), so they change as you use the dashboard.
- The only things hardcoded here are the sample inputs for each tool
  (ticket 4101, order_7781 and so on) and the attack scenarios, so you
  can demo quickly.

Run it from the project's top folder:
    python -m streamlit run app.py
"""

import csv
import importlib
import io
import os

import streamlit as st

from agentgate import approvals, audit, gateway, mock_tools, tokens
from agentgate.mock_tools import TOOLS, find_missing_tools
from agentgate.registry import load_registry
from agentgate.review import build_review, usage_from_log
from agentgate.users import check_delegations, check_owners

st.set_page_config(page_title="AgentGate", page_icon="🛡️", layout="wide")

AGENTS = gateway.AGENTS   # live agent records (the kill switch changes these)
USERS = gateway.USERS     # live user directory

if "passes" not in st.session_state:
    st.session_state.passes = {}     # approval_id -> one-time pass id
if "requests" not in st.session_state:
    st.session_state.requests = {}   # approval_id -> the original request


# ---------- Sample inputs for each tool (hardcoded demo data) ----------

SAMPLE_PARAMS = {
    "helpdesk:read": {"ticket_id": "4101"},
    "helpdesk:reply": {"ticket_id": "4101", "body": "We have refunded the duplicate charge.", "author": "service-bot"},
    "crm:create_lead": {"name": "Anand Rao", "company": "Rao Prints", "email": "anand@raoprints.in", "source": "support_chat"},
    "crm:export": {},
    "meeting_transcripts:read": {"meeting_id": "M-501"},
    "email:send": {"sender": "meeting-scheduler-bot", "to": ["deepa.s@ayka.com", "vendor@outside.com"],
                   "subject": "Minutes: Q1 launch planning", "body": "Summary and action items attached."},
    "calendar:schedule": {"organizer": "karthik.a", "title": "Vendor review", "attendees": ["karthik.a"],
                          "start": "2026-12-16T10:00", "end": "2026-12-16T11:00"},
    "jira:create": {"summary": "VPN access", "issue_type": "Access Request", "reporter": "emp_757"},
    "jira:read": {"key": "ITSM-141"},
    "jira:comment": {"key": "ITSM-141", "body": "Laptop approved by IT.", "author": "sales-bot"},
    "payments:refund": {"order_id": "order_7790", "amount_paise": 19900, "reason": "add-on cancelled within 24 hours"},
}


# ---------- The controls the gateway enforces ----------
# Each control is matched to the reason text your gateway code writes when it
# blocks something. "Expected" is the rule in plain words. Nothing here changes
# a decision; this only explains decisions the gateway already made.

CONTROLS = [
    # (id, name, what is expected, words that appear in the gateway's reason)
    ("C1", "Agent identity", "The agent is registered and active",
     ["unknown agent", "is unknown or not active", "is disabled"]),
    ("C2", "Token check", "A valid, unexpired, unaltered token issued to this agent for this exact tool",
     ["token check failed"]),
    ("C3", "Agent least privilege", "The action is in the agent's own granted permissions",
     ["is not permitted to"]),
    ("C4", "Active user (leavers)", "The person the agent acts for exists and is still active",
     ["unknown user", "is terminated"]),
    ("C5", "Delegation", "That person has delegated to this agent",
     ["has not authorised"]),
    ("C6", "User entitlement", "The person is entitled to the action too (agent rights ∩ user rights)",
     ["is not entitled to"]),
    ("C7", "Resource scope", "Only the caller's own records: own tickets, meetings the agent attended",
     ["may only access their own", "did not attend this meeting"]),
    ("C8", "One-time privileged pass", "An approved pass, unused and unexpired, for this agent, tool and exact details",
     ["privileged pass rejected"]),
    ("C9", "Approver rules (SoD)", "Approver is an active employee, the agent's owner, and not the requester",
     ["cannot approve", "can approve", "is not an active employee"]),
]

APPROVAL_CONTROLS = [
    ("A1", "High-risk action", "Refunds always need the agent owner's approval", ["high-risk action"]),
    ("A2", "Data leaving Ayka", "Email to anyone outside ayka.com needs the agent owner's approval", ["email leaves Ayka"]),
]


def match_control(reason, catalogue=CONTROLS):
    for control in catalogue:
        if any(words in reason for words in control[3]):
            return control
    return ("C?", "Other", "See the reason", [])


def blocked_events(entries):
    """Every blocked attempt in the audit log, whatever stage blocked it."""
    blocked = []
    for entry in entries:
        event = entry["event"]
        if event["type"] == "request" and event.get("status") == "denied":
            blocked.append((entry, event.get("agent_id", ""), event.get("on_behalf_of", ""), event.get("tool", ""),
                            event["reason"]))
        elif event["type"] == "token_refused":
            blocked.append((entry, event.get("agent_id", ""), "", event.get("tool", ""), event["reason"]))
        elif event["type"] == "approval_refused":
            request = approvals.APPROVALS.get(event["approval_id"], {}).get("request", {})
            blocked.append((entry, request.get("agent_id", ""), f"approver {event['approver']}",
                            request.get("tool", ""), event["reason"]))
    return blocked


# ---------- Helpers ----------

def send_request(agent_id, user_id, tool, params, pass_id=None):
    """Exactly what a real agent does: ask for a token, then send the request."""
    token, token_reason = gateway.get_token(agent_id, tool)
    if token is None:
        return {"status": "denied", "reason": f"no token issued: {token_reason}", "approval_id": None, "result": None}
    request = {"agent_id": agent_id, "on_behalf_of": user_id, "tool": tool, "params": params, "token": token}
    if pass_id:
        request["pass_id"] = pass_id
    outcome = gateway.handle(request)
    if outcome.get("approval_id"):
        st.session_state.requests[outcome["approval_id"]] = {"agent_id": agent_id, "on_behalf_of": user_id,
                                                             "tool": tool, "params": params}
    return outcome


def show_outcome(outcome):
    status = outcome["status"]
    if status == "allowed":
        st.success(f"ALLOWED: {outcome['reason']}")
    elif status == "pending_approval":
        st.warning(f"NEEDS APPROVAL ({outcome['approval_id']}): {outcome['reason']}")
    else:
        st.error(f"DENIED: {outcome['reason']}")
    if outcome.get("result") is not None:
        with st.expander("What the tool returned"):
            st.json(outcome["result"])


def user_label(user_id):
    user = USERS[user_id]
    return f"{user_id} · {user['email']} ({user.get('title', user['type'])}, {user['status']})"


def rupees(paise):
    return f"Rs {paise / 100:,.2f}"


def approve_and_log(approval_id, approver_id):
    ok, detail = approvals.approve(approval_id, approver_id, AGENTS, USERS)
    audit.record({"type": "approval" if ok else "approval_refused", "approval_id": approval_id,
                  "approver": approver_id, "approved": ok, "reason": "" if ok else detail})
    if ok:
        st.session_state.passes[approval_id] = detail
    return ok, detail


def reset_demo():
    """Start again: empty log, no tokens, approvals or passes, fresh tool data."""
    if os.path.exists(audit.AUDIT_FILE):
        os.remove(audit.AUDIT_FILE)   # demo only: real audit logs are never wiped
    tokens.ISSUED.clear()
    tokens.REVOKED.clear()
    approvals.APPROVALS.clear()
    approvals.PASSES.clear()
    importlib.reload(mock_tools)
    AGENTS.clear()
    AGENTS.update(load_registry()[0])
    st.session_state.passes = {}
    st.session_state.requests = {}


def run_sample_traffic():
    """A normal morning at Ayka, so the dashboard has something to show."""
    morning = [
        # Service bot: mostly reading and answering tickets, one small refund
        ("service-bot", "emp_601", "helpdesk:read", {"ticket_id": "4101"}),
        ("service-bot", "emp_601", "helpdesk:read", {"ticket_id": "4102"}),
        ("service-bot", "emp_601", "helpdesk:read", {"ticket_id": "4103"}),
        ("service-bot", "emp_601", "helpdesk:reply", {"ticket_id": "4102", "author": "service-bot",
                                                     "body": "Please use the reset link we just sent you."}),
        ("service-bot", "emp_543", "helpdesk:reply", {"ticket_id": "4103", "author": "service-bot",
                                                     "body": "We have cancelled the add-on."}),
        ("service-bot", "emp_601", "crm:create_lead", SAMPLE_PARAMS["crm:create_lead"]),
        ("service-bot", "emp_876", "crm:create_lead", {"name": "Lakshmi N", "company": "LN Exports",
                                                      "email": "lakshmi@lnexports.in", "source": "support_chat"}),
        ("service-bot", "emp_601", "payments:refund", SAMPLE_PARAMS["payments:refund"]),
        ("service-bot", "emp_601", "crm:export", {}),
        # Meeting bot
        ("meeting-scheduler-bot", "emp_432", "meeting_transcripts:read", {"meeting_id": "M-501"}),
        ("meeting-scheduler-bot", "emp_432", "calendar:schedule", SAMPLE_PARAMS["calendar:schedule"]),
        ("meeting-scheduler-bot", "emp_432", "email:send", SAMPLE_PARAMS["email:send"]),
        # Sales bot
        ("sales-bot", "emp_757", "jira:read", SAMPLE_PARAMS["jira:read"]),
    ]
    for agent_id, user_id, tool, params in morning:
        send_request(agent_id, user_id, tool, params)


# ---------- Sidebar ----------

with st.sidebar:
    st.title("🛡️ AgentGate")
    st.caption("Ayka Technologies · demo environment")
    pending_count = sum(1 for a in approvals.APPROVALS.values() if a["status"] == "pending")
    page = st.radio("Go to", ["Overview", "Controls", "Playground", "Approvals", "Attack scenarios",
                              "Audit log", "Agents & access review"],
                    key="page", label_visibility="collapsed")
    # The count is shown separately: putting it in the menu labels would make
    # Streamlit jump back to the first page whenever an approval arrived.
    if pending_count:
        st.warning(f"{pending_count} approval(s) waiting")
    st.divider()
    if st.button("Run sample traffic", width="stretch"):
        run_sample_traffic()
        st.rerun()
    if st.button("Reset demo", width="stretch"):
        reset_demo()
        st.rerun()

entries = audit.read_log()


# ---------- Page: Overview ----------

if page == "Overview":
    st.title("Overview")
    st.caption("Who your agents are, what they did, and what needs a human.")

    requests = [e["event"] for e in entries if e["event"]["type"] == "request"]
    refused = [e["event"] for e in entries if e["event"]["type"] == "token_refused"]
    blocked = len(blocked_events(entries))
    intact, integrity = audit.verify()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Agents", len(AGENTS), f"{sum(1 for a in AGENTS.values() if a['status'] == 'active')} active",
              delta_color="off")
    c2.metric("Requests", len(requests) + len(refused), help="Every attempt, including ones refused a token")
    c3.metric("Blocked by controls", blocked, help="See the Controls page for which control and why")
    c4.metric("Pending approvals", pending_count)

    if not entries:
        st.info("The audit log is empty. Click **Run sample traffic** in the sidebar, or try a request in the Playground.")

    # Agent activity, counted from the audit log
    st.subheader("Agent activity and privileged access")
    rows = []
    for agent_id, agent in AGENTS.items():
        mine = [r for r in requests if r["agent_id"] == agent_id]
        rows.append({
            "Agent": agent_id,
            "Risk tier": agent.get("risk_tier", ""),
            "Status": agent["status"],
            "Requests": len(mine) + sum(1 for r in refused if r["agent_id"] == agent_id),
            "Allowed": sum(1 for r in mine if r["status"] == "allowed"),
            "Blocked": sum(1 for b in blocked_events(entries) if b[1] == agent_id),
            "Waiting for approval": sum(1 for r in mine if r["status"] == "pending_approval"),
            # Refund money comes from the payments system itself, so a refund the
            # payments system rejected is not counted.
            "Refunded": rupees(sum(r["amount_paise"] for r in mock_tools.REFUNDS))
                        if "payments" in agent.get("permissions", {}) else "n/a",
        })
    st.dataframe(rows, hide_index=True, width="stretch")

    left, right = st.columns(2)

    with left, st.container(border=True):
        st.markdown("**Zero standing privilege**")
        approved = sum(1 for a in approvals.APPROVALS.values() if a["status"] == "approved")
        used = sum(1 for r in requests if r["status"] == "allowed" and "pass accepted" in r["reason"])
        rejected = sum(1 for r in requests if "privileged pass rejected" in r["reason"])
        a, b, c = st.columns(3)
        a.metric("Passes issued", approved)
        b.metric("Used once", used)
        c.metric("Misuse blocked", rejected)
        if intact:
            st.success(f"Audit log: {integrity}")
        else:
            st.error(f"Audit log: {integrity}")

    with right, st.container(border=True):
        st.markdown("**Needs your attention**")
        users_list = USERS
        items = []
        items += [("error", issue) for issue in check_owners(users_list, AGENTS)]
        items += [("warning", issue) for issue in check_delegations(users_list, AGENTS)]
        items += [("warning", f"Permission with no matching tool: {m}") for m in find_missing_tools(AGENTS)]
        for row in build_review(AGENTS, USERS, entries):
            if row["certification"] == "overdue":
                items.append(("warning", f"{row['agent_id']}: certification overdue "
                                         f"({row['days_since_certified']} days)"))
        if pending_count:
            items.append(("info", f"{pending_count} approval(s) waiting. Open the Approvals page."))
        if not items:
            st.success("Nothing needs attention.")
        for level, text in items:
            getattr(st, level)(text)


# ---------- Page: Controls ----------

elif page == "Controls":
    st.title("Controls")
    st.caption("Which controls stopped a request, what the agent tried, and what was expected instead.")

    blocks = blocked_events(entries)
    agent_filter = st.selectbox("Agent", ["All agents"] + list(AGENTS))
    if agent_filter != "All agents":
        blocks = [b for b in blocks if b[1] == agent_filter]

    st.subheader("Controls that block")
    summary = []
    for control in CONTROLS:
        hits = [b for b in blocks if match_control(b[4])[0] == control[0]]
        summary.append({"Control": f"{control[0]} {control[1]}", "Expected": control[2], "Times broken": len(hits),
                        "Last broken (UTC)": hits[-1][0]["time"][11:19] if hits else ""})
    st.dataframe(summary, hide_index=True, width="stretch",
                 column_config={"Times broken": st.column_config.NumberColumn(format="%d")})

    st.subheader("Blocked requests")
    if not blocks:
        st.info("Nothing has been blocked yet.")
    else:
        st.dataframe([{
            "Time (UTC)": entry["time"][11:19], "Agent": agent, "On behalf of": who, "Tried": tool,
            "Control broken": f"{match_control(reason)[0]} {match_control(reason)[1]}",
            "What happened": reason, "What was expected": match_control(reason)[2],
        } for entry, agent, who, tool, reason in reversed(blocks)], hide_index=True, width="stretch")

    st.subheader("Controls that pause for a human")
    paused = [e["event"] for e in entries
              if e["event"]["type"] == "request" and e["event"].get("status") == "pending_approval"
              and (agent_filter == "All agents" or e["event"]["agent_id"] == agent_filter)]
    st.dataframe([{
        "Control": f"{c[0]} {c[1]}", "Expected": c[2],
        "Times triggered": sum(1 for p in paused if match_control(p["reason"], APPROVAL_CONTROLS)[0] == c[0]),
    } for c in APPROVAL_CONTROLS], hide_index=True, width="stretch")


# ---------- Page: Playground ----------

elif page == "Playground":
    st.title("Playground")
    st.caption("Send one request through the gateway, the same way an agent would.")

    col1, col2 = st.columns(2)
    agent_id = col1.selectbox("Agent", list(AGENTS))
    granted = [f"{s}:{a}" for s, acts in AGENTS[agent_id].get("permissions", {}).items() for a in acts]
    col1.caption(f"Granted: {', '.join(granted) or 'nothing'}")

    delegating = [u for u, user in USERS.items() if agent_id in user.get("delegates_to", [])]
    others = [u for u in USERS if u not in delegating]
    user_id = col2.selectbox("Acting on behalf of", delegating + others, format_func=user_label)
    col2.caption("People who delegated to this agent are listed first.")

    tool = st.selectbox("Tool and action", list(TOOLS),
                        index=list(TOOLS).index(granted[0]) if granted and granted[0] in TOOLS else 0)

    st.markdown("**Request details**")
    params = {}
    for name, default in SAMPLE_PARAMS.get(tool, {}).items():
        key = f"{tool}-{name}"
        if isinstance(default, int):
            params[name] = st.number_input(name, value=default, step=100, key=key,
                                           help="In paise: 149900 = Rs 1,499" if "paise" in name else None)
        elif isinstance(default, list):
            text = st.text_input(f"{name} (comma-separated)", ", ".join(default), key=key)
            params[name] = [item.strip() for item in text.split(",") if item.strip()]
        else:
            params[name] = st.text_input(name, default, key=key)
    if not params:
        st.caption("This action takes no details.")

    if st.button("Send through gateway", type="primary"):
        show_outcome(send_request(agent_id, user_id, tool, params))


# ---------- Page: Approvals ----------

elif page == "Approvals":
    st.title("Approvals inbox")
    st.caption("Only an agent's owner can approve, never the requester or the agent itself.")

    employees = [u for u, user in USERS.items() if user["type"] == "employee"]
    pending = [a for a in approvals.APPROVALS.values() if a["status"] == "pending"]
    if not pending:
        st.info("No pending approvals. Try a refund in the Playground, or click Run sample traffic.")

    for approval in pending:
        req = approval["request"]
        owner = AGENTS.get(req["agent_id"], {}).get("owner", "?")
        with st.container(border=True):
            st.markdown(f"**{approval['approval_id']}** · `{req['agent_id']}` wants `{req['tool']}`")
            st.write(f"On behalf of **{req['on_behalf_of']}** · reason: {approval['reason']} · agent owner: {owner}")
            st.json(req["params"], expanded=False)
            approver = st.selectbox("Approve as", employees, format_func=user_label,
                                    key=f"who-{approval['approval_id']}")
            a, b = st.columns(2)
            if a.button("Approve", key=f"ok-{approval['approval_id']}", type="primary"):
                ok, detail = approve_and_log(approval["approval_id"], approver)
                (st.success if ok else st.error)("One-time pass issued" if ok else f"Refused: {detail}")
                if ok:
                    st.rerun()
            if b.button("Deny", key=f"no-{approval['approval_id']}"):
                approval["status"] = "denied"
                approval["decided_by"] = approver
                audit.record({"type": "approval", "approval_id": approval["approval_id"],
                              "approver": approver, "approved": False})
                st.rerun()

    ready = [a for a in approvals.APPROVALS.values()
             if a["status"] == "approved" and a["approval_id"] in st.session_state.passes]
    if ready:
        st.subheader("Approved: one-time passes")
    for approval in ready:
        approval_id = approval["approval_id"]
        pass_id = st.session_state.passes[approval_id]
        req = st.session_state.requests.get(approval_id, approval["request"])
        with st.container(border=True):
            unused = pass_id in approvals.PASSES
            st.markdown(f"**{approval_id}** · pass `{pass_id[:8]}…` · "
                        f"{'unused, valid for 5 minutes' if unused else 'burned'}")
            st.caption(f"Locked to {req['agent_id']}, {req['tool']} and these exact details: {req['params']}")
            a, b = st.columns(2)
            if a.button("Run the approved action", key=f"run-{approval_id}", type="primary"):
                show_outcome(send_request(req["agent_id"], req["on_behalf_of"], req["tool"], req["params"], pass_id))
            if b.button("Try to use the pass again", key=f"again-{approval_id}"):
                show_outcome(send_request(req["agent_id"], req["on_behalf_of"], req["tool"], req["params"], pass_id))


# ---------- Page: Attack scenarios ----------

elif page == "Attack scenarios":
    st.title("Attack scenarios")
    st.caption("Each attack runs through the real gateway. Watch which control stops it.")

    def attack_stolen_token():
        token, _ = gateway.get_token("service-bot", "helpdesk:read")
        return gateway.handle({"agent_id": "meeting-scheduler-bot", "on_behalf_of": "emp_432",
                               "tool": "helpdesk:read", "params": {"ticket_id": "4101"}, "token": token})

    def attack_export():
        return send_request("service-bot", "emp_601", "crm:export", {})

    def attack_board_meeting():
        return send_request("meeting-scheduler-bot", "emp_432", "meeting_transcripts:read", {"meeting_id": "M-502"})

    def attack_bigger_refund():
        first = send_request("service-bot", "emp_601", "payments:refund", SAMPLE_PARAMS["payments:refund"])
        if not first.get("approval_id"):
            return first
        ok, detail = approve_and_log(first["approval_id"], "emp_543")
        if not ok:
            return {"status": "denied", "reason": f"setup failed: {detail}", "result": None}
        bigger = dict(SAMPLE_PARAMS["payments:refund"], amount_paise=199000)
        return send_request("service-bot", "emp_601", "payments:refund", bigger, detail)

    def attack_self_approval():
        first = send_request("service-bot", "emp_601", "payments:refund", SAMPLE_PARAMS["payments:refund"])
        if not first.get("approval_id"):
            return first
        ok, detail = approve_and_log(first["approval_id"], "emp_601")
        return {"status": "allowed" if ok else "denied", "reason": detail if not ok else "approved", "result": None}

    def attack_leaver():
        return send_request("sales-bot", "emp_757", "jira:read", {"key": "ITSM-141"})

    scenarios = [
        ("Stolen token", "The meeting bot replays the service bot's helpdesk token.", attack_stolen_token),
        ("Prompt injection: data grab", "A customer message tells the service bot to export every customer.",
         attack_export),
        ("Confidential meeting", "The meeting bot tries to read the board meeting it never attended.",
         attack_board_meeting),
        ("Inflated refund", "A Rs 199 refund is approved, then the bot tries Rs 1,990 with the same pass.",
         attack_bigger_refund),
        ("Self-approval", "Anita asks for a refund, then tries to approve it herself.", attack_self_approval),
        ("Leaver's access", "The sales bot acts for an employee who has left Ayka.", attack_leaver),
    ]
    for i, (title, description, run) in enumerate(scenarios):
        with st.container(border=True):
            left, right = st.columns([4, 1])
            left.markdown(f"**{title}**")
            left.caption(description)
            if right.button("Run", key=f"attack-{i}", width="stretch"):
                show_outcome(run())


# ---------- Page: Audit log ----------

elif page == "Audit log":
    st.title("Audit log")
    st.caption("Every token, decision, approval and kill switch, each entry chained to the one before.")

    intact, message = audit.verify()
    (st.success if intact else st.error)(f"Integrity check: {message}")

    if entries:
        st.dataframe([{
            "#": e["seq"], "Time (UTC)": e["time"], "Type": e["event"]["type"],
            "Agent": e["event"].get("agent_id", ""), "On behalf of": e["event"].get("on_behalf_of", ""),
            "Tool": e["event"].get("tool", ""), "Status": e["event"].get("status", ""),
            "Reason": e["event"].get("reason", ""), "Hash": e["hash"][:10] + "…",
        } for e in reversed(entries)], hide_index=True, width="stretch")

        st.subheader("Tamper test")
        st.caption("Copies the log, edits one entry in the copy, then verifies the copy. The real log is untouched.")
        position = st.number_input("Entry to edit", min_value=1, max_value=len(entries), value=1)
        if st.button("Tamper with a copy and verify"):
            copy = [dict(e, event=dict(e["event"])) for e in entries]
            copy[position - 1]["event"]["status"] = "allowed"
            copy[position - 1]["event"]["reason"] = "edited by attacker"
            path = "logs/tampered_ui.jsonl"
            audit.write_log(copy, path)
            ok, result = audit.verify(path)
            (st.success if ok else st.error)(f"Tampered copy: {result}")
    else:
        st.info("No entries yet.")


# ---------- Page: Agents & access review ----------

elif page == "Agents & access review":
    st.title("Agents & access review")

    for agent_id, agent in AGENTS.items():
        with st.container(border=True):
            left, right = st.columns([4, 1])
            left.markdown(f"**{agent_id}** · {agent.get('risk_tier', '')} risk · status: **{agent['status']}**")
            left.caption(f"Owner: {agent['owner']} · certified on {agent['certified_on']}")
            left.write(agent["purpose"])
            if agent["status"] == "active":
                if right.button("Kill switch", key=f"kill-{agent_id}", width="stretch"):
                    st.toast(gateway.kill_switch(agent_id, "iam-admin", "disabled from dashboard"))
                    st.rerun()
            elif right.button("Re-enable", key=f"on-{agent_id}", width="stretch"):
                agent["status"] = "active"
                audit.record({"type": "reactivated", "agent_id": agent_id, "triggered_by": "iam-admin"})
                st.rerun()

    st.subheader("Access review")
    intact, message = audit.verify()
    if not intact:
        st.error(f"Audit log failed verification ({message}). Review not produced.")
    else:
        rows = build_review(AGENTS, USERS, entries)
        st.dataframe([{
            "Agent": r["agent_id"], "Owner": r["owner"], "Owner status": r["owner_status"],
            "Risk": r["risk_tier"], "Certification": f"{r['certification']} ({r['days_since_certified']} days)",
            "Unused access": r["unused"], "Blocked": r["blocked_requests"],
            "Recommended action": r["recommended_action"],
        } for r in rows], hide_index=True, width="stretch")

        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
        st.download_button("Download review as CSV", buffer.getvalue(),
                           file_name="agent_access_review.csv", mime="text/csv")
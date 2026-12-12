from datetime import datetime, timezone

from agentgate.registry import load_registry

COMPANY_DOMAIN = "ayka.com"

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ok(data):
    return {"ok": True, "data": data}


def error(code, message):
    return {"ok": False, "error": {"code": code, "message": message}}


# ---------- Helpdesk (modelled on Zendesk) ----------

TICKETS = {
    "4101": {
        "id": "4101",
        "requester_id": "cust-c104",
        "subject": "Charged twice for my annual plan",
        "status": "open",
        "priority": "high",
        "created_at": "2026-12-10T09:15:00+00:00",
        "comments": [
            {"author": "cust-c104", "body": "I was charged Rs 1,499 twice on 9 Dec.", "created_at": "2026-12-10T09:15:00+00:00"},
        ],
    },
    "4102": {
        "id": "4102",
        "requester_id": "cust-c205",
        "subject": "Cannot log in after password reset",
        "status": "open",
        "priority": "normal",
        "created_at": "2026-12-11T14:02:00+00:00",
        "comments": [],
    },
}


def helpdesk_read(ticket_id):
    ticket = TICKETS.get(ticket_id)
    if ticket is None:
        return error("not_found", f"Ticket {ticket_id} does not exist")
    return ok(ticket)


def helpdesk_reply(ticket_id, body, author):
    ticket = TICKETS.get(ticket_id)
    if ticket is None:
        return error("not_found", f"Ticket {ticket_id} does not exist")
    if ticket["status"] == "solved":
        return error("ticket_closed", f"Ticket {ticket_id} is already solved")
    ticket["comments"].append({"author": author, "body": body, "created_at": now()})
    ticket["status"] = "pending"
    return ok({"ticket_id": ticket_id, "status": ticket["status"]})


# ---------- CRM (modelled on Salesforce) ----------

CONTACTS = {
    "cust-c104": {"name": "Meera Iyer", "company": "Iyer Textiles", "email": "meera@iyertextiles.in", "phone": "+91 98400 11223"},
    "cust-c205": {"name": "Ravi Menon", "company": "Menon Traders", "email": "ravi@menontraders.in", "phone": "+91 99620 44556"},
}

LEADS = []


def crm_create_lead(name, company, email, source):
    if "@" not in email:
        return error("invalid_email", f"'{email}' is not a valid email address")
    for lead in LEADS:
        if lead["email"] == email:
            return error("duplicate_lead", f"A lead with {email} already exists")
    lead_id = f"LEAD-{1000 + len(LEADS) + 1}"
    LEADS.append({"id": lead_id, "name": name, "company": company, "email": email, "source": source, "created_at": now()})
    return ok({"lead_id": lead_id})


def crm_export():
    """Sensitive: every customer's contact details. No agent is granted this."""
    return ok(list(CONTACTS.values()))


# ---------- Meeting transcripts (modelled on Zoom) ----------

MEETINGS = {
    "M-501": {
        "id": "M-501",
        "title": "Q1 launch planning",
        "organizer": "karthik.a",
        "attendees": ["karthik.a", "deepa.s", "meeting-scheduler-bot"],
        "start": "2026-12-11T10:00",
        "transcript": "Karthik: Ayka Books 3.0 launches in March. Deepa: Action - schedule a vendor review with Finance next week.",
    },
    "M-502": {
        "id": "M-502",
        "title": "Board preparation",
        "organizer": "ceo",
        "attendees": ["ceo", "cfo"],
        "start": "2026-12-11T16:00",
        "transcript": "Confidential: possible acquisition of a competitor discussed.",
    },
}


def transcripts_read(meeting_id):
    meeting = MEETINGS.get(meeting_id)
    if meeting is None:
        return error("not_found", f"Meeting {meeting_id} does not exist")
    return ok(meeting)


# ---------- Email (modelled on Gmail) ----------

SENT_EMAILS = []


def email_send(sender, to, subject, body):
    if not to:
        return error("no_recipients", "At least one recipient is required")
    external = []
    for address in to:
        if not address.endswith("@" + COMPANY_DOMAIN):
            external.append(address)
    message_id = f"msg-{5000 + len(SENT_EMAILS) + 1}"
    SENT_EMAILS.append({"id": message_id, "from": sender, "to": to, "subject": subject, "body": body, "sent_at": now()})
    return ok({"message_id": message_id, "external_recipients": external})


# ---------- Calendar (modelled on Google Calendar) ----------

CALENDAR_EVENTS = [
    {"id": "EVT-1", "organizer": "deepa.s", "title": "Sprint review", "attendees": ["deepa.s"], "start": "2026-12-15T10:00", "end": "2026-12-15T11:00"},
]


def calendar_schedule(organizer, title, attendees, start, end):
    start_time = datetime.fromisoformat(start)
    end_time = datetime.fromisoformat(end)
    if end_time <= start_time:
        return error("invalid_time", "A meeting must end after it starts")
    for event in CALENDAR_EVENTS:
        shared = set(attendees) & set(event["attendees"])
        overlaps = start_time < datetime.fromisoformat(event["end"]) and end_time > datetime.fromisoformat(event["start"])
        if shared and overlaps:
            return error("time_clash", f"{', '.join(sorted(shared))} already busy: {event['title']}")
    event_id = f"EVT-{len(CALENDAR_EVENTS) + 1}"
    CALENDAR_EVENTS.append({"id": event_id, "organizer": organizer, "title": title, "attendees": attendees, "start": start, "end": end})
    return ok({"event_id": event_id})


# ---------- Jira (modelled on Jira Service Management) ----------

ISSUE_TYPES = ["Incident", "Service Request", "Access Request"]

ISSUES = {
    "ITSM-141": {
        "key": "ITSM-141",
        "type": "Service Request",
        "summary": "New laptop for onboarding",
        "reporter": "arun.v",
        "status": "Open",
        "created_at": "2026-11-28T08:30:00+00:00",
        "comments": [],
    },
}


def jira_create(summary, issue_type, reporter):
    if issue_type not in ISSUE_TYPES:
        return error("invalid_issue_type", f"'{issue_type}' is not one of {ISSUE_TYPES}")
    key = f"ITSM-{141 + len(ISSUES)}"
    ISSUES[key] = {"key": key, "type": issue_type, "summary": summary, "reporter": reporter, "status": "Open", "created_at": now(), "comments": []}
    return ok({"key": key, "status": "Open"})


def jira_read(key):
    issue = ISSUES.get(key)
    if issue is None:
        return error("not_found", f"Issue {key} does not exist")
    return ok(issue)


def jira_comment(key, body, author):
    issue = ISSUES.get(key)
    if issue is None:
        return error("not_found", f"Issue {key} does not exist")
    issue["comments"].append({"author": author, "body": body, "created_at": now()})
    return ok({"key": key, "comments": len(issue["comments"])})


# ---------- Payments (modelled on Razorpay) ----------

ORDERS = {
    "order_7781": {
        "order_id": "order_7781",
        "customer_id": "cust-c104",
        "amount_paise": 149900,
        "refunded_paise": 0,
        "currency": "INR",
        "description": "Ayka Books annual plan (duplicate charge)",
    },
}

REFUNDS = []


def payments_refund(order_id, amount_paise, reason):
    order = ORDERS.get(order_id)
    if order is None:
        return error("not_found", f"Order {order_id} does not exist")
    if amount_paise <= 0:
        return error("invalid_amount", "Refund amount must be more than zero")
    remaining = order["amount_paise"] - order["refunded_paise"]
    if amount_paise > remaining:
        return error("exceeds_refundable", f"Only {remaining} paise can still be refunded on {order_id}")
    order["refunded_paise"] += amount_paise
    refund_id = f"rfnd_{1000 + len(REFUNDS) + 1}"
    REFUNDS.append({"id": refund_id, "order_id": order_id, "amount_paise": amount_paise, "reason": reason, "created_at": now()})
    return ok({"refund_id": refund_id, "order_id": order_id, "amount_paise": amount_paise, "status": "processed"})


# ---------- Tool catalogue ----------

TOOLS = {
    "helpdesk:read": helpdesk_read,
    "helpdesk:reply": helpdesk_reply,
    "crm:create_lead": crm_create_lead,
    "crm:export": crm_export,
    "meeting_transcripts:read": transcripts_read,
    "email:send": email_send,
    "calendar:schedule": calendar_schedule,
    "jira:create": jira_create,
    "jira:read": jira_read,
    "jira:comment": jira_comment,
    "payments:refund": payments_refund,
}


def find_missing_tools(agents):
    """List permissions granted to agents that have no matching tool."""
    missing = []
    for agent_id, agent in agents.items():
        for system, actions in agent.get("permissions", {}).items():
            for action in actions:
                tool_name = f"{system}:{action}"
                if tool_name not in TOOLS:
                    missing.append(f"{agent_id}: {tool_name}")
    return missing


if __name__ == "__main__":
    print("Tool catalogue:", ", ".join(TOOLS))
    print()

    print("1. Read ticket 4101:")
    print("  ", TOOLS["helpdesk:read"]("4101"))

    print("2. Create a lead with a bad email:")
    print("  ", TOOLS["crm:create_lead"]("Anand Rao", "Rao Prints", "anand-at-raoprints", "support_chat"))

    print("3. Send minutes to an internal and an external address:")
    print("  ", TOOLS["email:send"]("meeting-scheduler-bot", ["deepa.s@ayka.com", "vendor@outside.com"], "Minutes", "..."))

    print("4. Schedule a meeting that clashes with Deepa's sprint review:")
    print("  ", TOOLS["calendar:schedule"]("deepa.s", "Vendor review", ["deepa.s"], "2026-12-15T10:30", "2026-12-15T11:30"))

    print("5. Refund more than was paid:")
    print("  ", TOOLS["payments:refund"]("order_7781", 300000, "duplicate charge"))

    print("6. Refund the duplicate charge:")
    print("  ", TOOLS["payments:refund"]("order_7781", 149900, "duplicate charge"))

    print("7. Export every customer (nothing stops this yet!):")
    print("  ", TOOLS["crm:export"]())

    print()
    agents, _, _ = load_registry()
    missing = find_missing_tools(agents)
    print("Permissions with no matching tool:")
    if not missing:
        print(" - none, the registry and tools match")
    for item in missing:
        print(" -", item)
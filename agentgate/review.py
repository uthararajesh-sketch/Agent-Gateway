import csv
import os
from datetime import date

from agentgate.audit import read_log, verify
from agentgate.registry import CERTIFICATION_DAYS, load_registry
from agentgate.users import load_users

REPORT_DIR = "reports"


def granted_permissions(agent):
    granted = []
    for system, actions in agent.get("permissions", {}).items():
        for action in actions:
            granted.append(f"{system}:{action}")
    return granted


def usage_from_log(entries):
    """Summarise the audit log per agent."""
    usage = {}
    for entry in entries:
        event = entry["event"]
        agent_id = event.get("agent_id")
        if agent_id is None:
            continue
        stats = usage.setdefault(agent_id, {"used": set(), "blocked": 0, "out_of_role": set(), "killed": False})

        if event["type"] == "request" and event.get("status") == "allowed":
            stats["used"].add(event["tool"])
        elif event["type"] == "request" and event.get("status") == "denied":
            stats["blocked"] += 1
        elif event["type"] == "token_refused" and "not permitted" in event.get("reason", ""):
            stats["out_of_role"].add(event["tool"])
        elif event["type"] == "kill_switch":
            stats["killed"] = True
    return usage


def build_review(agents, users, entries):
    users_by_email = {user["email"]: user for user in users.values()}
    usage = usage_from_log(entries)
    rows = []

    for agent_id, agent in agents.items():
        stats = usage.get(agent_id, {"used": set(), "blocked": 0, "out_of_role": set(), "killed": False})
        granted = granted_permissions(agent)
        unused = [permission for permission in granted if permission not in stats["used"]]

        owner = users_by_email.get(agent["owner"])
        owner_status = owner["status"] if owner else "not in directory"

        days = (date.today() - date.fromisoformat(agent["certified_on"])).days
        certification = "overdue" if days > CERTIFICATION_DAYS else "current"

        actions = []
        if owner_status != "active":
            actions.append("Reassign owner")
        if certification == "overdue":
            actions.append("Recertify")
        if unused:
            actions.append("Review unused access")
        if stats["out_of_role"] or stats["blocked"]:
            actions.append("Investigate blocked activity")
        if stats["killed"]:
            actions.append("Kill switch used: confirm before re-enabling")

        rows.append({
            "agent_id": agent_id,
            "owner": agent["owner"],
            "owner_status": owner_status,
            "risk_tier": agent.get("risk_tier", ""),
            "certified_on": agent["certified_on"],
            "days_since_certified": days,
            "certification": certification,
            "granted": "; ".join(granted),
            "used": "; ".join(sorted(stats["used"])),
            "unused": "; ".join(unused),
            "blocked_requests": stats["blocked"],
            "out_of_role_attempts": "; ".join(sorted(stats["out_of_role"])),
            "kill_switch_used": "yes" if stats["killed"] else "no",
            "recommended_action": "; ".join(actions) if actions else "Keep",
        })
    return rows


def write_csv(rows):
    os.makedirs(REPORT_DIR, exist_ok=True)
    path = os.path.join(REPORT_DIR, f"agent_access_review_{date.today().isoformat()}.csv")
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return path


if __name__ == "__main__":
    intact, message = verify()
    if not intact:
        print(f"Audit log failed verification ({message}). Review NOT produced.")
        raise SystemExit

    entries = read_log()
    if not entries:
        print("The audit log is empty. Run  python -m agentgate.gateway  first.")
        raise SystemExit

    agents, _, _ = load_registry()
    users, _ = load_users()
    rows = build_review(agents, users, entries)
    path = write_csv(rows)

    print(f"Audit log verified: {message}")
    print(f"Access review written to {path}\n")
    for row in rows:
        print(f"{row['agent_id']:24} owner {row['owner_status']:10} cert {row['certification']:8} -> {row['recommended_action']}")
        if row["unused"]:
            print(f"{'':24} unused: {row['unused']}")
        if row["out_of_role_attempts"]:
            print(f"{'':24} out-of-role attempts: {row['out_of_role_attempts']}")
import json
from datetime import date

CERTIFICATION_DAYS = 60                                   # FIXED: removed the trailing comma
REQUIRED_FIELDS = ["owner", "agent_id", "purpose", "certified_on"]


def load_registry(path="config/agent_registry.json"):
    with open(path, encoding="utf-8") as file:            # FIXED: uses the path setting
        agents = json.load(file)

    approved = {}
    rejected = []
    overdue = []

    for agent in agents:                                  # FIXED: indented, now INSIDE the function
        missing = []
        for field in REQUIRED_FIELDS:
            if not agent.get(field):
                missing.append(field)

        if missing:
            rejected.append({"agent_id": agent.get("agent_id", "(no id)"), "missing": missing})   # FIXED: records it
            continue

        approved[agent["agent_id"]] = agent

        certified = date.fromisoformat(agent["certified_on"])   # FIXED: reads the date, not the whole agent
        days_since = (date.today() - certified).days

        if days_since > CERTIFICATION_DAYS:
            overdue.append({"agent_id": agent["agent_id"], "days_since": days_since})   # FIXED: underscore

    return approved, rejected, overdue                    # FIXED: indented, now INSIDE the function


if __name__ == "__main__":
    approved, rejected, overdue = load_registry()

    print("Approved agents:")
    for agent_id, agent in approved.items():
        print(" -", agent_id, "| owner:", agent["owner"], "| risk:", agent["risk_tier"])

    print("Rejected agents:")
    for item in rejected:
        print(" -", item["agent_id"], "missing", item["missing"])

    print("Overdue for certification:")
    for item in overdue:
        print(" -", item["agent_id"], "last certified", item["days_since"], "days ago")
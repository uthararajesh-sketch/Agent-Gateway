import json

from agentgate.registry import load_registry

REQUIRED_FIELDS = ["user_id", "email", "type", "status"]
VALID_TYPES = ["employee", "customer"]
VALID_STATUSES = ["active", "terminated"]


def load_users(path="config/users.json"):


    """Load users and reject records that are incomplete or invalid."""
    with open(path, encoding="utf-8") as file:
        users = json.load(file)



    valid = {}
    rejected = []

    for user in users:
        problems = []

        for field in REQUIRED_FIELDS:
            if not user.get(field):
                problems.append("missing " + field)

        if user.get("type") and user["type"] not in VALID_TYPES:
            problems.append("unknown type " + user["type"])

        if user.get("status") and user["status"] not in VALID_STATUSES:
            problems.append("unknown status " + user["status"])

        if problems:
            rejected.append({"user_id": user.get("user_id", "(no id)"), "problems": problems})
            continue

        valid[user["user_id"]] = user

    return valid, rejected


def check_delegations(users, agents):
    """Check every delegated agent exists and no owner uses their own agent."""
    issues = []

    for user in users.values():
        for agent_id in user.get("delegates_to", []):
            agent = agents.get(agent_id)

            if agent is None:
                issues.append(f"{user['user_id']}: delegates to unknown agent '{agent_id}'")
            elif agent["owner"] == user["email"]:
                issues.append(f"{user['user_id']}: owns {agent_id} and also uses it (SoD conflict)")

    return issues

def check_owners(users,agents):
    #Ensuring the owner tied to the agent is an active employee of the company
    issues=[]

    users_by_email = {}
    for user in users.values():
        users_by_email[user["email"]]=user

    for agent_id,agent in agents.items():
        owner = users_by_email.get(agent["owner"])

        if owner is None:
            issues.append(f"{agent_id}: owner {agent['owner']} is not in the user directory")
        elif owner["status"] != "active":
            issues.append(f"{agent_id}: owner {agent['owner']} is {owner['status']} (orphaned agent)")
        elif owner["type"] != "employee":
            issues.append(f"{agent_id}: owner {agent['owner']} is not an employee")
    
    return issues

if __name__ == "__main__":
    agents, _, _ = load_registry()
    users, rejected = load_users()

    print("Users loaded:")
    for user_id, user in users.items():
        print(" -", user_id, "|", user["type"], "|", user["status"], "| uses:", user.get("delegates_to", []))

    print("Rejected users:")
    for item in rejected:
        print(" -", item["user_id"], item["problems"])

    print("Delegation issues:")
    for issue in check_delegations(users, agents):
        print(" -", issue)

    print("Owner issues:")
    for issue in check_owners(users, agents):
        print(" -", issue)
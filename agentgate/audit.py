import hashlib
import json
import os
import sys
from datetime import datetime, timezone

AUDIT_FILE = "logs/audit.jsonl"
GENESIS_HASH = "0" * 64


def _fingerprint(entry):
    """SHA-256 of the entry's contents (everything except its own hash)."""
    content = {key: value for key, value in entry.items() if key != "hash"}
    text = json.dumps(content, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


def read_log(path=AUDIT_FILE):
    if not os.path.exists(path):
        return []
    entries = []
    with open(path, encoding="utf-8") as file:
        for line in file:
            if line.strip():
                entries.append(json.loads(line))
    return entries


def write_log(entries, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as file:
        for entry in entries:
            file.write(json.dumps(entry) + "\n")


def record(event, path=AUDIT_FILE):
    """Append one event to the log, chained to the previous entry."""
    entries = read_log(path)
    previous_hash = entries[-1]["hash"] if entries else GENESIS_HASH
    entry = {
        "seq": len(entries) + 1,
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event,
        "prev_hash": previous_hash,
    }
    entry["hash"] = _fingerprint(entry)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as file:
        file.write(json.dumps(entry) + "\n")
    return entry


def verify(path=AUDIT_FILE):
    """Check every entry. Return (True, message) or (False, where it broke)."""
    try:
        entries = read_log(path)
    except json.JSONDecodeError:
        return False, "log file is corrupted (not valid entries)"

    expected_prev = GENESIS_HASH
    for position, entry in enumerate(entries, start=1):
        if entry.get("seq") != position:
            return False, f"entry {position}: sequence broken (an entry was removed or reordered)"
        if entry.get("prev_hash") != expected_prev:
            return False, f"entry {position}: chain broken (does not follow the previous entry)"
        if _fingerprint(entry) != entry.get("hash"):
            return False, f"entry {position}: contents were changed after it was written"
        expected_prev = entry["hash"]
    return True, f"log intact ({len(entries)} entries)"


def run_demo():
    from agentgate.policy import SCENARIOS, decide
    from agentgate.registry import load_registry
    from agentgate.users import load_users

    agents, _, _ = load_registry()
    users, _ = load_users()

    if os.path.exists(AUDIT_FILE):
        os.remove(AUDIT_FILE)  # demo only: real audit logs are never wiped

    for _, request, _ in SCENARIOS:
        decision, reason = decide(request, agents, users)
        record({
            "type": "decision",
            "agent_id": request["agent_id"],
            "on_behalf_of": request["on_behalf_of"],
            "tool": request["tool"],
            "params": request.get("params", {}),
            "decision": decision,
            "reason": reason,
        })

    print(f"Logged {len(read_log())} decisions to {AUDIT_FILE}")
    print("Real log:            ", verify())

    entries = read_log()
    entries[3]["event"]["decision"] = "allow"
    write_log(entries, "logs/tampered_simple.jsonl")
    print("Edited one entry:    ", verify("logs/tampered_simple.jsonl"))

    entries[3]["hash"] = _fingerprint(entries[3])
    write_log(entries, "logs/tampered_clever.jsonl")
    print("Edited + re-hashed:  ", verify("logs/tampered_clever.jsonl"))

    entries = read_log()
    del entries[5]
    write_log(entries, "logs/tampered_deleted.jsonl")
    print("Deleted one entry:   ", verify("logs/tampered_deleted.jsonl"))


if __name__ == "__main__":
    if "--verify" in sys.argv:
        print(verify())
    else:
        run_demo()
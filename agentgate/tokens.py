import base64
import hashlib
import hmac
import json
import os
import secrets
import time

TOKEN_LIFETIME_SECONDS = 5 * 60


SECRET_KEY = os.environ.get("AGENTGATE_SECRET") or secrets.token_hex(32)

ISSUED = {}      
REVOKED = set()  


def _encode(data):
    text = json.dumps(data, sort_keys=True)
    return base64.urlsafe_b64encode(text.encode()).decode()


def _decode(part):
    return json.loads(base64.urlsafe_b64decode(part.encode()).decode())


def _sign(payload_part):
    return hmac.new(SECRET_KEY.encode(), payload_part.encode(), hashlib.sha256).hexdigest()


def issue_token(agent_id, tool, lifetime=TOKEN_LIFETIME_SECONDS):
    """Create a signed token for one agent and one tool."""
    now = int(time.time())
    payload = {
        "token_id": secrets.token_hex(8),
        "agent_id": agent_id,
        "tool": tool,
        "issued_at": now,
        "expires_at": now + lifetime,
    }
    payload_part = _encode(payload)
    token = payload_part + "." + _sign(payload_part)
    ISSUED[payload["token_id"]] = agent_id
    return token


def verify_token(token, agent_id, tool):
    """Return (True, details) if valid for this agent and tool, otherwise (False, reason)."""
    try:
        payload_part, signature = token.split(".")
        payload = _decode(payload_part)
    except ValueError:
        return False, "malformed token"

    if not hmac.compare_digest(signature, _sign(payload_part)):
        return False, "invalid signature (token was altered or forged)"

    if payload["token_id"] in REVOKED:
        return False, "token has been revoked"

    if int(time.time()) > payload["expires_at"]:
        return False, "token has expired"

    if payload["agent_id"] != agent_id:
        return False, f"token belongs to {payload['agent_id']}, not {agent_id}"

    if payload["tool"] != tool:
        return False, f"token is for {payload['tool']}, not {tool}"

    return True, payload


def revoke_agent_tokens(agent_id):
    """Kill-switch helper: cancel every token ever issued to this agent."""
    count = 0
    for token_id, owner in ISSUED.items():
        if owner == agent_id and token_id not in REVOKED:
            REVOKED.add(token_id)
            count += 1
    return count


def show(label, result):
    valid, detail = result
    status = "ALLOWED" if valid else "BLOCKED"
    reason = "" if valid else f" - {detail}"
    print(f"{status:8} {label}{reason}")


if __name__ == "__main__":
    token = issue_token("service-bot", "helpdesk:read")
    print("Issued token:", token[:40] + "...")
    print("Readable details inside it:", _decode(token.split(".")[0]))
    print()

    show("1. service-bot reads a ticket with its own token",
         verify_token(token, "service-bot", "helpdesk:read"))

    show("2. same token used to export the CRM",
         verify_token(token, "service-bot", "crm:export"))

    show("3. meeting bot uses service-bot's stolen token",
         verify_token(token, "meeting-scheduler-bot", "helpdesk:read"))

    details = _decode(token.split(".")[0])
    details["tool"] = "crm:export"
    forged = _encode(details) + "." + token.split(".")[1]
    show("4. attacker edits the token to say crm:export",
         verify_token(forged, "service-bot", "crm:export"))

    old_token = issue_token("service-bot", "helpdesk:read", lifetime=-1)
    show("5. token used after it expired",
         verify_token(old_token, "service-bot", "helpdesk:read"))

    show("6. random text presented as a token",
         verify_token("not-a-real-token", "service-bot", "helpdesk:read"))

    cancelled = revoke_agent_tokens("service-bot")
    print(f"\nKill switch: revoked {cancelled} token(s) for service-bot")
    show("7. the original valid token, after the kill switch",
         verify_token(token, "service-bot", "helpdesk:read"))
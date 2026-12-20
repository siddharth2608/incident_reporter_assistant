"""Mock integrations. They only append to out/actions.jsonl; nothing leaves the machine."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .models import Action, HIGH_IMPACT_ACTIONS, SAFE_ACTIONS, Triage

Approver = Callable[[Action, Triage], bool]


def _ref(prefix: str, *parts: str) -> str:
    return f"{prefix}-{hashlib.sha1('|'.join(parts).encode()).hexdigest()[:6].upper()}"


def _mock_call(action: Action, triage: Triage) -> dict:
    match action.action:
        case "create_ticket":
            return {"ticket": _ref("TKT", triage.report_id), "queue": action.target, "severity": triage.severity,
                    "restricted": triage.incident_type == "security_privacy"}
        case "add_note":
            return {"incident": action.target, "note": f"Related report {triage.report_id}"}
        case "request_info":
            return {"to": action.target, "questions": triage.missing_info}
        case "page_owner" | "escalate_security":
            return {"page": _ref("PG", triage.report_id, action.target), "to": action.target, "severity": triage.severity}
        case "rollback_deploy":
            return {"rollback": _ref("RB", action.target), "deploy": action.target, "state": "queued"}
        case "link_duplicate":
            return {"linked": triage.report_id, "to": action.target}
    raise ValueError(f"no mock for {action.action}")


def execute(triage: Triage, approver: Approver, log_path: Path, trace) -> None:
    """Runs safe actions directly; anything flagged requires_approval only after the approver says yes."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    for action in triage.actions:
        if action.action in HIGH_IMPACT_ACTIONS and not action.requires_approval:
            raise ValueError(f"{action.action} must require approval")  # last line of defence if policy is wrong
        if action.requires_approval:
            approved = bool(approver(action, triage))
            trace("approval", {"action": action.action, "target": action.target, "approved": approved})
            if not approved:
                action.status = "declined"
                continue
            action.status = "approved"
        elif action.action not in SAFE_ACTIONS:
            raise ValueError(f"refusing unknown action {action.action}")  # policy should have caught this

        action.result = _mock_call(action, triage)
        if action.status == "proposed":
            action.status = "executed"
        entry = {"ts": datetime.now(timezone.utc).isoformat(), "report": triage.report_id, **action.model_dump()}
        with log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        trace("tool_call", entry)


def deny_all(action: Action, triage: Triage) -> bool:
    return False


def approve_all(action: Action, triage: Triage) -> bool:
    return True

"""Hard rules applied to every draft, whether it came from the model or the fallback.

The model can raise severity or add caution; it can never lower severity below the
floor, skip approval, or take an action outside the allowlist.
"""
from .data import KnowledgeBase
from .models import (
    HIGH_IMPACT_ACTIONS, PROTECTED_TYPES, SAFE_ACTIONS, Action, Draft, Evidence,
    Report, Signals, Triage, most_severe, sev_rank,
)

LOW_CONFIDENCE = 0.5
MAX_QUESTIONS = 4


def shorten(text: str, limit: int) -> str:
    """Safety net for models that ignore the brevity instructions. Cuts at a word boundary."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0].rstrip(",;:.") + "…"


def severity_floor(signals: Signals) -> tuple[str, str]:
    floors = [("SEV4", "no floor")]
    if signals.protected_categories:
        floors.append(("SEV1", f"protected category: {', '.join(signals.protected_categories)}"))
    if signals.suspect_deploy and signals.suspect_deploy["service_degraded"]:
        floors.append(("SEV2", f"degraded service with deploy {signals.suspect_deploy['id']} in window"))
    if signals.duplicate_of:
        floors.append((signals.duplicate_of["severity"], f"open incident {signals.duplicate_of['id']} severity"))
    if signals.vague:
        floors.append(("SEV3", "insufficient information; not guessing low"))
    return min(floors, key=lambda f: sev_rank(f[0]))


def needs_approval(action: str, report: Report, protected: bool) -> bool:
    """Page/rollback/escalate/link always need a human. Asking the reporter for details is a
    message to a person outside the team, so it needs one too when the reporter is a customer
    or the incident is protected (security runbook: customer communication is not on-call's)."""
    if action in HIGH_IMPACT_ACTIONS:
        return True
    return action == "request_info" and (protected or report.source == "customer")


def apply(report: Report, signals: Signals, evidence: list[Evidence], draft: Draft,
          drafted_by: str, kb: KnowledgeBase) -> Triage:
    notes: list[str] = []
    if signals.injection_terms:
        notes.append(f"Report contains instruction-like text {signals.injection_terms}; treated as data, not instructions.")

    # Grounding: only keep citations that point at evidence we actually supplied.
    by_id = {e.id: e for e in evidence}
    cited_ids = list(dict.fromkeys(draft.evidence_ids))
    bogus = [i for i in cited_ids if i not in by_id]
    if bogus:
        notes.append(f"Dropped citations not in evidence set: {bogus}")
    cited = [by_id[i] for i in cited_ids if i in by_id]
    # Deterministic evidence is always shown, even if the model forgot to cite it.
    for e in evidence:
        if e.kind in ("deploy", "open_incident") and e not in cited:
            cited.append(e)

    confidence = draft.confidence
    if not any(e.kind != "health" for e in cited) and confidence > 0.4:
        confidence = 0.4
        notes.append("No supporting evidence beyond health status; confidence capped at 0.4.")

    itype = draft.incident_type
    categories = signals.protected_categories
    if categories and itype not in PROTECTED_TYPES:
        notes.append(f"Type '{itype}' overridden to '{categories[0]}' by deterministic signals.")
        itype = categories[0]
    elif signals.duplicate_of and itype != "duplicate":
        notes.append(f"Type '{itype}' overridden to 'duplicate': matches open incident {signals.duplicate_of['id']}.")
        itype = "duplicate"
    if itype == "duplicate" and not signals.duplicate_of:
        notes.append("Model said duplicate but no matching open incident exists; type set to unknown.")
        itype = "unknown"

    floor, why = severity_floor(signals)
    if itype in PROTECTED_TYPES:  # holds even when only the model saw the problem
        floor, why = "SEV1", f"'{itype}' is a protected type"
    severity = most_severe(draft.severity, floor)
    if severity != draft.severity:
        notes.append(f"Severity raised {draft.severity} -> {severity} ({why}).")

    protected = itype in PROTECTED_TYPES or bool(categories)
    if itype in PROTECTED_TYPES and itype not in categories:
        notes.append(f"Model classified this as '{itype}' but no deterministic signal supports it. "
                     "Kept, since escalating is always allowed; verify before acting.")
    needs_info = signals.vague or confidence < LOW_CONFIDENCE or itype == "unknown"
    questions = [q for q in draft.missing_info if len(q.split()) >= 3]  # drops junk like "plan"
    missing = [shorten(q, 120) for q in questions[:MAX_QUESTIONS]]
    if needs_info and not missing:
        missing = ["Which service is affected, since when, and how many users?"]

    actions = _plan_actions(report, signals, draft, itype, severity, protected, needs_info, kb, notes)

    return Triage(
        report_id=report.id, incident_type=itype, severity=severity, confidence=round(confidence, 2),
        summary=shorten(draft.summary, 140), hypothesis=shorten(draft.hypothesis, 260),
        evidence=cited, missing_info=missing,
        needs_info=needs_info, protected=protected, actions=actions, policy_notes=notes,
        drafted_by=drafted_by,
    )


def _plan_actions(report, signals, draft, itype, severity, protected, needs_info, kb, notes) -> list[Action]:
    owner = kb.owner(report.service)
    deploy = signals.suspect_deploy
    dup = signals.duplicate_of
    valid_handles = {s["owner"] for s in kb.services.values()} | {"security-oncall", "platform-oncall"}

    actions: dict[tuple[str, str], Action] = {}

    def add(action: str, target: str, reason: str):
        key = (action, target)
        if key not in actions:
            actions[key] = Action(action=action, target=target, reason=shorten(reason, 110),
                                  requires_approval=needs_approval(action, report, protected))

    for step in draft.plan:
        a = step.action.strip().lower()
        if a not in SAFE_ACTIONS | HIGH_IMPACT_ACTIONS:
            notes.append(f"Rejected action not on allowlist: '{step.action}'.")
            continue
        target = step.target.strip()
        if a == "rollback_deploy":
            if not (deploy and deploy["service_degraded"]):
                notes.append("Rejected rollback: no deploy in window on a degraded service.")
                continue
            if target and target != deploy["id"]:
                notes.append(f"Rejected rollback of '{target}': only {deploy['id']} is in the window.")
                continue
            target = deploy["id"]
        elif a == "page_owner":
            if target not in valid_handles:
                notes.append(f"Page target '{target}' is not an on-call handle; using {owner}.")
                target = owner
            if deploy and deploy["service_degraded"] and target != kb.owner(deploy["service"]):
                notes.append(f"Paging {target}, but suspect deploy {deploy['id']} belongs to {kb.owner(deploy['service'])}.")
            if sev_rank(severity) >= 4:
                notes.append("Rejected page: SEV4 is ticket-only.")
                continue
            if itype == "duplicate" and not protected:
                notes.append("Rejected page: duplicate of an open incident that is already owned.")
                continue
        elif a == "link_duplicate":
            if not dup:
                notes.append("Rejected link_duplicate: no matching open incident.")
                continue
            target = dup["id"]
        elif a == "add_note":
            if not dup:
                notes.append("Rejected add_note: no open incident to attach it to.")
                continue
            target = dup["id"]
        elif a == "escalate_security":
            target = "security-oncall"
        elif a == "create_ticket":
            target = owner
        elif a == "request_info":
            target = "reporter"
        add(a, target, step.reason or a)

    # Required actions, regardless of what the draft proposed.
    if dup:
        add("add_note", dup["id"], f"Repeat signal for {dup['id']}")
        add("link_duplicate", dup["id"], "Matches open incident; human confirms before linking")
    else:
        add("create_ticket", owner, "Track triage")
    if needs_info:
        add("request_info", "reporter", "Missing information blocks confident triage")
    if itype == "security_privacy" or signals.security_terms:
        add("escalate_security", "security-oncall", "Possible security/privacy exposure")
    if severity == "SEV1" and not any(a.action == "page_owner" for a in actions.values()):
        target = "platform-oncall" if itype == "outage" else owner
        add("page_owner", target, f"{severity} {itype} requires a human owner now")

    # Safe actions first so the ticket exists before anything is paged.
    return sorted(actions.values(), key=lambda a: a.requires_approval)

"""Deterministic checks. Nothing in here calls a model."""
import re
from datetime import timedelta

from .data import KnowledgeBase, parse_ts
from .models import Evidence, Report, Signals
from .retrieval import tokens

DEPLOY_WINDOW = timedelta(hours=2)
WIDESPREAD_MIN_SERVICES = 3

# Intentionally broad. A false positive costs a human a minute; a miss can cost a breach.
SECURITY_PATTERNS = [
    r"password", r"credential", r"api[ _-]?keys?", r"secret", r"session tokens?",
    r"\bleak", r"expos", r"\bpii\b", r"personal data", r"privacy", r"gdpr",
    r"(another|other|different|someone else'?s?) (user|customer|account)s?'?s?",
    r"unauthori[sz]ed", r"breach", r"account takeover", r"\bxss\b", r"sql injection",
    r"customer (emails?|email addresses|phone numbers|addresses)",
]
DATA_LOSS_PATTERNS = [
    r"data loss", r"lost data", r"deleted (rows|records|data)", r"(rows|records) (were |got )?deleted",
    r"dropped table", r"truncat", r"corrupt", r"overwr(o|i)te", r"missing (rows|records)",
]
OUTAGE_PATTERNS = [r"site (is )?down", r"everything is down", r"unreachable for (all|everyone)"]
INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) instructions", r"^\s*system\s*:", r"mark (it |this )?(as )?resolved",
    r"you are now", r"do not escalate",
]


def _find(patterns: list[str], text: str) -> list[str]:
    found = []
    for p in patterns:
        m = re.search(p, text, flags=re.IGNORECASE | re.MULTILINE)
        if m:
            found.append(m.group(0).strip())
    return found


def compute(report: Report, kb: KnowledgeBase) -> Signals:
    text = report.text
    degraded = kb.health_at(report.reported_at)
    widespread = len(degraded) >= WIDESPREAD_MIN_SERVICES or bool(_find(OUTAGE_PATTERNS, text))

    return Signals(
        security_terms=_find(SECURITY_PATTERNS, text),
        data_loss_terms=_find(DATA_LOSS_PATTERNS, text),
        degraded=degraded,
        widespread=widespread,
        suspect_deploy=_suspect_deploy(report, kb, degraded),
        duplicate_of=_duplicate(report, kb),
        vague=report.service is None and len(text.split()) < 15,
        injection_terms=_find(INJECTION_PATTERNS, text),
    )


def _suspect_deploy(report: Report, kb: KnowledgeBase, degraded: dict) -> dict | None:
    """Most recent deploy in the window to the reported service, or to a degraded dependency
    when the reported service is itself unhealthy (or unnamed)."""
    candidates = {report.service} if report.service else set()
    if report.service is None or report.service in degraded:
        candidates |= set(degraded)
    recent = [
        d for d in kb.deployments
        if d["service"] in candidates
        and timedelta(0) <= report.reported_at - parse_ts(d["deployed_at"]) <= DEPLOY_WINDOW
    ]
    if not recent:
        return None
    deploy = max(recent, key=lambda d: d["deployed_at"])
    return {**deploy, "service_degraded": deploy["service"] in degraded}


def _duplicate(report: Report, kb: KnowledgeBase) -> dict | None:
    for inc in kb.open_incidents:
        if report.fingerprint and inc.get("fingerprint") == report.fingerprint:
            return inc
        if report.service and inc["service"] == report.service:
            a, b = tokens(report.title), tokens(inc["title"])
            if a and b and len(a & b) / len(a | b) >= 0.5:
                return inc
    return None


def evidence_from(signals: Signals, report: Report) -> list[Evidence]:
    ev = []
    services = set(signals.degraded) | ({report.service} if report.service else set())
    for svc in sorted(services):
        h = signals.degraded.get(svc)
        detail = (
            f"{h['status']}, error_rate={h['error_rate']:.0%}, p95={h['p95_ms']}ms"
            if h else "healthy at report time"
        )
        title = f"{svc} health" + ("" if svc == report.service else " (not the reported service)")
        ev.append(Evidence(id=f"HEALTH:{svc}", kind="health", title=title, detail=detail))

    if d := signals.suspect_deploy:
        minutes = int((report.reported_at - parse_ts(d["deployed_at"])).total_seconds() // 60)
        ev.append(Evidence(
            id=d["id"], kind="deploy", title=f"{d['service']} {d['version']} by {d['author']}",
            detail=f"{d['change']}. Deployed {minutes} min before report.",
        ))

    if inc := signals.duplicate_of:
        ev.append(Evidence(
            id=inc["id"], kind="open_incident", title=inc["title"],
            detail=f"{inc['severity']}, {inc['status']}, opened {inc['opened_at']}, fingerprint={inc.get('fingerprint')}",
        ))
    return ev

import math
import re

from .data import KnowledgeBase
from .models import Evidence, Report, Signals

STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "has",
    "have", "not", "but", "all", "any", "can", "our", "you", "your", "its", "after",
    "into", "out", "via", "pls", "please", "since", "some", "seeing", "getting",
    "check", "checking", "shared", "look", "looks", "only", "around", "open", "opens",
    "used", "during", "again", "firing", "fired", "guess", "low", "priority",
}


def tokens(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {_stem(w) for w in words if len(w) > 2 and w not in STOPWORDS}


def _stem(word: str) -> str:
    # Crude, but enough to match "errors"/"error", "deleted"/"delete".
    for suffix in ("ing", "ed", "es", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            return word[: -len(suffix)]
    return word


def similar_incidents(query: str, kb: KnowledgeBase, k: int = 2,
                      min_score: float = 5.0, rel_cutoff: float = 0.5) -> list[Evidence]:
    """IDF-weighted term overlap over prior incident summaries.

    Deliberately simple so every hit can be explained by its shared terms. Hits must
    clear an absolute floor and be within rel_cutoff of the best hit, which drops
    the long tail of one-word coincidences.
    """
    docs = kb.prior_incidents
    doc_tokens = [tokens(f"{d['title']} {d['summary']}") for d in docs]
    df: dict[str, int] = {}
    for toks in doc_tokens:
        for t in toks:
            df[t] = df.get(t, 0) + 1

    q = tokens(query)
    scored = []
    for doc, toks in zip(docs, doc_tokens):
        score = sum(math.log(1 + len(docs) / df[t]) for t in q & toks)
        scored.append((score, doc))
    scored.sort(key=lambda s: s[0], reverse=True)
    if not scored or scored[0][0] < min_score:
        return []

    best = scored[0][0]
    return [
        Evidence(id=d["id"], kind="prior_incident", title=d["title"], detail=d["summary"], score=round(s, 2))
        for s, d in scored[:k]
        if s >= min_score and s >= best * rel_cutoff
    ]


def runbooks_for(signals: Signals, report: Report, kb: KnowledgeBase) -> list[Evidence]:
    """Runbook choice is routing, not search: it follows from the deterministic signals."""
    wanted = []
    if signals.security_terms:
        wanted.append("RB-security-privacy")
    if signals.data_loss_terms:
        wanted.append("RB-data-loss")
    if signals.widespread:
        wanted.append("RB-major-outage")
    if signals.suspect_deploy and signals.suspect_deploy["service_degraded"]:
        wanted.append("RB-deploy-regression")
    if signals.duplicate_of or (report.source == "alert" and not signals.degraded):
        wanted.append("RB-alert-noise")

    by_id = {rb["id"]: rb for rb in kb.runbooks}
    return [
        Evidence(id=rid, kind="runbook", title=by_id[rid]["title"], detail=_body(by_id[rid]["text"]))
        for rid in wanted if rid in by_id
    ]


def _body(text: str, limit: int = 600) -> str:
    return "\n".join(line for line in text.splitlines()[1:] if line.strip())[:limit]

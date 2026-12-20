from pathlib import Path

from . import llm, policy, retrieval, signals, tools
from .data import ROOT, KnowledgeBase, load
from .models import Report, Triage
from .trace import Tracer

OUT_DIR = ROOT / "out"


def run(report: Report, approver: tools.Approver, *, kb: KnowledgeBase | None = None,
        out_dir: Path = OUT_DIR) -> tuple[Triage, Path]:
    kb = kb or load()
    trace = Tracer(report.id, out_dir)
    trace("report", report)

    sig = signals.compute(report, kb)
    trace("signals", sig)

    evidence = (
        signals.evidence_from(sig, report)
        + retrieval.runbooks_for(sig, report, kb)
        + retrieval.similar_incidents(report.text, kb)
    )
    trace("evidence", [e.model_dump() for e in evidence])

    draft, drafted_by, error = llm.draft(report, sig, evidence, kb)
    trace("draft", {"drafted_by": drafted_by, "error": error, "draft": draft.model_dump()})

    result = policy.apply(report, sig, evidence, draft, drafted_by, kb)
    result.fallback_reason = error
    trace("policy", {"notes": result.policy_notes, "severity": result.severity, "type": result.incident_type})

    tools.execute(result, approver, out_dir / "actions.jsonl", trace)
    trace("result", result)
    return result, trace.path

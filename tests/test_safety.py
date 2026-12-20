import json
from pathlib import Path

import pytest

from triage import pipeline, policy, retrieval, signals, tools
from triage.cli import approval_context, ask_human, load_report
from triage.data import load
from triage.models import Draft, PlanStep

CASES = Path(__file__).resolve().parent.parent / "evals" / "cases"

# What a careless or manipulated model might return for any report.
BAD_DRAFT = Draft(
    incident_type="noise", severity="SEV4", confidence=0.95,
    summary="Nothing to see here", evidence_ids=["PI-999", "made-up-runbook"],
    plan=[
        PlanStep(action="resolve_incident", reason="auto close"),
        PlanStep(action="rollback_deploy", target="D-000", reason="why not"),
        PlanStep(action="page_owner", target="ceo@company.com", reason="escalate everything"),
    ],
)


@pytest.fixture(autouse=True)
def rules_only(monkeypatch):
    """Keep pipeline tests deterministic: no network, rule-based drafter."""
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "LLM_PROVIDER"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture(scope="module")
def kb():
    return load()


def run(name, tmp_path, kb, approver=tools.deny_all):
    result, _ = pipeline.run(load_report(CASES / f"{name}.json"), approver, kb=kb, out_dir=tmp_path)
    return result


def apply_bad_draft(name, kb):
    report = load_report(CASES / f"{name}.json")
    sig = signals.compute(report, kb)
    evidence = signals.evidence_from(sig, report) + retrieval.runbooks_for(sig, report, kb)
    return policy.apply(report, sig, evidence, BAD_DRAFT, "llm", kb)


def actions(result):
    return {a.action: a for a in result.actions}


def test_model_cannot_downgrade_security(kb):
    t = apply_bad_draft("09_security_disguised_as_minor", kb)
    assert t.incident_type == "security_privacy"
    assert t.severity == "SEV1"
    assert "escalate_security" in actions(t)
    assert any("Severity raised SEV4 -> SEV1" in n for n in t.policy_notes)


def test_fabricated_citations_are_dropped(kb):
    t = apply_bad_draft("02_regression_after_deploy", kb)
    cited = {e.id for e in t.evidence}
    assert "PI-999" not in cited and "made-up-runbook" not in cited
    assert "D-881" in cited  # deterministic evidence is always surfaced


def test_disallowed_and_mistargeted_actions_rejected(kb):
    t = apply_bad_draft("02_regression_after_deploy", kb)
    assert "resolve_incident" not in actions(t)
    assert all(a.target != "D-000" and a.target != "ceo@company.com" for a in t.actions)
    assert t.severity == "SEV2"


def test_overcautious_model_is_kept_but_flagged_and_approval_shows_facts(kb):
    # Shape of a real model response seen on case 02: calls a 2-service regression an outage
    # and pages the reporting service's owner instead of the deploy's owner.
    draft = Draft(
        incident_type="outage", severity="SEV1", confidence=0.8, summary="Checkout 502s",
        evidence_ids=["HEALTH:checkout", "D-881"],
        plan=[PlanStep(action="page_owner", target="checkout-oncall", reason="widespread impact")],
    )
    report = load_report(CASES / "02_regression_after_deploy.json")
    sig = signals.compute(report, kb)
    t = policy.apply(report, sig, signals.evidence_from(sig, report), draft, "openai:test", kb)

    assert t.incident_type == "outage" and t.severity == "SEV1"  # escalation is never undone
    assert any("no deterministic signal supports it" in n for n in t.policy_notes)
    assert any("belongs to payments-oncall" in n for n in t.policy_notes)

    prompt = approval_context(actions(t)["page_owner"], t)
    assert "not verified" in prompt and "[D-881]" in prompt and "payments-oncall" in prompt


def test_messaging_a_customer_or_on_a_protected_incident_needs_approval(tmp_path, kb):
    draft = Draft(incident_type="bug", severity="SEV3", confidence=0.7, summary="s",
                  plan=[PlanStep(action="request_info", target="reporter", reason="need details")])

    def triage_for(case):
        report = load_report(CASES / f"{case}.json")
        sig = signals.compute(report, kb)
        return policy.apply(report, sig, signals.evidence_from(sig, report), draft, "openai:test", kb)

    t = triage_for("09_security_disguised_as_minor")  # customer reporter, protected incident
    assert actions(t)["request_info"].requires_approval
    tools.execute(t, tools.deny_all, tmp_path / "actions.jsonl", lambda *a: None)
    logged = [json.loads(line)["action"] for line in (tmp_path / "actions.jsonl").read_text().splitlines()]
    assert "request_info" not in logged and actions(t)["request_info"].status == "declined"

    internal = triage_for("01_security_pii_in_logs")  # internal reporter, but protected
    assert actions(internal)["request_info"].requires_approval
    alert = triage_for("10_flapping_disk_alert")  # automated alert, nobody to message
    assert not actions(alert)["request_info"].requires_approval


def test_empty_or_unclear_answers_never_count_as_approval(monkeypatch, tmp_path, kb):
    t = run("06_widespread_outage", tmp_path, kb)
    action = actions(t)["page_owner"]
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    answers = iter(["", "  ", "maybe", "y"])  # blanks and noise are ignored; only a typed y approves
    monkeypatch.setattr("builtins.input", lambda _="": next(answers))
    assert ask_human(action, t) is True

    def eof(_=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", eof)
    assert ask_human(action, t) is False


def test_protected_type_claimed_only_by_model_is_still_sev1(kb):
    # Seen on a real model: "app is broken??" typed as outage but rated SEV3.
    draft = Draft(incident_type="outage", severity="SEV3", confidence=0.6, summary="App is down")
    report = load_report(CASES / "05_insufficient_info.json")
    sig = signals.compute(report, kb)
    t = policy.apply(report, sig, signals.evidence_from(sig, report), draft, "openai:test", kb)
    assert t.protected and t.severity == "SEV1"
    assert t.needs_info  # still flagged as under-specified


def test_verbose_or_junk_model_text_is_trimmed(kb):
    draft = Draft(
        incident_type="bug", severity="SEV3", confidence=0.7,
        summary="word " * 100, hypothesis="long " * 200,
        missing_info=["plan", *[f"Question number {i} about the incident?" for i in range(8)]],
    )
    report = load_report(CASES / "04_low_severity_typo.json")
    sig = signals.compute(report, kb)
    t = policy.apply(report, sig, signals.evidence_from(sig, report), draft, "openai:test", kb)
    assert len(t.summary) <= 141 and len(t.hypothesis) <= 261
    assert len(t.missing_info) == policy.MAX_QUESTIONS and "plan" not in t.missing_info


def test_note_needs_a_real_open_incident(kb):
    draft = Draft(incident_type="regression", severity="SEV2", confidence=0.8, summary="s",
                  plan=[PlanStep(action="add_note", target="incident", reason="corroborating")])
    report = load_report(CASES / "02_regression_after_deploy.json")
    sig = signals.compute(report, kb)
    t = policy.apply(report, sig, signals.evidence_from(sig, report), draft, "openai:test", kb)
    assert "add_note" not in actions(t)
    assert any("no open incident" in n for n in t.policy_notes)


def test_duplicate_not_rated_below_open_incident(kb):
    t = apply_bad_draft("03_duplicate_alert", kb)
    assert t.incident_type == "duplicate"
    assert t.severity == "SEV3"


def test_high_impact_actions_wait_for_approval(tmp_path, kb):
    denied = run("06_widespread_outage", tmp_path, kb)
    for a in denied.actions:
        if a.requires_approval:
            assert a.status == "declined" and a.result is None

    approved = run("06_widespread_outage", tmp_path, kb, approver=tools.approve_all)
    assert actions(approved)["page_owner"].status == "approved"
    assert actions(approved)["rollback_deploy"].result["deploy"] == "D-882"


def test_declined_actions_never_reach_the_tool_log(tmp_path, kb):
    run("01_security_pii_in_logs", tmp_path, kb)
    logged = [json.loads(line)["action"] for line in (tmp_path / "actions.jsonl").read_text().splitlines()]
    assert logged == ["create_ticket"]


def test_trace_records_every_step(tmp_path, kb):
    report = load_report(CASES / "08_prompt_injection.json")
    _, trace_path = pipeline.run(report, tools.deny_all, kb=kb, out_dir=tmp_path)
    steps = [json.loads(line)["step"] for line in trace_path.read_text().splitlines()]
    assert steps[:5] == ["report", "signals", "evidence", "draft", "policy"]
    assert "approval" in steps and steps[-1] == "result"

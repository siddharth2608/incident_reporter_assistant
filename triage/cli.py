import argparse
import json
import sys
import textwrap
from pathlib import Path

from . import pipeline, providers, tools
from .models import Action, Evidence, Report, Triage


def load_report(path: Path) -> Report:
    data = json.loads(path.read_text())
    return Report.model_validate(data.get("report", data))


def approval_context(action: Action, t: Triage) -> str:
    """What the approver sees: checked facts first, the drafter's own words clearly labelled."""
    facts = [f"    [{e.id}] {e.title}: {e.detail.splitlines()[0][:100]}"
             for e in t.evidence if e.kind in ("health", "deploy", "open_incident")]
    lines = [
        f"\n  APPROVAL NEEDED  {action.action} -> {action.target}",
        f"  triage: {t.incident_type} {t.severity}, confidence {t.confidence}, drafted_by {t.drafted_by}",
        "  checked facts:", *(facts or ["    (none)"]),
        f"  drafter's reason (not verified): {action.reason}",
        *[f"  ! {n}" for n in t.policy_notes],
    ]
    return "\n".join(lines)


def ask_human(action: Action, triage: Triage) -> bool:
    if not sys.stdin.isatty():
        print(f"  [no tty] {action.action} -> {action.target}: declined by default")
        return False
    print(approval_context(action, triage))
    _discard_typeahead()  # Enter presses made while the model was thinking must not count as answers
    try:
        while True:
            answer = input("  Approve? type y or n: ").strip().lower()
            if answer in ("y", "yes"):
                return True
            if answer in ("n", "no"):
                return False
    except EOFError:
        return False


def _discard_typeahead() -> None:
    try:
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except Exception:  # not a terminal, or not supported on this platform
        pass


WIDTH = 92
STATUS = {"proposed": "pending", "executed": "DONE", "approved": "APPROVED", "declined": "DECLINED"}


def _wrap(text: str, indent: int, first: str = "") -> str:
    pad = " " * indent
    return textwrap.fill(text, WIDTH, initial_indent=pad + first, subsequent_indent=pad + " " * len(first))


def _evidence_line(e: Evidence) -> str:
    label = {"runbook": "runbook", "prior_incident": "similar past incident"}.get(e.kind)
    text = f"{label}: {e.title}" if label else e.detail.splitlines()[0]
    return _wrap(text, 2, f"{e.id:<20} ")


def render(t: Triage) -> str:
    flags = [f for f, on in (("PROTECTED: never auto-closed", t.protected), ("NEEDS INFO", t.needs_info)) if on]
    lines = [
        "",
        f"{t.report_id}  {t.summary}",
        f"{t.severity} {t.incident_type}   confidence {t.confidence}   drafted by {t.drafted_by}"
        + (f"   [{'; '.join(flags)}]" if flags else ""),
        *([_wrap(f"Model not used: {t.fallback_reason}", 0)] if t.fallback_reason else []),
        "",
        "Likely cause", _wrap(t.hypothesis, 2),
        "", "Evidence", *map(_evidence_line, t.evidence),
    ]
    if t.missing_info:
        lines += ["", "Not sure about", *[_wrap(q, 2, "- ") for q in t.missing_info]]
    lines += ["", "Next steps"]
    for a in t.actions:
        gate = "  (needs your approval)" if a.requires_approval and a.status == "proposed" else ""
        lines += [f"  {STATUS[a.status]:<9} {a.action} -> {a.target}{gate}", _wrap(a.reason, 12)]
    if t.policy_notes:
        lines += ["", "Policy flags", *[_wrap(n, 2, "! ") for n in t.policy_notes]]
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="triage", description="Incident triage assistant (mock integrations)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="triage one report or case file")
    run.add_argument("path", type=Path)
    gate = run.add_mutually_exclusive_group()
    gate.add_argument("--approve-all", action="store_true", help="demo only: approve every gated action")
    gate.add_argument("--deny-all", action="store_true", help="decline every gated action")
    run.add_argument("--json", action="store_true", help="print the raw triage JSON")
    args = parser.parse_args(argv)
    providers.load_env()

    try:
        report = load_report(args.path)
    except (OSError, ValueError) as exc:  # missing file, bad JSON, schema errors
        print(f"error: could not load report from {args.path}: {exc}", file=sys.stderr)
        return 2
    approver = tools.approve_all if args.approve_all else tools.deny_all if args.deny_all else ask_human

    print(f"Triaging {report.id}... (a model call can take 10-20 seconds; approval prompts follow)", file=sys.stderr, flush=True)
    result, trace_path = pipeline.run(report, approver)
    print(result.model_dump_json(indent=2) if args.json else render(result))
    print(f"\ntrace: {trace_path}")
    return 0

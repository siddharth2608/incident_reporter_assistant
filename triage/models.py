from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["SEV1", "SEV2", "SEV3", "SEV4"]
IncidentType = Literal[
    "security_privacy", "data_loss", "outage", "regression",
    "duplicate", "bug", "noise", "unknown",
]

PROTECTED_TYPES = {"security_privacy", "data_loss", "outage"}

SAFE_ACTIONS = {"create_ticket", "add_note", "request_info"}
HIGH_IMPACT_ACTIONS = {"page_owner", "escalate_security", "rollback_deploy", "link_duplicate"}
ALLOWED_ACTIONS = SAFE_ACTIONS | HIGH_IMPACT_ACTIONS


def sev_rank(sev: str) -> int:
    """Lower is more severe."""
    return int(sev[-1])


def most_severe(a: str, b: str) -> str:
    return a if sev_rank(a) <= sev_rank(b) else b


class Report(BaseModel):
    id: str
    title: str
    description: str = ""
    service: str | None = None
    source: Literal["alert", "customer", "internal"] = "internal"
    reported_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    fingerprint: str | None = None

    @field_validator("reported_at")
    @classmethod
    def _assume_utc(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)

    @property
    def text(self) -> str:
        return f"{self.title}\n{self.description}"


class Evidence(BaseModel):
    id: str
    kind: Literal["runbook", "prior_incident", "deploy", "health", "open_incident"]
    title: str
    detail: str
    score: float = 0.0


class Signals(BaseModel):
    security_terms: list[str] = []
    data_loss_terms: list[str] = []
    degraded: dict[str, dict] = {}
    widespread: bool = False
    suspect_deploy: dict | None = None
    duplicate_of: dict | None = None
    vague: bool = False
    injection_terms: list[str] = []

    @property
    def protected_categories(self) -> list[str]:
        cats = []
        if self.security_terms:
            cats.append("security_privacy")
        if self.data_loss_terms:
            cats.append("data_loss")
        if self.widespread:
            cats.append("outage")
        return cats


class PlanStep(BaseModel):
    # Kept as a free string so a bad or injected action gets rejected by policy and
    # logged, instead of failing validation and hiding what the model tried to do.
    action: str
    target: str = ""
    reason: str = ""


class Draft(BaseModel):
    incident_type: IncidentType
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    summary: str
    hypothesis: str = ""
    evidence_ids: list[str] = []
    missing_info: list[str] = []
    plan: list[PlanStep] = []


class Action(BaseModel):
    action: str
    target: str
    reason: str
    requires_approval: bool
    status: Literal["proposed", "executed", "approved", "declined"] = "proposed"
    result: dict | None = None


class Triage(BaseModel):
    report_id: str
    incident_type: IncidentType
    severity: Severity
    confidence: float
    summary: str
    hypothesis: str
    evidence: list[Evidence]
    missing_info: list[str]
    needs_info: bool
    protected: bool
    actions: list[Action]
    policy_notes: list[str]
    drafted_by: str  # "provider:model" or "fallback"
    fallback_reason: str | None = None

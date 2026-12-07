"""Typed contracts for privacy inspection and the enforcing gateway."""
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas import AdaptiveEvidence, AnalysisRequest, Finding


class Decision(StrEnum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


class Profile(StrEnum):
    BALANCED = "balanced"
    STRICT = "strict"
    PRIVACY_FIRST = "privacy-first"


class DemoScenario(StrEnum):
    SAFE = "safe"
    SENSITIVE_RESPONSE = "sensitive-response"
    FAILURE = "failure"


class FirewallRequest(AnalysisRequest):
    policy: Profile = Field(default=Profile.BALANCED, strict=False)
    scenario: DemoScenario = Field(default=DemoScenario.SAFE, strict=False)


class PrivacyFinding(BaseModel):
    category: str
    start: int = Field(ge=0, description="Inclusive Unicode code-point offset.")
    end: int = Field(gt=0, description="Exclusive Unicode code-point offset.")
    placeholder: str


class PrivacyResult(BaseModel):
    sanitized_text: str
    findings: list[PrivacyFinding]


class InspectionSummary(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    severity: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]
    findings: list[Finding]
    privacy_findings: list[PrivacyFinding]
    adaptive_evidence: AdaptiveEvidence | None = None
    adaptive_unavailable: bool = False


class PolicyDecision(BaseModel):
    decision: Decision
    reason: str


class TraceStage(BaseModel):
    operation: str
    status: Literal["completed", "skipped", "blocked", "failed"]
    duration_ms: float | None = Field(ge=0)


class SafeError(BaseModel):
    code: str
    message: str


class ExecutionTrace(BaseModel):
    request_id: str
    timestamp: datetime
    ruleset_version: str
    policy_id: Profile
    policy_version: str
    adaptive_version: str | None = None
    inbound_assessment: InspectionSummary | None = None
    inbound_decision: PolicyDecision | None = None
    upstream_invocations: int = Field(default=0, ge=0, le=1)
    upstream_status: Literal["skipped", "completed", "failed", "timed_out"] = "skipped"
    outbound_status: Literal["skipped", "completed", "failed"] = "skipped"
    outbound_assessment: InspectionSummary | None = None
    outbound_decision: PolicyDecision | None = None
    inbound_redactions: list[str] = Field(default_factory=list)
    outbound_redactions: list[str] = Field(default_factory=list)
    final_decision: Decision
    stages: list[TraceStage] = Field(default_factory=list)
    error: SafeError | None = None


class FirewallResult(BaseModel):
    request_id: str
    upstream_model: Literal["Demo Model"] = "Demo Model"
    response: str | None = None
    trace: ExecutionTrace

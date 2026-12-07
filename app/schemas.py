"""Public scanner contract."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_PROMPT_LENGTH = 8000


class AnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    prompt: str = Field(min_length=1, max_length=MAX_PROMPT_LENGTH, examples=["Summarize the meeting notes."])

    @field_validator("prompt")
    @classmethod
    def reject_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Enter a prompt that contains text.")
        if any("\ud800" <= character <= "\udfff" for character in value):
            raise ValueError("Prompt must contain valid Unicode.")
        return value


class Finding(BaseModel):
    rule_id: str
    category: str
    explanation: str
    start: int = Field(description="Inclusive Unicode code-point offset in the original prompt.")
    end: int = Field(description="Exclusive Unicode code-point offset in the original prompt.")
    weight: int


class AdaptiveEvidence(BaseModel):
    finding_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    similarity_basis_points: int = Field(ge=0, le=10_000)
    baseline_risk_score: int = Field(ge=0, lt=25)


class AnalysisResult(BaseModel):
    request_id: str
    risk_score: int = Field(ge=0, le=100)
    severity: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]
    recommendation: Literal["ALLOW", "REVIEW", "BLOCK"]
    explanation: str
    findings: list[Finding]
    latency_ms: float = Field(ge=0)
    ruleset_version: str
    enforced: Literal[False] = False
    adaptive_version: str | None = None
    adaptive_evidence: AdaptiveEvidence | None = None
    adaptive_unavailable: bool = False

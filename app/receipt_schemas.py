"""ShieldProof v1 wire types. All properties are required, including nullable ones."""
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.firewall_schemas import FirewallResult
from app.schemas import MAX_PROMPT_LENGTH

SCHEMA_VERSION = "1"
ALGORITHM = "Ed25519"
MAX_RECEIPT_BYTES = 512 * 1024

Identifier = Annotated[str, Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")]
Version = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[0-9A-Za-z][0-9A-Za-z.+-]*$")]
Fingerprint = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
KeyId = Annotated[str, Field(pattern=r"^ed25519:[0-9a-f]{64}$")]
KeyMode = Literal["ephemeral", "persistent"]
Verdict = Literal["ALLOW", "REVIEW", "REDACT", "BLOCK"]
StageStatus = Literal["completed", "skipped", "blocked", "failed"]
Category = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,47}$")]

STAGE_ORDER = (
    "inbound_security", "inbound_privacy", "inbound_policy", "inbound_redaction",
    "upstream_invocation", "outbound_security", "outbound_privacy", "outbound_policy", "outbound_redaction",
)


class ReceiptModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class EvidenceSpan(ReceiptModel):
    start: int = Field(ge=0, lt=MAX_PROMPT_LENGTH)
    end: int = Field(gt=0, le=MAX_PROMPT_LENGTH)

    @model_validator(mode="after")
    def require_nonempty_span(self):
        if self.start >= self.end:
            raise ValueError("Evidence must span at least one code point.")
        return self


class RuleEvidence(EvidenceSpan):
    rule_id: str = Field(pattern=r"^PS-[0-9]{3,8}$")
    weight: int = Field(ge=0, le=100)


class PrivacyEvidence(EvidenceSpan):
    category: Category


class ReceiptAssessment(ReceiptModel):
    risk_score: int = Field(ge=0, le=100)
    severity: Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]
    findings: list[RuleEvidence] = Field(max_length=MAX_PROMPT_LENGTH)
    privacy_findings: list[PrivacyEvidence] = Field(max_length=MAX_PROMPT_LENGTH)


class ReceiptStage(ReceiptModel):
    operation: Literal[
        "inbound_security", "inbound_privacy", "inbound_policy", "inbound_redaction",
        "upstream_invocation", "outbound_security", "outbound_privacy", "outbound_policy", "outbound_redaction",
    ]
    status: StageStatus
    duration_us: int | None = Field(ge=0, le=9_007_199_254_740_991)

    @model_validator(mode="after")
    def require_duration_for_executed_stage(self):
        if (self.duration_us is None) != (self.status == "skipped"):
            raise ValueError("Only skipped stages have no measured duration.")
        return self


class ReceiptPayload(ReceiptModel):
    schema_version: Literal["1"]
    receipt_id: Identifier
    request_id: Identifier
    timestamp: str = Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z$")
    ruleset_version: Version
    policy_id: Literal["balanced", "strict", "privacy-first"]
    policy_version: Version
    upstream_model: Literal["Demo Model"]
    inbound_assessment: ReceiptAssessment | None
    inbound_decision: Verdict | None
    upstream_invocations: int = Field(ge=0, le=1)
    upstream_status: Literal["skipped", "completed", "failed", "timed_out"]
    outbound_status: Literal["skipped", "completed", "failed"]
    outbound_assessment: ReceiptAssessment | None
    outbound_decision: Verdict | None
    inbound_redactions: list[Category] = Field(max_length=64)
    outbound_redactions: list[Category] = Field(max_length=64)
    final_decision: Verdict
    stages: list[ReceiptStage] = Field(min_length=len(STAGE_ORDER), max_length=len(STAGE_ORDER))
    error_code: Literal["inbound_inspection_failed", "outbound_inspection_failed", "upstream_timeout", "upstream_failed"] | None
    signing_algorithm: Literal["Ed25519"]
    signing_key_id: KeyId
    public_key_fingerprint: Fingerprint
    key_mode: KeyMode

    @field_validator("timestamp")
    @classmethod
    def validate_calendar_timestamp(cls, value: str) -> str:
        datetime.fromisoformat(value)
        return value

    @field_validator("inbound_redactions", "outbound_redactions")
    @classmethod
    def require_sorted_categories(cls, value: list[str]) -> list[str]:
        if value != sorted(set(value)):
            raise ValueError("Redactions must have unique categories in sorted order.")
        return value

    @model_validator(mode="after")
    def validate_consistency(self):
        if tuple(stage.operation for stage in self.stages) != STAGE_ORDER:
            raise ValueError("Unsupported execution stage order.")
        if (self.upstream_invocations == 0) != (self.upstream_status == "skipped"):
            raise ValueError("Upstream status and invocation count disagree.")
        if self.signing_key_id.split(":")[1] != self.public_key_fingerprint.split(":")[1]:
            raise ValueError("Key identifier and fingerprint disagree.")
        return self


class ReceiptAdaptiveEvidence(ReceiptModel):
    finding_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    similarity_basis_points: int = Field(ge=0, le=10_000)
    baseline_risk_score: int = Field(ge=0, lt=25)


class ReceiptPayloadV2(ReceiptPayload):
    schema_version: Literal["2"]
    adaptive_version: str = Field(pattern=r"^sl-[1-9][0-9]{0,18}$")
    inbound_adaptive_evidence: ReceiptAdaptiveEvidence | None
    outbound_adaptive_evidence: ReceiptAdaptiveEvidence | None
    adaptive_unavailable: bool


class ShieldProofReceipt(ReceiptModel):
    payload: ReceiptPayload | ReceiptPayloadV2 = Field(discriminator="schema_version")
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


class SignedFirewallResult(FirewallResult):
    receipt: ShieldProofReceipt


class PublicKeyInfo(ReceiptModel):
    signing_algorithm: Literal["Ed25519"]
    signing_key_id: KeyId
    public_key_fingerprint: Fingerprint
    key_mode: KeyMode
    public_key_pem: str


class VerificationResult(ReceiptModel):
    valid: bool
    status: Literal["verified", "key_mismatch", "invalid_signature"]
    receipt_id: Identifier | None

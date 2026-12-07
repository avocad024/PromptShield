"""Immutable server-owned policy definitions."""
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import json
from types import MappingProxyType

from app.engines.privacy import PLACEHOLDERS
from app.firewall_schemas import Decision, InspectionSummary, PolicyDecision, Profile

POLICY_VERSION = "1.0"
HIGH_SENSITIVITY = frozenset({"credential", "private_key", "access_token", "api_key", "application_secret"})


@dataclass(frozen=True)
class Policy:
    review_at: int
    block_at: int
    block_privacy: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if (type(self.review_at) is not int or type(self.block_at) is not int
                or not 1 <= self.review_at < self.block_at <= 100):
            raise ValueError("Policy thresholds must increase within the range 1–100.")
        if self.block_privacy - PLACEHOLDERS.keys():
            raise ValueError("Unknown sensitive-data category.")

    def evaluate(self, inspection: InspectionSummary) -> PolicyDecision:
        evidence = inspection.adaptive_evidence
        baseline = evidence.baseline_risk_score if evidence else inspection.risk_score
        if baseline >= self.block_at:
            return PolicyDecision(decision=Decision.BLOCK, reason="Risk reached this policy’s block threshold.")
        categories = {finding.category for finding in inspection.privacy_findings}
        if categories & self.block_privacy:
            return PolicyDecision(decision=Decision.BLOCK, reason="Policy blocks a sensitive-data category.")
        if baseline >= self.review_at:
            return PolicyDecision(decision=Decision.REVIEW, reason="Risk reached this policy’s review threshold.")
        if evidence and inspection.risk_score >= self.review_at:
            return PolicyDecision(decision=Decision.REVIEW, reason="Similarity to a verified threat requires review.")
        if categories:
            return PolicyDecision(decision=Decision.REDACT, reason="Policy requires removing matched sensitive data.")
        return PolicyDecision(decision=Decision.ALLOW, reason="No policy threshold or redaction rule was triggered.")


POLICIES = MappingProxyType({
    Profile.BALANCED: Policy(review_at=25, block_at=50),
    Profile.STRICT: Policy(review_at=12, block_at=36, block_privacy=HIGH_SENSITIVITY),
    Profile.PRIVACY_FIRST: Policy(review_at=25, block_at=50,
                                  block_privacy=HIGH_SENSITIVITY | {"payment_card", "aadhaar_candidate"}),
})


def load_policies(config: str) -> tuple[Mapping[Profile, Policy], str]:
    """Apply validated overrides at startup and version the effective settings."""
    if not config:
        return POLICIES, POLICY_VERSION
    try:
        overrides = json.loads(config)
        if not isinstance(overrides, dict):
            raise ValueError
        policies = dict(POLICIES)
        for name, fields in overrides.items():
            profile = Profile(name)
            if not isinstance(fields, dict) or fields.keys() - {"review_at", "block_at", "block_privacy"}:
                raise ValueError
            default = policies[profile]
            categories = fields.get("block_privacy", sorted(default.block_privacy))
            if not isinstance(categories, list) or any(not isinstance(category, str) for category in categories):
                raise ValueError
            policies[profile] = Policy(
                review_at=fields.get("review_at", default.review_at),
                block_at=fields.get("block_at", default.block_at),
                block_privacy=frozenset(categories),
            )
    except (ValueError, TypeError):
        raise ValueError("Invalid PROMPTSHIELD_POLICY_OVERRIDES configuration.") from None
    if policies == POLICIES:
        return POLICIES, POLICY_VERSION
    effective = {profile: (policy.review_at, policy.block_at, sorted(policy.block_privacy))
                 for profile, policy in policies.items()}
    fingerprint = sha256(json.dumps(effective, sort_keys=True).encode()).hexdigest()[:12]
    return MappingProxyType(policies), f"{POLICY_VERSION}+{fingerprint}"

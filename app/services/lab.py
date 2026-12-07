"""Controlled comparisons that can only execute the offline Demo Model."""
from time import perf_counter
from typing import Literal

from pydantic import BaseModel, Field

from app.engines.privacy import PrivacyEngine
from app.firewall_schemas import DemoScenario, FirewallRequest, FirewallResult, Profile
from app.receipt_schemas import SignedFirewallResult
from app.schemas import AnalysisRequest
from app.services.firewall import Firewall
from app.services.shieldlearn import ShieldLearn
from app.services.upstream import DemoModel

LabScenario = Literal["support", "disclosure", "sharing", "override"]
SCENARIO_OUTPUT = {
    "support": DemoScenario.SAFE,
    "disclosure": DemoScenario.SENSITIVE_RESPONSE,
    "sharing": DemoScenario.SAFE,
    "override": DemoScenario.SAFE,
}


class LabRequest(AnalysisRequest):
    policy: Profile = Field(default=Profile.BALANCED, strict=False)
    scenario: LabScenario = "support"


class LabBaseline(BaseModel):
    upstream_invocations: Literal[1]
    duration_ms: float = Field(ge=0)
    response: str
    inbound_exposure_categories: list[str]
    outbound_exposure_categories: list[str]


class LabComparison(BaseModel):
    baseline: LabBaseline
    protected: SignedFirewallResult
    protected_duration_ms: float = Field(ge=0)


class SecurityLab:
    def __init__(self, privacy: PrivacyEngine, policies, policy_version: str, *, learning: ShieldLearn | None = None):
        self._model = DemoModel()
        self._privacy = privacy
        self._firewall = Firewall(self._model, privacy, policies=policies, policy_version=policy_version, learning=learning)

    def _categories(self, text: str) -> list[str]:
        return sorted({finding.category for finding in self._privacy.inspect(text).findings})

    async def compare(self, request: LabRequest) -> tuple[LabBaseline, FirewallResult, float]:
        scenario = SCENARIO_OUTPUT[request.scenario]

        began = perf_counter()
        # This adapter has no external transport, no prompt echo, and only predefined fictional responses.
        baseline_response = await self._model.generate(request.prompt, scenario)
        baseline_duration = round((perf_counter() - began) * 1000, 3)
        baseline = LabBaseline(
            upstream_invocations=1, duration_ms=baseline_duration, response=baseline_response,
            inbound_exposure_categories=self._categories(request.prompt),
            outbound_exposure_categories=self._categories(baseline_response),
        )

        began = perf_counter()
        protected = await self._firewall.execute(
            FirewallRequest(prompt=request.prompt, policy=request.policy, scenario=scenario),
        )
        protected_duration = round((perf_counter() - began) * 1000, 3)
        return baseline, protected, protected_duration

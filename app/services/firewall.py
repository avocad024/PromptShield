"""Enforce inbound and outbound decisions and collect per-request metadata."""
from asyncio import timeout
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from time import perf_counter
from uuid import uuid4

from app.engines.analyzer import RULESET_VERSION, analyze
from app.engines.policy import POLICIES, POLICY_VERSION, Policy
from app.engines.privacy import PrivacyEngine
from app.firewall_schemas import (
    Decision, ExecutionTrace, FirewallRequest, FirewallResult, InspectionSummary, PrivacyResult, Profile, SafeError,
    TraceStage,
)
from app.schemas import AnalysisRequest, AnalysisResult
from app.services.shieldlearn import LearningSession, ShieldLearn
from app.services.upstream import ModelAdapter

OPERATIONS = (
    "inbound_security", "inbound_privacy", "inbound_policy", "inbound_redaction",
    "upstream_invocation", "outbound_security", "outbound_privacy", "outbound_policy", "outbound_redaction",
)
HELD = frozenset({Decision.BLOCK, Decision.REVIEW})


class Stages:
    def __init__(self) -> None:
        self.entries: dict[str, TraceStage] = {}

    @contextmanager
    def measure(self, operation: str) -> Iterator[TraceStage]:
        entry = TraceStage(operation=operation, status="completed", duration_ms=None)
        self.entries[operation] = entry
        began = perf_counter()
        try:
            yield entry
        except Exception:
            entry.status = "failed"
            raise
        finally:
            entry.duration_ms = round((perf_counter() - began) * 1000, 3)

    def report(self) -> list[TraceStage]:
        return [self.entries.get(operation) or TraceStage(operation=operation, status="skipped", duration_ms=None)
                for operation in OPERATIONS]


class Firewall:
    def __init__(self, adapter: ModelAdapter, privacy: PrivacyEngine, *,
                 inspect_prompt: Callable[[str], AnalysisResult] = analyze, timeout_seconds: float = 3,
                 policies: Mapping[Profile, Policy] = POLICIES, policy_version: str = POLICY_VERSION,
                 learning: ShieldLearn | None = None) -> None:
        if not 0 < timeout_seconds <= 30:
            raise ValueError("Upstream timeout must be greater than zero and at most 30 seconds.")
        self.adapter = adapter
        self.privacy = privacy
        self.inspect_prompt = inspect_prompt
        self.timeout_seconds = timeout_seconds
        self.policies = policies
        self.policy_version = policy_version
        self.learning = learning

    def _inspect(self, content: str, stages: Stages, direction: str, learning: LearningSession | None) -> tuple[InspectionSummary, PrivacyResult]:
        with stages.measure(f"{direction}_security"):
            # Validate model output at the trust boundary before running any matcher.
            AnalysisRequest(prompt=content)
            assessment = (learning.inspect(content, collect=direction == "inbound", baseline_analyzer=self.inspect_prompt)
                          if learning else self.inspect_prompt(content))
        with stages.measure(f"{direction}_privacy"):
            privacy = self.privacy.inspect(content)
        return InspectionSummary(risk_score=assessment.risk_score, severity=assessment.severity,
                                 findings=assessment.findings, privacy_findings=privacy.findings,
                                 adaptive_evidence=assessment.adaptive_evidence,
                                 adaptive_unavailable=assessment.adaptive_unavailable), privacy

    def _verify_redaction(self, privacy: PrivacyResult, policy: Policy, learning: LearningSession | None) -> str:
        text = privacy.sanitized_text
        AnalysisRequest(prompt=text)
        residual = self.privacy.inspect(text)
        assessment = learning.inspect(text, baseline_analyzer=self.inspect_prompt) if learning else self.inspect_prompt(text)
        summary = InspectionSummary(risk_score=assessment.risk_score, severity=assessment.severity,
                                    findings=assessment.findings, privacy_findings=residual.findings,
                                    adaptive_evidence=assessment.adaptive_evidence,
                                    adaptive_unavailable=assessment.adaptive_unavailable)
        if policy.evaluate(summary).decision is not Decision.ALLOW:
            raise ValueError("Redaction verification did not clear policy.")
        return text

    async def execute(self, request: FirewallRequest) -> FirewallResult:
        policy = self.policies[request.policy]
        stages = Stages()
        learning = self.learning.capture() if self.learning else None
        trace = ExecutionTrace(request_id=str(uuid4()), timestamp=datetime.now(UTC), ruleset_version=RULESET_VERSION,
                               policy_id=request.policy, policy_version=self.policy_version, final_decision=Decision.BLOCK,
                               adaptive_version=learning.version if learning else None)

        def result(response: str | None = None) -> FirewallResult:
            trace.stages = stages.report()
            return FirewallResult(request_id=trace.request_id, response=response, trace=trace)

        def failed(code: str, message: str) -> FirewallResult:
            trace.error = SafeError(code=code, message=message)
            return result()

        try:
            trace.inbound_assessment, inbound_privacy = self._inspect(request.prompt, stages, "inbound", learning)
            with stages.measure("inbound_policy") as stage:
                trace.inbound_decision = policy.evaluate(trace.inbound_assessment)
                if trace.inbound_decision.decision in HELD:
                    stage.status = "blocked"
                    trace.final_decision = trace.inbound_decision.decision
            if trace.inbound_decision.decision in HELD:
                return result()
            approved = request.prompt
            if trace.inbound_decision.decision is Decision.REDACT:
                with stages.measure("inbound_redaction"):
                    approved = self._verify_redaction(inbound_privacy, policy, learning)
                    trace.inbound_redactions = sorted({finding.category for finding in inbound_privacy.findings})
        except Exception:
            return failed("inbound_inspection_failed", "Inbound inspection or redaction could not be completed.")

        try:
            with stages.measure("upstream_invocation"):
                async with timeout(self.timeout_seconds) as deadline:
                    trace.upstream_invocations += 1
                    output = await self.adapter.generate(approved, request.scenario)
                if deadline.expired():
                    raise TimeoutError
                trace.upstream_status = "completed"
        except TimeoutError:
            trace.upstream_status = "timed_out"
            return failed("upstream_timeout", "Demo Model did not respond before the deadline.")
        except Exception:
            trace.upstream_status = "failed"
            return failed("upstream_failed", "Demo Model could not return a response.")

        try:
            trace.outbound_assessment, outbound_privacy = self._inspect(output, stages, "outbound", learning)
            trace.outbound_status = "completed"
            with stages.measure("outbound_policy") as stage:
                trace.outbound_decision = policy.evaluate(trace.outbound_assessment)
                if trace.outbound_decision.decision in HELD:
                    stage.status = "blocked"
                    trace.final_decision = trace.outbound_decision.decision
            if trace.outbound_decision.decision in HELD:
                return result()
            if trace.outbound_decision.decision is Decision.REDACT:
                with stages.measure("outbound_redaction"):
                    output = self._verify_redaction(outbound_privacy, policy, learning)
                    trace.outbound_redactions = sorted({finding.category for finding in outbound_privacy.findings})
        except Exception:
            trace.outbound_status = "failed"
            return failed("outbound_inspection_failed", "Outbound inspection or redaction could not be completed.")

        trace.final_decision = Decision.REDACT if trace.inbound_redactions or trace.outbound_redactions else Decision.ALLOW
        return result(output)

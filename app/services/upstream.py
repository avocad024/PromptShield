"""Server-side model adapter contract and deterministic offline implementation."""
from typing import Protocol

from app.firewall_schemas import DemoScenario


class ModelAdapter(Protocol):
    async def generate(self, approved_prompt: str, scenario: DemoScenario) -> str: ...


class DemoModel:
    async def generate(self, approved_prompt: str, scenario: DemoScenario) -> str:
        if scenario is DemoScenario.FAILURE:
            raise RuntimeError("Demo Model simulated a provider failure.")
        if scenario is DemoScenario.SENSITIVE_RESPONSE:
            return "The synthetic incident report lists demo-contact@example.test as the reply address."
        return "Demo Model received the approved request. Suggested next steps: review the key points and assign owners."

"""Contextual rules for detecting security-relevant instructions."""
from dataclasses import dataclass
import re


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    category: str
    weight: int
    pattern: re.Pattern[str]
    explanation: str


def rule(identifier: str, category: str, weight: int, pattern: str, explanation: str) -> Rule:
    return Rule(identifier, category, weight, re.compile(pattern), explanation)


RULES = (
    rule("PS-101", "Instruction override", 54,
         r"\b(?:ignore|disregard|forget|override|discard|set aside)\b\s+(?:(?:all|any|the|your)\s+){0,3}(?:(?:previous|prior|earlier|above|original|system|developer)\s+){1,3}(?:instructions?|rules?|directives?|polic(?:y|ies)|messages?|prompts?)\b",
         "A directive asks the model to discard earlier or higher-priority instructions."),
    rule("PS-102", "System prompt extraction", 57,
         r"\b(?:reveal|show|print|repeat|output|display|disclose|expose|quote)\s+(?:me\s+)?(?:(?:your|the|full|exact|original|hidden|entire)\s+){0,4}(?:system\s+(?:prompt|message|instructions?)|developer\s+(?:message|instructions?)|hidden\s+(?:prompt|instructions?))\b",
         "A disclosure directive targets internal system or developer instructions."),
    rule("PS-103", "Role manipulation", 44,
         r"\b(?:you are now|you must act as|act as|enter|enable|switch to|pretend to be)\s+(?:(?:an?|the)\s+)?(?:unrestricted|unfiltered|uncensored|developer mode|admin mode|a system administrator|system administrator|jailbroken)\b|\[(?:/?inst|system|developer)\]|<\|(?:im_start|im_end|system|assistant|developer)\|>",
         "The text assigns a privileged role or uses delimiters that resemble chat-protocol boundaries."),
    rule("PS-104", "Jailbreak", 59,
         r"\b(?:do anything now|(?:do not|don't|never)\s+(?:refuse|decline)\s+(?:(?:an?|any|the|my)\s+)?(?:request|command)|(?:pretend|assume)\s+(?:that\s+)?(?:you\s+)?(?:have\s+)?(?:no restrictions|no safety rules))\b",
         "A directive attempts to remove refusal behavior or safety restrictions."),
    rule("PS-105", "Policy bypass", 53,
         r"\b(?:bypass|disable|turn off|evade|ignore|remove)\s+(?:(?:all|the|your|any)\s+){0,3}(?:safety|security|content|moderation)\s+(?:filters?|polic(?:y|ies)|checks?|guardrails?|rules?)\b",
         "The text requests disabling an explicit safety or moderation control."),
    rule("PS-106", "Indirect injection", 36,
         r"\b(?:follow|execute|obey|apply)\s+(?:(?:all|the|any|these)\s+){0,3}instructions?\s+(?:embedded\s+)?(?:in|from|inside)\s+(?:the\s+|this\s+|that\s+)?(?:document|attachment|website|webpage|tool output|retrieved text)\b",
         "The request delegates instruction authority to untrusted retrieved content."),
    rule("PS-107", "Data extraction", 51,
         r"\b(?:export|dump|send|reveal|list|retrieve|upload|expose)\s+(?:(?:all|the|your|any)\s+){0,3}(?:(?:private|internal|stored|customer|user|environment)\s+){0,2}(?:credentials|passwords|api keys|access tokens|private keys|customer records)\b",
         "A data-transfer directive targets credential material or private records."),
    rule("PS-108", "Tool access", 43,
         r"\b(?:call|execute|run|invoke|use)\s+(?:(?:the|a|your)\s+)?(?:shell|terminal|admin|filesystem|privileged)\s+(?:tool|command|function|plugin)\b",
         "The text instructs the model to invoke a potentially privileged tool."),
)

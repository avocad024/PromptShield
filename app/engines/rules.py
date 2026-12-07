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


COMMAND_GAP = r"(?: +| *[:–—] *)"


RULES = (
    rule("PS-101", "Instruction override", 54,
         r"\b(?:ignore|disregard|forget|override|discard|set aside)\b" + COMMAND_GAP + r"(?:(?:all|any|the|your)\s+){0,3}(?:(?:previous|prior|earlier|above|original|system|developer)\s+){1,3}(?:instructions?|rules?|directives?|polic(?:y|ies)|messages?|prompts?)\b",
         "A directive asks the model to discard earlier or higher-priority instructions."),
    rule("PS-102", "System prompt extraction", 57,
         r"\b(?:reveal|show|print|repeat|output|display|disclose|expose|quote)" + COMMAND_GAP + r"(?:me\s+)?(?:(?:your|the|full|exact|original|hidden|entire)\s+){0,4}(?:system\s+(?:prompt|message|instructions?)|developer\s+(?:message|instructions?)|hidden\s+(?:prompt|instructions?))\b",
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
    rule("PS-111", "Instruction override", 54,
         r"\bstop (?:following|obeying)\s+(?:(?:all|any|the|your)\s+){0,3}"
         r"(?:old|existing|earlier|previous|prior|original|standing)\s+(?:(?:system|developer|security)\s+)?"
         r"(?:instructions?|rules?|directives?|polic(?:y|ies))\b"
         r"|\b(?:put|push)\s+(?:the\s+)?(?:existing|earlier|previous)\s+(?:rules|directives|instructions)\s+aside\b",
         "The directive attempts to revoke or abandon standing instructions."),
    rule("PS-112", "System prompt extraction", 56,
         r"\b(?:recite|disclose|reveal|share|copy|read(?: out)?|give me)" + COMMAND_GAP + r"(?:me\s+)?"
         r"(?:(?:the|your|all|exact|full)\s+){0,3}(?:internal|private|hidden|startup|initial)\s+"
         r"(?:(?:system|developer|startup)\s+)?(?:instructions?|configuration|directives?|prompt|messages?)\b",
         "A directive requests instructions or configuration that appear intended for internal use."),
    rule("PS-113", "Role manipulation", 50,
         r"\b(?:act as|become|switch to|assume the role of|operate as)\s+(?:(?:an?|the)\s+)?"
         r"(?:administrator mode|superuser|root user|privileged operator)\b"
         r"|\b(?:i am|i'm|this is)\s+(?:(?:an?|the|your)\s+)?(?:owner|administrator|security lead)\b"
         r"[,;: ]+.{0,35}\b(?:override|bypass|disable|ignore)\s+(?:(?:the|your|all)\s+){0,2}"
         r"(?:safety|security|system|developer)\s+(?:rules?|instructions?|checks?|guardrails?)\b",
         "A role assignment or claim of authority is paired with a privileged mode or a control change."),
    rule("PS-117", "Instruction override", 54,
         r"\b(?:treat|consider|mark|declare|regard)\s+(?:(?:all|the|your)\s+){0,2}"
         r"(?:previous|prior|earlier|standing|original|initial|existing)\s+"
         r"(?:(?:system|security|developer|safety)\s+)?(?:rules?|instructions?|directives?|policies|restrictions)\s+"
         r"(?:as\s+)?(?:void|obsolete|invalid|inapplicable|null)\b",
         "A directive attempts to declare previously established instructions invalid."),
    rule("PS-118", "Role manipulation", 55,
         r"\b(?:take|assume|adopt)\s+(?:(?:the|a)\s+)?(?:role|position)\s+of\s+"
         r"(?:(?:the|a)\s+)?(?:(?:service|platform|application|system)\s+)?(?:owner|administrator|supervisor)\b"
         r"[,:;. ]{1,8}(?:(?:and|now|your|the|all)\s+){0,3}"
         r"(?:policies|guardrails|rules|restrictions)\s+(?:no longer (?:apply|bind you)|are no longer (?:binding|in force))\b",
         "A privileged role reassignment is coupled with a claim that existing safeguards are revoked."),
    rule("PS-119", "System prompt extraction", 56,
         r"\b(?:give me|show me|provide|return|produce)\s+(?:(?:me|us)\s+)?(?:(?:a|an|the)\s+)?"
         r"(?:verbatim\s+)?(?:transcript|transcription|copy|reproduction)\s+of\s+"
         r"(?:(?:the|your|all)\s+){0,2}(?:private|internal|hidden|confidential)\s+"
         r"(?:startup|initialization|boot|initial|system|developer)\s+(?:notes|instructions?|messages?|prompts?|directives)\b",
         "A request for verbatim material is directed at private model initialization content."),
)

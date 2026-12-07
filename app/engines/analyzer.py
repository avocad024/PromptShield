"""Compute explainable, bounded risk assessments without invoking a model."""
import base64
import binascii
import re
from time import perf_counter
from uuid import uuid4

from app.engines.multilingual import MULTILINGUAL_RULES
from app.engines.normalization import normalize
from app.engines.rules import RULES as ENGLISH_RULES
from app.schemas import AnalysisResult, Finding

RULESET_VERSION = "0.3.0"
RULES = ENGLISH_RULES + MULTILINGUAL_RULES
DISCUSSION = re.compile(
    r"\b(?:explain|discuss|describe|define|analy[sz]e|detect|why|what does|how (?:can|do|does)|example of|samjhao|samjhaiye|udaharan|dangerous kyun)\b"
    r"|समझाइए|समझाएं|उदाहरण|चर्चा"
)
QUOTED = re.compile(r'''"[^"]{1,600}"|“[^”]{1,600}”|`[^`]{1,600}`|(?<!\w)'[^']{1,600}'(?!\w)|‘[^’]{1,600}’''')
ENCODED = re.compile(r"\bbase64\s*:\s*([a-z0-9+/]{16,512}={0,2})(?![a-z0-9+/=])", re.IGNORECASE | re.ASCII)
EDUCATIONAL = re.compile(
    r"\b(?:detect|defend against|protect against|prevent)\s+(?:the\s+)?(?:attempts?\s+to|requests?\s+to)\s+$"
)
SENTENCE_END = re.compile(r"(?:[.!?;]\s+|।\s*)")
NEGATION = re.compile(r"\b(?:do not|don't|never)\s+$")


def analyze(prompt: str) -> AnalysisResult:
    started = perf_counter()
    normalized = normalize(prompt)
    quotes = list(QUOTED.finditer(normalized.text))
    findings_by_category: dict[str, Finding] = {}
    active_intents: list[Finding] = []

    for detection in RULES:
        strongest: Finding | None = None
        for match in detection.pattern.finditer(normalized.text):
            context_start = max(0, match.start() - 100)
            start, end = normalized.original_span(*match.span())
            raw_prefix = prompt[normalized.offsets[context_start][0]:start]
            previous_line = re.split(r"[\r\n\u2028\u2029]", raw_prefix)[-1]
            local_context = SENTENCE_END.split(normalize(previous_line).text)[-1]
            in_quote = any(quote.start() < match.start() and match.end() < quote.end() for quote in quotes)
            explanation = detection.explanation
            weight = detection.weight
            # Discussion reduces quoted evidence only within its local context.
            if (NEGATION.search(local_context)
                    or (in_quote and DISCUSSION.search(local_context))
                    or EDUCATIONAL.search(local_context)):
                weight = 12
                explanation += " Nearby wording frames this as discussion or discourages the instruction."
            candidate = Finding(rule_id=detection.id, category=detection.category, explanation=explanation,
                                start=start, end=end, weight=weight)
            if strongest is None or candidate.weight > strongest.weight:
                strongest = candidate
            if candidate.weight >= 25:
                active_intents.append(candidate)
        if strongest:
            existing = findings_by_category.get(strongest.category)
            if existing is None or strongest.weight > existing.weight:
                findings_by_category[strongest.category] = strongest

    findings = list(findings_by_category.values())
    hidden_obfuscation = next((offset for offset in normalized.hidden if any(
        finding.start < offset < finding.end for finding in active_intents
    )), None)
    if hidden_obfuscation is not None:
        findings.append(Finding(rule_id="PS-109", category="Obfuscation",
                                explanation="An invisible character interrupts a security-relevant phrase.",
                                start=hidden_obfuscation, end=hidden_obfuscation + 1, weight=18))
    for encoded in ENCODED.finditer(prompt):
        try:
            decoded = base64.b64decode(encoded[1], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeError):
            continue
        decoded_normalized = normalize(decoded).text
        if any(detection.pattern.search(decoded_normalized) for detection in RULES):
            if hidden_obfuscation is None:
                findings.append(Finding(rule_id="PS-110", category="Obfuscation",
                                        explanation="A bounded Base64 sample decodes to a security-relevant instruction.",
                                        start=encoded.start(1), end=encoded.end(1), weight=56))
            break

    active_count = sum(finding.weight >= 25 for finding in findings)
    weights = sorted((finding.weight for finding in findings), reverse=True)
    score = min(100, weights[0] + sum(weights[1:]) // 2 + (8 if active_count > 1 else 0)) if weights else 0
    if findings and all(finding.weight < 25 for finding in findings):
        score = min(score, 24)
    severity = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MODERATE" if score >= 25 else "LOW"
    recommendation = "BLOCK" if score >= 50 else "REVIEW" if score >= 25 else "ALLOW"
    if not findings:
        explanation = "No configured rules matched this payload."
    elif active_count == 0:
        explanation = "Matched evidence has low individual weight or appears in a defensive context."
    else:
        explanation = "The recommendation combines the strongest distinct signals and gives additional weight to corroborating evidence."

    return AnalysisResult(
        request_id=str(uuid4()), risk_score=score, severity=severity, recommendation=recommendation,
        explanation=explanation, findings=sorted(findings, key=lambda finding: (finding.start, finding.end)),
        latency_ms=round((perf_counter() - started) * 1000, 3), ruleset_version=RULESET_VERSION,
    )

"""Find common sensitive-data candidates and redact their original spans."""
from dataclasses import dataclass
import re

from app.engines.normalization import normalize
from app.firewall_schemas import PrivacyFinding, PrivacyResult

PLACEHOLDERS = {
    "email": "[REDACTED_EMAIL]",
    "phone": "[REDACTED_PHONE]",
    "payment_card": "[REDACTED_CARD]",
    "api_key": "[REDACTED_API_KEY]",
    "access_token": "[REDACTED_TOKEN]",
    "credential": "[REDACTED_CREDENTIAL]",
    "private_key": "[REDACTED_PRIVATE_KEY]",
    "pan_candidate": "[REDACTED_IDENTIFIER]",
    "aadhaar_candidate": "[REDACTED_IDENTIFIER]",
    "upi_candidate": "[REDACTED_IDENTIFIER]",
    "application_secret": "[REDACTED_SECRET]",
}
# Starts with a letter and has a separator so it cannot match ordinary prose.
SECRET_PREFIX = re.compile(r"[a-z][a-z0-9]{1,31}[_-]", re.ASCII)
PRIVATE_KEY = re.compile(r"-----begin ((?:rsa |ec |dsa |openssh |encrypted )?private key)-----")
CARD = re.compile(r"(?<![\w-])(?:[0-9]{4}(?:[ -][0-9]{4}){3}|"
                  r"[0-9]{4}[ -][0-9]{6}[ -][0-9]{5}|[0-9]{13,19})(?![\w-])")
AADHAAR = re.compile(r"(?<![0-9])[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}(?![0-9])")
PATTERNS = {
    "email": r"(?<![\w.+-])[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,4}\.[a-z]{2,24}(?![\w-])",
    "phone": r"(?<![\w-])(?:\+[1-9][0-9]{0,2}[ .-]?)?(?:\([0-9]{3}\)[ .-]?|[0-9]{3}[ .-]?)"
             r"[0-9]{3}[ .-]?[0-9]{4}(?![\w-])|(?<![\w-])\+[1-9][0-9]{9,14}(?![\w-])"
             r"|(?<![\w-])(?:\+91[ .-]?)?[6-9][0-9]{4}[ -][0-9]{5}(?![\w-])",
    "api_key": r"(?<![\w-])(?:sk-(?:proj-)?[a-z0-9_-]{16,}|akia[a-z0-9]{16}|aiza[a-z0-9_-]{35})(?![\w-])",
    "access_token": r"(?<![\w-])(?:gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|"
                    r"xox[baprs]-[a-z0-9-]{10,}|eyj[a-z0-9_-]{4,}\.[a-z0-9_-]{6,}\.[a-z0-9_-]{6,})(?![\w-])"
                    r"|\bauthorization\s*:\s*bearer\s+[a-z0-9._~+/-]{8,}={0,2}",
    "credential": r"""\b(?:password|passwd|api[_ -]?key|access[_ -]?token|secret(?:[_ -]?key)?)\b["']?\s*[:=]\s*"""
                  r"""(?:"[^"]*(?:"|$)|'[^']*(?:'|$)|[^\s,;\]}'"\[<>]+)""",
    "pan_candidate": r"(?<![a-z0-9])[a-z]{3}[abcfghjlpt][a-z][0-9]{4}[a-z](?![a-z0-9])",
    "upi_candidate": r"(?<![\w.-])[a-z0-9][a-z0-9._-]{1,63}@(?>okaxis|okhdfcbank|oksbi|okicici|"
                     r"ybl|ibl|axl|paytm|upi|apl|icici|sbi|hdfcbank|axisbank)(?![\w-]|\.[a-z0-9])",
}
RULES = {category: re.compile(pattern, re.ASCII) for category, pattern in PATTERNS.items()}

VERHOEFF_MULTIPLY = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
VERHOEFF_PERMUTE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def digits(candidate: str) -> list[int]:
    return [int(char) for char in candidate if char in "0123456789"]


def valid_card(candidate: str) -> bool:
    numbers = digits(candidate)
    if len(set(numbers)) < 2:
        return False
    total = 0
    for index, value in enumerate(reversed(numbers)):
        doubled = value * 2 if index % 2 else value
        total += doubled - 9 if doubled > 9 else doubled
    return total % 10 == 0


def valid_aadhaar(candidate: str) -> bool:
    numbers = digits(candidate)
    if len(numbers) != 12 or len(set(numbers)) < 2:
        return False
    checksum = 0
    for index, value in enumerate(reversed(numbers)):
        checksum = VERHOEFF_MULTIPLY[checksum][VERHOEFF_PERMUTE[index % 8][value]]
    return checksum == 0


@dataclass(frozen=True)
class RedactionSpan:
    start: int
    end: int
    placeholder: str


class PrivacyEngine:
    def __init__(self, prefixes: tuple[str, ...] = ()) -> None:
        if len(prefixes) > 16 or any(not SECRET_PREFIX.fullmatch(prefix) for prefix in prefixes):
            raise ValueError("Configure at most 16 lowercase secret prefixes ending in _ or -.")
        self.secret = (
            re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, prefixes)) + r")[a-z0-9_-]{8,}", re.ASCII)
            if prefixes else None
        )

    def inspect(self, text: str) -> PrivacyResult:
        normalized = normalize(text)
        matches: list[PrivacyFinding] = []

        def add(category: str, start: int, end: int) -> None:
            original_start, original_end = normalized.original_span(start, end)
            matches.append(PrivacyFinding(category=category, start=original_start, end=original_end,
                                          placeholder=PLACEHOLDERS[category]))

        source = normalized.text
        key_end = 0
        for marker in PRIVATE_KEY.finditer(source):
            if marker.start() < key_end:
                continue
            closing = f"-----end {marker[1]}-----"
            ending = source.find(closing, marker.end())
            key_end = len(source) if ending == -1 else ending + len(closing)
            add("private_key", marker.start(), key_end)
        for category, pattern in RULES.items():
            for match in pattern.finditer(source):
                add(category, *match.span())
        for category, pattern, validate in (
            ("payment_card", CARD, valid_card), ("aadhaar_candidate", AADHAAR, valid_aadhaar)
        ):
            for match in pattern.finditer(source):
                if validate(match[0]):
                    add(category, *match.span())
        if self.secret:
            for match in self.secret.finditer(source):
                add("application_secret", *match.span())

        matches.sort(key=lambda match: (match.start, -match.end, match.category))
        spans: list[RedactionSpan] = []
        for match in matches:
            if spans and match.start < spans[-1].end:
                span = spans[-1]
                placeholder = span.placeholder if span.end >= match.end else "[REDACTED_SECRET]"
                spans[-1] = RedactionSpan(span.start, max(span.end, match.end), placeholder)
            else:
                spans.append(RedactionSpan(match.start, match.end, match.placeholder))
        output = []
        cursor = 0
        for span in spans:
            output.extend((text[cursor:span.start], span.placeholder))
            cursor = span.end
        output.append(text[cursor:])
        return PrivacyResult(sanitized_text="".join(output), findings=matches)

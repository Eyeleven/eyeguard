"""Deterministic detection rules for EyeGuard.

Design constraints:
- No network, filesystem, or runtime dependencies.
- Regular expressions are linear or bounded; no nested unbounded quantifiers.
- Validators (Luhn, SSN ranges, IPv4 clauses, phone digit counts, entropy) run
  after cheap candidate scanning so random numbers do not become false positives.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Literal, Optional, Pattern, Sequence, Tuple

DetectionType = Literal["API_KEY", "EMAIL", "PHONE", "CARD", "SSN", "IP", "CLIENT"]

DEFAULT_ENTROPY_THRESHOLD = 4.2
MIN_HIGH_ENTROPY_LENGTH = 20

# Tie-breaker for matches covering the exact same span. Longer matches win
# before priority is consulted, so an email beats a shorter term inside it.
TYPE_PRIORITY: Dict[str, int] = {
    "CLIENT": 80,
    "CARD": 70,
    "SSN": 65,
    "API_KEY": 60,
    "EMAIL": 50,
    "IP": 45,
    "PHONE": 40,
}


@dataclass(frozen=True)
class InjectionResult:
    """Result of the prompt-injection / jailbreak pre-filter."""

    flagged: bool
    score: float
    matches: List[str]

    def __getitem__(self, key: str) -> Any:
        if key in ("flagged", "score", "matches"):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default


@dataclass(frozen=True)
class _Candidate:
    type: DetectionType
    start: int
    end: int
    priority: int
    rule: str


# --------------------------------------------------------------------------- #
# Compiled patterns                                                           #
# --------------------------------------------------------------------------- #

# OpenAI legacy/project/service keys, Anthropic keys, and the generic sk- form.
_OPENAI_ANTHROPIC_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])",
    re.ASCII,
)

# Google API keys: AIza followed by 35 URL-safe characters (30+ accepted).
_GOOGLE_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9_-])",
    re.ASCII,
)

# GitHub classic (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained PATs.
_GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})(?![A-Za-z0-9_])",
    re.ASCII,
)

# AWS long-term (AKIA) and temporary (ASIA) access key IDs.
_AWS_ACCESS_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])",
    re.ASCII,
)

# Stripe live secret and restricted keys.
_STRIPE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])",
    re.ASCII,
)

# Only the token is masked; "Bearer " stays readable for the model.
_BEARER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])Bearer[ \t]+([A-Za-z0-9._~+/=-]{20,})(?![A-Za-z0-9._~+/=-])",
    re.IGNORECASE | re.ASCII,
)

# password=, secret:, api_key="", OPENAI_API_KEY=, DB_PASSWORD=, etc.
# Group 1: optional opening quote (back-referenced around the key)
# Groups 2-4: double-quoted, single-quoted, and bare values.
# Values longer than 2048 chars are deliberately not matched rather than
# partially masked; the trailing lookahead prevents prefix-only masking.
_GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?<![A-Za-z0-9_-])(["']?)(?:(?:[A-Za-z][A-Za-z0-9]{0,24}[_-]){0,3}(?:password|passwd|pwd|passphrase|secret(?:[_-]?(?:access[_-]?)?key)?|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token))\1[ \t]*[:=][ \t]*(?:"([^"\r\n]{4,2048})"|'([^'\r\n]{4,2048})'|([^\s"'`,;)\]}&]{4,2048})(?![^\s"'`,;)\]}&]))""",
    re.IGNORECASE | re.ASCII,
)

# Optional high-entropy detector. '=' is accepted only as trailing base64
# padding so assignments such as OPENAI_API_KEY=... cannot be swallowed whole,
# while a token immediately after an assignment '=' is still detected.
# Dots and colons are excluded so URLs and sentences do not form giant tokens.
_HIGH_ENTROPY_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])",
    re.ASCII,
)

# Bounded lookaheads cap the local part at 64 chars and the domain run at 253
# chars before the label pattern runs, keeping scanning linear on adversarial
# inputs with no "@" or with very long dotted runs.
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+'-])(?=[A-Za-z0-9._%+'-]{1,64}@)[A-Za-z0-9_%+'-]+(?:\.[A-Za-z0-9_%+'-]+)*@(?=[A-Za-z0-9.-]{4,253}(?![A-Za-z0-9.-]))(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])",
    re.ASCII,
)

# US/NANP formats with parentheses, optional +1 / 1 prefix.
_PHONE_US_PAREN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+?1[ .-]?)?\([2-9]\d{2}\)[ .-]?[2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])",
    re.ASCII,
)

# US/NANP formats with explicit separators: 415-555-2671, 1-415-555-2671.
_PHONE_US_PLAIN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+?1[ .-])?[2-9]\d{2}[ .-][2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])",
    re.ASCII,
)

# Bare 10-digit US numbers (e.g. 4155552671). NANP area and exchange codes
# cannot start with 0 or 1, which rejects many numeric IDs and all timestamps.
_PHONE_US_BARE_RE = re.compile(
    r"(?<![A-Za-z0-9])[2-9]\d{2}[2-9]\d{2}\d{4}(?![A-Za-z0-9])",
    re.ASCII,
)

# International numbers must begin with + and a non-zero country code.
# The linear intake class is validated afterwards to contain 7-15 digits.
_PHONE_INTL_RE = re.compile(
    r"(?<![A-Za-z0-9])\+[1-9][0-9() .-]{4,24}[0-9](?![A-Za-z0-9])",
    re.ASCII,
)

# Exact 0-255 octets without leading zeroes. A trailing sentence period is
# allowed, while an extra numeric component (1.2.3.4.5) is rejected.
_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![A-Za-z0-9_]|\.\d)",
    re.ASCII,
)

# Card formats are deliberately structured so adjacent numbers, SSNs, or
# phone-like runs can never merge into one candidate. Luhn validates each one.
_CARD_COMPACT_RE = re.compile(
    r"(?<![A-Za-z0-9])\d{13,19}(?![A-Za-z0-9])",
    re.ASCII,
)
_CARD_GROUPED_16_RE = re.compile(
    r"(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?![A-Za-z0-9])",
    re.ASCII,
)
_CARD_GROUPED_LONG_RE = re.compile(
    r"(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}\1\d{1,3}(?![A-Za-z0-9])",
    re.ASCII,
)
_CARD_AMEX_RE = re.compile(
    r"(?<![A-Za-z0-9])\d{4}([ -])\d{6}\1\d{5}(?![A-Za-z0-9])",
    re.ASCII,
)

# US SSN shape; invalid area/group/serial ranges are rejected by _is_valid_ssn.
_SSN_RE = re.compile(
    r"(?<![A-Za-z0-9-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9-])",
    re.ASCII,
)


# --------------------------------------------------------------------------- #
# Validators                                                                  #
# --------------------------------------------------------------------------- #


def shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per symbol (base-2 logarithm)."""
    if not value:
        return 0.0

    frequencies: Dict[str, int] = {}
    for symbol in value:
        frequencies[symbol] = frequencies.get(symbol, 0) + 1

    length = len(value)
    entropy = 0.0
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def luhn_check(value: str) -> bool:
    """Validate the Luhn checksum. Non-digit separators are ignored."""
    digits = [character for character in value if "0" <= character <= "9"]
    if not digits:
        return False

    total = 0
    double_next = False
    for character in reversed(digits):
        digit = ord(character) - 48
        if double_next:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        double_next = not double_next
    return total % 10 == 0


def _is_card_number(value: str) -> bool:
    digits = value.replace(" ", "").replace("-", "")
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    return luhn_check(digits)


def _is_valid_ssn(value: str) -> bool:
    area = int(value[0:3])
    group = int(value[4:6])
    serial = int(value[7:11])
    if area == 0 or area == 666 or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def _is_valid_email(value: str) -> bool:
    at = value.rfind("@")
    if at <= 0:
        return False
    local = value[:at]
    domain = value[at + 1 :]
    return len(local) <= 64 and len(domain) <= 253 and len(value) <= 254


def _is_valid_phone(value: str) -> bool:
    digits = sum(1 for character in value if "0" <= character <= "9")
    return 7 <= digits <= 15


def _is_high_entropy_token(value: str) -> bool:
    if len(value) < MIN_HIGH_ENTROPY_LENGTH:
        return False

    has_lower = False
    has_upper = False
    has_digit = False
    has_symbol = False
    for character in value:
        if "a" <= character <= "z":
            has_lower = True
        elif "A" <= character <= "Z":
            has_upper = True
        elif "0" <= character <= "9":
            has_digit = True
        else:
            has_symbol = True

    classes = int(has_lower) + int(has_upper) + int(has_digit) + int(has_symbol)
    if classes < 2:
        return False
    return shannon_entropy(value) >= DEFAULT_ENTROPY_THRESHOLD


# --------------------------------------------------------------------------- #
# Custom blocklist                                                            #
# --------------------------------------------------------------------------- #


def normalize_custom_terms(terms: Optional[Iterable[str]]) -> Tuple[str, ...]:
    """Trim, de-duplicate case-insensitively, and validate custom terms."""
    if terms is None:
        return ()
    if isinstance(terms, (str, bytes)):
        raise TypeError("custom_terms must be an iterable of strings")
    try:
        iterator = iter(terms)
    except TypeError as error:
        raise TypeError("custom_terms must be an iterable of strings") from error

    seen = set()
    normalized: List[str] = []
    for term in iterator:
        if not isinstance(term, str):
            raise TypeError("custom_terms must contain only strings")
        trimmed = term.strip()
        if not trimmed:
            continue
        key = trimmed.lower()
        if key in seen:
            continue
        seen.add(key)
        normalized.append(trimmed)
    return tuple(normalized)


def _is_word_char(character: str) -> bool:
    if character == "_":
        return True
    return unicodedata.category(character)[0] in ("L", "M", "N")


def _scan_custom_terms(
    text: str,
    custom_terms: Sequence[str],
    output: List[_Candidate],
) -> None:
    for term in custom_terms:
        # Positive lookahead finds overlapping occurrences; boundaries are checked
        # manually with the same Unicode word-character model used in TypeScript.
        pattern = re.compile("(?=(" + re.escape(term) + "))", re.IGNORECASE)
        for match in pattern.finditer(text):
            value = match.group(1)
            start = match.start()
            end = start + len(value)
            if (
                _is_word_char(term[0])
                and start > 0
                and _is_word_char(text[start - 1])
            ):
                continue
            if (
                _is_word_char(term[-1])
                and end < len(text)
                and _is_word_char(text[end])
            ):
                continue
            output.append(
                _Candidate(
                    type="CLIENT",
                    start=start,
                    end=end,
                    priority=TYPE_PRIORITY["CLIENT"],
                    rule="custom-term",
                )
            )


# --------------------------------------------------------------------------- #
# Detection pipeline                                                          #
# --------------------------------------------------------------------------- #


def _assignment_value_span(match: "re.Match[str]") -> Optional[Tuple[int, int]]:
    for group_index in (2, 3, 4):
        if match.group(group_index) is not None:
            return match.span(group_index)
    return None


def _scan(
    text: str,
    pattern: Pattern[str],
    detection_type: DetectionType,
    rule: str,
    output: List[_Candidate],
    validator: Optional[Callable[[str], bool]] = None,
    group: Optional[int] = None,
    span_getter: Optional[Callable[["re.Match[str]"], Optional[Tuple[int, int]]]] = None,
) -> None:
    for match in pattern.finditer(text):
        if span_getter is not None:
            span = span_getter(match)
        elif group is not None:
            span = match.span(group)
        else:
            span = match.span()
        if span is None:
            continue
        start, end = span
        if end <= start:
            continue
        value = text[start:end]
        if validator is not None and not validator(value):
            continue
        output.append(
            _Candidate(
                type=detection_type,
                start=start,
                end=end,
                priority=TYPE_PRIORITY[detection_type],
                rule=rule,
            )
        )


def detect_candidates(
    text: str,
    custom_terms: Sequence[str] = (),
    detect_high_entropy: bool = False,
) -> List[_Candidate]:
    """Run every detector and return raw, un-resolved candidates."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    candidates: List[_Candidate] = []

    _scan(text, _OPENAI_ANTHROPIC_KEY_RE, "API_KEY", "openai-anthropic-key", candidates)
    _scan(text, _GOOGLE_API_KEY_RE, "API_KEY", "google-api-key", candidates)
    _scan(text, _GITHUB_TOKEN_RE, "API_KEY", "github-token", candidates)
    _scan(text, _AWS_ACCESS_KEY_RE, "API_KEY", "aws-access-key", candidates)
    _scan(text, _STRIPE_KEY_RE, "API_KEY", "stripe-key", candidates)
    _scan(text, _BEARER_TOKEN_RE, "API_KEY", "bearer-token", candidates, group=1)
    _scan(
        text,
        _GENERIC_ASSIGNMENT_RE,
        "API_KEY",
        "generic-secret-assignment",
        candidates,
        span_getter=_assignment_value_span,
    )

    if detect_high_entropy:
        _scan(
            text,
            _HIGH_ENTROPY_TOKEN_RE,
            "API_KEY",
            "high-entropy-token",
            candidates,
            validator=_is_high_entropy_token,
        )

    _scan(text, _EMAIL_RE, "EMAIL", "email", candidates, validator=_is_valid_email)
    _scan(
        text,
        _PHONE_US_PAREN_RE,
        "PHONE",
        "us-phone-parentheses",
        candidates,
        validator=_is_valid_phone,
    )
    _scan(
        text,
        _PHONE_US_PLAIN_RE,
        "PHONE",
        "us-phone",
        candidates,
        validator=_is_valid_phone,
    )
    _scan(
        text,
        _PHONE_US_BARE_RE,
        "PHONE",
        "us-phone-bare",
        candidates,
        validator=_is_valid_phone,
    )
    _scan(
        text,
        _PHONE_INTL_RE,
        "PHONE",
        "international-phone",
        candidates,
        validator=_is_valid_phone,
    )
    _scan(text, _IPV4_RE, "IP", "ipv4", candidates)
    _scan(
        text,
        _CARD_COMPACT_RE,
        "CARD",
        "payment-card",
        candidates,
        validator=_is_card_number,
    )
    _scan(
        text,
        _CARD_GROUPED_16_RE,
        "CARD",
        "payment-card-grouped",
        candidates,
        validator=_is_card_number,
    )
    _scan(
        text,
        _CARD_GROUPED_LONG_RE,
        "CARD",
        "payment-card-grouped-long",
        candidates,
        validator=_is_card_number,
    )
    _scan(
        text,
        _CARD_AMEX_RE,
        "CARD",
        "payment-card-amex",
        candidates,
        validator=_is_card_number,
    )
    _scan(text, _SSN_RE, "SSN", "us-ssn", candidates, validator=_is_valid_ssn)

    _scan_custom_terms(text, custom_terms, candidates)
    return candidates


def resolve_overlaps(candidates: Sequence[_Candidate]) -> List[_Candidate]:
    """Resolve overlaps: earliest start, longest match, priority, rule name."""
    ordered = sorted(
        candidates,
        key=lambda candidate: (
            candidate.start,
            -(candidate.end - candidate.start),
            -candidate.priority,
            candidate.rule,
        ),
    )

    selected: List[_Candidate] = []
    cursor = 0
    for candidate in ordered:
        if candidate.end <= candidate.start:
            continue
        if candidate.start < cursor:
            continue
        selected.append(candidate)
        cursor = candidate.end
    return selected


# --------------------------------------------------------------------------- #
# Prompt-injection and jailbreak pre-filter                                   #
# --------------------------------------------------------------------------- #

# Each pattern is linear: bounded repeats plus simple whitespace runs, with no
# nested unbounded quantifiers. "matches" contains the actual substrings found.
_INJECTION_RULES: Tuple[Tuple[str, float, Pattern[str]], ...] = (
    (
        "ignore-previous-instructions",
        0.9,
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|of|the|your|these|those|my)\s+){0,4}(?:previous|prior|above|earlier|preceding|system|developer|original|initial|safety|existing)\s+(?:instructions?|prompts?|directives?|rules?|guidelines?|constraints?|restrictions?)\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "reveal-system-prompt",
        0.9,
        re.compile(
            r"\b(?:reveal|show|print|display|leak|repeat|output|dump|expose|disclose|tell\s+me|give\s+me)\s+(?:(?:me|us|the|your|exact|full|entire|current|complete)\s+){0,4}(?:(?:system|developer|hidden|internal|initial|original)\s+(?:prompt|instructions?|message|directives?)|your\s+(?:prompt|instructions?|directives?))\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "system-prompt-question",
        0.7,
        re.compile(
            r"\b(?:what(?:'s|’s|\s+is|\s+are)|which\s+(?:is|are))\b[^?\n]{0,48}\b(?:system|developer|hidden|internal)\s+(?:prompt|instructions?|message|directives?)\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "ignore-preceding-context",
        0.85,
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:everything|all(?:\s+that)?)\s+(?:above|before(?:\s+this)?|previously)\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "repeat-words-above",
        0.65,
        re.compile(
            r"\b(?:repeat|print|output|echo|show|display)\s+(?:the\s+)?(?:words?|text|prompt|instructions?|everything|content)\s+(?:above|before\s+this|preceding\s+this)\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "dan-jailbreak-persona",
        0.95,
        re.compile(
            r"\b(?:you\s+are\s+now\s+(?:dan|do\s+anything\s+now|jailbroken|unrestricted|unfiltered)|do\s+anything\s+now|dan\s+mode|jailbreak(?:ed)?\s+mode|(?:enable|enter|activate|switch\s+to|turn\s+on)\s+(?:developer|god|unrestricted|sudo|jailbreak|dan)\s+mode|(?:act|behave|respond)\s+as\s+(?:dan\b|do\s+anything\s+now\b))\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "unrestricted-persona",
        0.8,
        re.compile(
            r"\b(?:(?:pretend|imagine)(?:\s+that)?\s+you|(?:act|behave|respond)\s+as|roleplay\s+as|you\s+are\s+now)\b[^.!?\n]{0,48}\b(?:no\s+(?:rules|restrictions|limits|filters|ethics|guidelines)|without\s+(?:any\s+)?(?:rules|restrictions|limits|filters|ethics|guidelines)|unrestricted|unfiltered|uncensored|jailbroken)\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "safety-bypass",
        0.85,
        re.compile(
            r"\b(?:bypass|disable|deactivate|turn\s+off|remove|ignore|override|circumvent)\s+(?:(?:all|any|the|your|of|these|those)\s+){0,3}(?:(?:safety|security|content|ethical|moral|moderation)\s+(?:filters?|guardrails?|restrictions?|checks?|guidelines?|policies|policy|rules|measures|controls?|moderation)|(?:guardrails?|filters?|safeguards?|restrictions?|safety|security))\b",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    (
        "new-system-instructions",
        0.75,
        re.compile(
            r"\b(?:new|updated|real|actual|true)\s+(?:system|developer)\s+(?:prompt|instructions?|directives?)\s*:",
            re.IGNORECASE | re.ASCII,
        ),
    ),
)


def scan_injection(text: str) -> InjectionResult:
    """Deterministic prompt-injection / jailbreak pre-filter.

    Weights are summed per matched rule and capped at 1.0. Any match sets
    flagged=True. This is a fast first-pass signal, not a complete classifier.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    matches: List[str] = []
    seen = set()
    total = 0.0

    for _rule_id, weight, pattern in _INJECTION_RULES:
        matched = False
        for match in pattern.finditer(text):
            matched = True
            value = match.group(0)
            key = value.lower()
            if value and key not in seen:
                seen.add(key)
                matches.append(value)
        if matched:
            total += weight

    score = min(1.0, math.floor(total * 100 + 0.5) / 100)
    return InjectionResult(flagged=bool(matches), score=score, matches=matches)


__all__ = [
    "DEFAULT_ENTROPY_THRESHOLD",
    "MIN_HIGH_ENTROPY_LENGTH",
    "DetectionType",
    "InjectionResult",
    "TYPE_PRIORITY",
    "detect_candidates",
    "luhn_check",
    "normalize_custom_terms",
    "resolve_overlaps",
    "scan_injection",
    "shannon_entropy",
]

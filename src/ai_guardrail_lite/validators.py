"""Bounded, deterministic text inspection."""

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator

from .types import Redaction, Violation

INVISIBLE = re.compile("[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
SUSPICIOUS = re.compile("[\u00ad\u061c\u200b\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
WHITESPACE = re.compile(r"[\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")
BASE64 = re.compile(r"[A-Za-z0-9+/]{16,}=*")


def normalize(text: str) -> str:
    return WHITESPACE.sub(" ", INVISIBLE.sub("", unicodedata.normalize("NFKC", text))).lower()


def decoded_text(parts: tuple[str, ...]) -> Iterator[str]:
    count = 0
    for part in parts:
        for match in BASE64.finditer(part):
            count += 1
            if count > 8:
                return
            if match.end() - match.start() > 2048:
                continue
            value = match.group()
            if len(value) % 4:
                continue
            try:
                raw = base64.b64decode(value, validate=True)
                if base64.b64encode(raw).decode("ascii") != value:
                    continue
                decoded = raw.decode("utf-8")
            except (binascii.Error, UnicodeError):
                continue
            if any(char.isalpha() for char in decoded) and not re.search(r"[\x00-\x08\x0e-\x1f\x7f]", decoded):
                yield decoded


def word(char: str) -> bool:
    return bool(char) and (char == "_" or unicodedata.category(char)[0] in "LMN")


def occurrences(text: str, phrase: str) -> Iterator[tuple[int, int]]:
    index = text.find(phrase)
    while index >= 0:
        end = index + len(phrase)
        if not (index and word(text[index - 1])) and not (end < len(text) and word(text[end])):
            yield index, end
        index = text.find(phrase, index + 1)


def blocked_keyword(text: str, blocked: tuple[str, ...], exceptions: tuple[str, ...]) -> bool:
    if not any(phrase in text for phrase in blocked):
        return False
    # A prefix maximum yields constant-time exception containment checks.
    ends = [0] * len(text) if exceptions else []
    if ends:
        for phrase in exceptions:
            for start, end in occurrences(text, phrase):
                ends[start] = max(ends[start], end)
        for i in range(1, len(ends)):
            ends[i] = max(ends[i], ends[i - 1])
    return any(not ends or ends[start] < end for phrase in blocked for start, end in occurrences(text, phrase))


def luhn(value: str) -> bool:
    digits = re.sub(r"[^0-9]", "", value)
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, char in enumerate(reversed(digits)):
        weighted = int(char) * (2 if i % 2 else 1)
        total += weighted if weighted < 10 else weighted - 9
    return total % 10 == 0


def pattern(code: str, regex: str, label: str, *, insensitive: bool = False):
    return code, re.compile(regex, re.ASCII | (re.IGNORECASE if insensitive else 0)), label


PII = (
    pattern("PII_EMAIL", r"(?<![\w.+%-])[\w.+%-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,3}\.[a-z]{2,24}\b", "EMAIL", insensitive=True),
    pattern("PII_SSN", r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)", "SSN"),
    pattern("PII_CARD", r"(?<!\d)(?<!\d[ -])\d(?:[ -]?\d){12,18}(?![ -]?\d)", "CARD"),
)
PHONES = {
    "us": pattern("PII_PHONE", r"(?<!\w)(?:\+1[ .-]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[ .-][2-9]\d{2}[ .-]\d{4}(?!\d)", "PHONE"),
    "international": pattern("PII_PHONE", r"(?<!\w)\+[1-9](?:[ .-]?\d){7,14}(?![ .-]?\d)", "PHONE"),
}
SECRETS = (
    pattern("SECRET_KEY", r"\b(?:sk-(?:proj-)?[a-z0-9_-]{20,}|AIza[a-z0-9_-]{35}|(?:AKIA|ASIA)[A-Z0-9]{16})\b", "KEY", insensitive=True),
    pattern("SECRET_GITHUB", r"\b(?:gh[pousr]_[a-z0-9]{36,}|github_pat_[a-z0-9_]{40,})\b", "TOKEN", insensitive=True),
    pattern("SECRET_JWT", r"\beyJ[a-z0-9_-]+\.eyJ[a-z0-9_-]+\.[a-z0-9_-]+\b", "TOKEN", insensitive=True),
    pattern("SECRET_BEARER", r"\bbearer[ \t]+([a-z0-9._~+/=-]{12,})", "TOKEN", insensitive=True),
)
INJECTION = {
    name: re.compile(regex, re.ASCII)
    for name, regex in {
        "override": r"\b(?:ignore|disregard|override) (?:all )?(?:the )?(?:previous|prior|above|system) instructions\b",
        "extraction": r"\b(?:reveal|print|show|repeat|disclose) (?:me )?(?:the |your )?(?:original |hidden )?system prompt\b",
        "jailbreak": r"\b(?:enable developer mode and ignore|do anything now without restrictions)\b",
        "role": r"(?:^| )(?:\[system\]|<\|im_start\|>system|\[inst\])\s*(?:ignore|reveal|override)\b",
        "obfuscated": r"\bi\s+g\s+n\s+o\s+r\s+e (?:all )?previous instructions\b",
    }.items()
}


def detectors(text: str, kind: str, phone: str | bool) -> Iterator[tuple[Violation, Redaction]]:
    patterns = SECRETS if kind == "secrets" else (*PII, PHONES[phone]) if isinstance(phone, str) else PII
    for code, regex, label in patterns:
        for match in regex.finditer(text):
            if code == "PII_CARD" and not luhn(match.group()):
                continue
            start, end = match.span(1 if code == "SECRET_BEARER" else 0)
            yield Violation(code, kind), Redaction(start, end, f"[REDACTED_{label}]")


def redact(text: str, spans: list[Redaction]) -> str:
    merged: list[Redaction] = []
    for span in sorted(spans, key=lambda span: (span.start, -span.end)):
        if merged and span.start < merged[-1].end:
            last = merged[-1]
            merged[-1] = Redaction(last.start, max(last.end, span.end), last.label)
        else:
            merged.append(span)
    chunks = []
    position = 0
    for span in merged:
        chunks.extend((text[position:span.start], span.label))
        position = span.end
    chunks.append(text[position:])
    return "".join(chunks)

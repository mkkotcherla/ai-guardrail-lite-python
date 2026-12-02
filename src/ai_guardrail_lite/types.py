"""Public configuration and result types."""

from dataclasses import dataclass, field
from typing import Awaitable, Callable, Literal, Mapping

Mode = Literal["BLOCK", "REDACT", "SHADOW_AUDIT"]
Decision = Literal["ALLOW", "REDACT", "BLOCK"]
FailMode = Literal["FAIL_OPEN", "FAIL_CLOSED"]
Severity = Literal["info", "warning", "block"]


@dataclass(frozen=True, slots=True)
class Limits:
    max_bytes: int = 65_536
    max_characters: int = 65_536
    max_estimated_tokens: int = 65_536
    max_messages: int = 128
    max_inspection_expansion: int = 4
    max_violations: int = 32


@dataclass(frozen=True, slots=True)
class Violation:
    code: str
    validator: str
    severity: Severity = "block"


@dataclass(frozen=True, slots=True)
class Result:
    allowed: bool
    sanitized_prompt: str
    decision: Decision
    violations: tuple[Violation, ...]
    audit_id: str
    latency_ms: float
    sanitized_parts: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AuditEvent:
    audit_id: str
    request_id: str
    timestamp: str
    mode: Mode
    decision: Decision
    hypothetical_decision: Decision | None
    violations: tuple[Violation, ...]
    latency_ms: float
    fingerprint: str | None
    failure: Literal["error", "timeout"] | None


@dataclass(frozen=True, slots=True)
class Context:
    prompt: str
    inspection: str


@dataclass(frozen=True, slots=True)
class Redaction:
    start: int
    end: int
    label: str


@dataclass(frozen=True, slots=True)
class PluginFinding:
    code: str
    severity: Severity = "block"
    redaction: Redaction | None = None


@dataclass(frozen=True, slots=True)
class Plugin:
    name: str
    priority: int
    validate: Callable[[Context], tuple[PluginFinding, ...] | Awaitable[tuple[PluginFinding, ...]]]
    timeout_ms: int | None = None
    fail_mode: FailMode | None = None


@dataclass(frozen=True, slots=True)
class Config:
    mode: Mode = "BLOCK"
    fail_mode: FailMode = "FAIL_CLOSED"
    timeout_ms: int = 500
    limits: Limits = field(default_factory=Limits)
    blocked_keywords: tuple[str, ...] = ()
    keyword_exceptions: tuple[str, ...] = ()
    pii: bool = True
    phone: Literal["us", "international"] | Literal[False] = "us"
    secrets: bool = True
    injection: Mapping[str, Severity | Literal[False]] | Literal[False] = field(default_factory=dict)
    base64: bool = True
    plugins: tuple[Plugin, ...] = ()
    on_audit: Callable[[AuditEvent], None | Awaitable[None]] | None = None
    fingerprint_secret: str | None = None

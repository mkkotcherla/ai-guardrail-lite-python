"""Input validation, enforcement, plugin execution, and auditing."""

import asyncio
import hashlib
import hmac
import inspect
import json
import re
import unicodedata
from dataclasses import fields, replace
from datetime import UTC, datetime
from time import perf_counter
from uuid import uuid4

from . import validators as v
from .types import AuditEvent, Config, Context, Decision, Plugin, PluginFinding, Redaction, Result, Violation

_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_LABEL = re.compile(r"\[REDACTED_[A-Z0-9_]{1,32}\]")
_SEVERITIES = ("info", "warning", "block")
_FAIL_MODES = ("FAIL_OPEN", "FAIL_CLOSED")
_SURROGATE = re.compile(r"[\ud800-\udfff]")
_LIMIT_CEILINGS = {
    "max_bytes": 1_048_576, "max_characters": 1_048_576, "max_estimated_tokens": 1_048_576,
    "max_messages": 1024, "max_inspection_expansion": 32, "max_violations": 256,
}


def _bounded_integer(value: int, ceiling: int) -> bool:
    return type(value) is int and 1 <= value <= ceiling


def _phrases(values: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(values, (tuple, list)) or len(values) > 128:
        raise ValueError("Invalid keyword list")
    result = []
    for value in values:
        if not isinstance(value, str) or not 1 <= len(value) <= 128:
            raise ValueError("Invalid keyword")
        phrase = v.normalize(value).strip(" ")
        if not phrase:
            raise ValueError("Empty keyword")
        result.append(phrase)
    return tuple(result)


def _policy(config: Config) -> Config:
    if config.mode not in ("BLOCK", "REDACT", "SHADOW_AUDIT") or config.fail_mode not in _FAIL_MODES:
        raise ValueError("Invalid guardrail mode")
    if not _bounded_integer(config.timeout_ms, 60_000):
        raise ValueError("Invalid validation timeout")
    for field in fields(config.limits):
        if not _bounded_integer(getattr(config.limits, field.name), _LIMIT_CEILINGS[field.name]):
            raise ValueError(f"Invalid limit: {field.name}")
    if config.phone is not False and config.phone not in ("us", "international"):
        raise ValueError("Invalid phone preset")
    if any(type(value) is not bool for value in (config.pii, config.secrets, config.base64)):
        raise ValueError("Invalid validator toggle")
    injection = False if config.injection is False else dict(config.injection)
    if injection is not False and any(
        key not in v.INJECTION or (value is not False and value not in _SEVERITIES)
        for key, value in injection.items()
    ):
        raise ValueError("Invalid injection policy")
    if config.on_audit is not None and not callable(config.on_audit):
        raise ValueError("Invalid audit callback")
    if config.fingerprint_secret is not None and (
        not isinstance(config.fingerprint_secret, str) or not config.fingerprint_secret
        or _SURROGATE.search(config.fingerprint_secret)
    ):
        raise ValueError("Invalid fingerprint secret")
    names = set()
    for plugin in config.plugins:
        if (
            not isinstance(plugin.name, str) or not _IDENTIFIER.fullmatch(plugin.name) or plugin.name in names
            or type(plugin.priority) is not int or not callable(plugin.validate)
            or (plugin.timeout_ms is not None and not _bounded_integer(plugin.timeout_ms, 60_000))
            or (plugin.fail_mode is not None and plugin.fail_mode not in _FAIL_MODES)
        ):
            raise ValueError("Invalid or duplicate plugin")
        names.add(plugin.name)
    return replace(
        config, blocked_keywords=_phrases(config.blocked_keywords),
        keyword_exceptions=_phrases(config.keyword_exceptions), injection=injection,
        plugins=tuple(sorted(config.plugins, key=lambda plugin: plugin.priority)),
    )


def _utf16_length(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def _content(parts: object, config: Config) -> tuple[tuple[str, ...], str | None]:
    if not isinstance(parts, (tuple, list)):
        return (), "INPUT_MALFORMED"
    if len(parts) > config.limits.max_messages:
        return (), "INPUT_LIMIT"
    # Snapshot before an asynchronous plugin can yield control to the caller.
    originals = tuple(parts)
    if any(not isinstance(part, str) for part in originals):
        return (), "INPUT_MALFORMED"
    if sum(map(len, originals)) > min(config.limits.max_bytes, config.limits.max_characters):
        return (), "INPUT_LIMIT"
    if any(_SURROGATE.search(part) for part in originals):
        return (), "INPUT_MALFORMED"
    return originals, None


def _consume_error(task: asyncio.Future) -> None:
    if not task.cancelled():
        task.exception()


class _Deadline(Exception):
    pass


class Guardrail:
    """Independent input guardrail. Construct instances with create_guardrail."""

    def __init__(self, config: Config | None = None):
        self._config = _policy(config if config is not None else Config())
        self._background_tasks: set[asyncio.Future] = set()

    async def check(self, prompt: str) -> Result:
        """Validate one prompt and return the sanitized Unicode string when allowed."""
        return await self.check_parts((prompt,))

    async def check_parts(self, parts: tuple[str, ...] | list[str]) -> Result:
        """Validate text fields independently and enforce cumulative request budgets."""
        start = perf_counter()
        cfg = self._config
        audit_id = str(uuid4())
        findings: list[tuple[Violation, int | None, Redaction | None]] = []
        forced = False
        failure = None

        def deny(code: str) -> None:
            nonlocal forced
            forced = True
            findings.insert(0, (Violation(code, "resource"), None, None))

        def add(violation: Violation) -> None:
            findings.append((violation, None, None))

        parts, error = _content(parts, cfg)
        if error:
            deny(error)
        else:
            sizes = tuple(len(part.encode("utf-8")) for part in parts)
            if sum(sizes) > cfg.limits.max_bytes or sum(map(_utf16_length, parts)) > cfg.limits.max_characters:
                deny("INPUT_LIMIT")
        audit_parts = parts if not forced else ()

        if not forced:
            try:
                views = tuple(v.normalize(part) for part in parts)
                if any(_utf16_length(view) > _utf16_length(part) * cfg.limits.max_inspection_expansion
                       for part, view in zip(parts, views)):
                    deny("INSPECTION_LIMIT")
                if sum((size + 3) // 4 for size in sizes) > cfg.limits.max_estimated_tokens:
                    deny("TOKEN_LIMIT")
                if not forced:
                    decoded = []
                    if cfg.base64:
                        for value in v.decoded_text(parts):
                            view = v.normalize(value)
                            if _utf16_length(view) > _utf16_length(value) * cfg.limits.max_inspection_expansion:
                                deny("INSPECTION_LIMIT")
                                break
                            decoded.append(view)
                    inspection = (*views, *decoded)
                    for view in inspection:
                        if v.blocked_keyword(view, cfg.blocked_keywords, cfg.keyword_exceptions):
                            add(Violation("KEYWORD_BLOCKED", "keywords"))
                    for kind, enabled in (("pii", cfg.pii), ("secrets", cfg.secrets)):
                        if not enabled:
                            continue
                        for index, part in enumerate(parts):
                            matches = list(v.detectors(part, kind, cfg.phone))
                            findings.extend((violation, index, span) for violation, span in matches)
                            if part.isascii():
                                continue
                            masked = v.redact(part, [replace(span, label=" ") for _, span in matches])
                            if unicodedata.normalize("NFKC", masked) != masked or v.SUSPICIOUS.search(masked):
                                for violation, _ in v.detectors(v.normalize(masked), kind, cfg.phone):
                                    add(violation)
                        for view in decoded:
                            for violation, _ in v.detectors(view, kind, cfg.phone):
                                add(violation)
                    for part in parts:
                        if v.SUSPICIOUS.search(part):
                            add(Violation("UNICODE_FORMAT", "unicode", "warning"))
                    if cfg.injection is not False:
                        for view in inspection:
                            for name, regex in v.INJECTION.items():
                                severity = cfg.injection.get(name, "block")
                                if severity is not False and regex.search(view):
                                    add(Violation(f"INJECTION_{name.upper()}", "injection", severity))

                    deadline = start + cfg.timeout_ms / 1000
                    for plugin in cfg.plugins:
                        for index, (prompt, view) in enumerate(zip(parts, views)):
                            if perf_counter() >= deadline:
                                raise _Deadline()
                            try:
                                result = await self._run_plugin(plugin, Context(prompt, view), deadline)
                                findings.extend(self._plugin_findings(result, plugin.name, index, len(prompt)))
                            except Exception as exc:
                                failure = "timeout" if isinstance(exc, _Deadline) else "error"
                                closed = (plugin.fail_mode or cfg.fail_mode) == "FAIL_CLOSED"
                                forced |= closed
                                code = "PLUGIN_TIMEOUT" if failure == "timeout" else "PLUGIN_ERROR"
                                add(Violation(code, plugin.name, "block" if closed else "warning"))
                    if perf_counter() >= deadline:
                        raise _Deadline()
            except Exception as exc:
                failure = "timeout" if isinstance(exc, _Deadline) else "error"
                closed = cfg.fail_mode == "FAIL_CLOSED"
                forced |= closed
                add(Violation("VALIDATION_TIMEOUT" if failure == "timeout" else "VALIDATION_ERROR",
                              "engine", "block" if closed else "warning"))

        redaction_mode = cfg.mode != "BLOCK"
        spans: dict[int, list[Redaction]] = {}
        deny_policy = forced
        for violation, index, span in findings:
            if span is not None and index is not None:
                spans.setdefault(index, []).append(span)
            if violation.severity == "block" and (not redaction_mode or span is None):
                deny_policy = True
        hypothetical: Decision = "BLOCK" if deny_policy else "REDACT" if redaction_mode and spans else "ALLOW"
        actual: Decision = "ALLOW" if cfg.mode == "SHADOW_AUDIT" and not forced else hypothetical
        sanitized = () if actual == "BLOCK" else (
            tuple(v.redact(part, spans[i]) if i in spans else part for i, part in enumerate(parts))
            if actual == "REDACT" else parts
        )
        violations = tuple(violation for violation, _, _ in findings[:cfg.limits.max_violations])
        latency = (perf_counter() - start) * 1000
        if cfg.on_audit:
            fingerprint = None
            if cfg.fingerprint_secret and audit_parts:
                encoded = json.dumps(audit_parts, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                fingerprint = hmac.new(cfg.fingerprint_secret.encode("utf-8"), encoded, hashlib.sha256).hexdigest()
            event = AuditEvent(
                audit_id, audit_id, datetime.now(UTC).isoformat(), cfg.mode, actual,
                hypothetical if cfg.mode == "SHADOW_AUDIT" else None,
                violations, latency, fingerprint, failure,
            )
            self._emit_audit(event)
        return Result(actual != "BLOCK", "\n".join(sanitized), actual, violations, audit_id, latency, sanitized)

    async def _run_plugin(self, plugin: Plugin, context: Context, deadline: float):
        plugin_deadline = min(deadline, perf_counter() + plugin.timeout_ms / 1000) if plugin.timeout_ms else deadline
        result = plugin.validate(context)
        if inspect.isawaitable(result):
            task = asyncio.ensure_future(result)
            try:
                done, _ = await asyncio.wait((task,), timeout=max(0, plugin_deadline - perf_counter()))
                if not done:
                    raise _Deadline()
                if task.cancelled():
                    raise ValueError("Plugin cancelled itself")
                result = task.result()
            finally:
                if not task.done():
                    self._track_background_task(task)
                    task.cancel()
        if perf_counter() >= plugin_deadline:
            raise _Deadline()
        return result

    @staticmethod
    def _plugin_findings(result, name: str, index: int, length: int):
        if not isinstance(result, tuple) or len(result) > 256:
            raise ValueError("Invalid plugin result")
        findings = []
        for entry in result:
            if (not isinstance(entry, PluginFinding) or not isinstance(entry.code, str)
                    or not _IDENTIFIER.fullmatch(entry.code) or entry.severity not in _SEVERITIES):
                raise ValueError("Invalid plugin violation")
            span = entry.redaction
            if span is not None and (
                not isinstance(span, Redaction) or type(span.start) is not int or type(span.end) is not int
                or not 0 <= span.start < span.end <= length
                or not isinstance(span.label, str) or not _LABEL.fullmatch(span.label)
            ):
                raise ValueError("Invalid plugin redaction")
            findings.append((Violation(entry.code, name, entry.severity), index, span))
        return findings

    def _emit_audit(self, event: AuditEvent) -> None:
        try:
            callback = self._config.on_audit
            result = callback(event) if callback else None
            if inspect.isawaitable(result):
                task = asyncio.ensure_future(result)
                self._track_background_task(task)
        except Exception:
            # Audit delivery is independent of enforcement.
            pass

    def _track_background_task(self, task: asyncio.Future) -> None:
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)
        task.add_done_callback(_consume_error)


def create_guardrail(config: Config | None = None) -> Guardrail:
    """Build an independent guardrail with snapshotted configuration."""
    return Guardrail(config)

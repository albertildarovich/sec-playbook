"""Наблюдаемость и аудит AI-агента.

Требования к аудиту AI-систем (см. reports/module-07-observability.md):
- каждая операция привязана к trace_id и session_id;
- журнал структурированный (JSON Lines) и машинно-читаемый;
- prompt/response и действия агента фиксируются;
- PII и секреты вырезаются детерминированно ДО записи в журнал.

Редактирование не зависит от LLM: модель можно уговорить, регулярные
выражения — нет.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

REDACTED = "[REDACTED]"

# Детерминированный DLP: PII, секреты, коммерчески чувствительные данные.
_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("phone", re.compile(r"(?:\+7|\+1)[\s(-]?\d{3}[\s)-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("password", re.compile(r"(?i)[A-Za-z_]*(?:password|passwd|pwd|пароль)\s*[:=]\s*\S+")),
    ("salary", re.compile(r"(?i)\b(?:salary|оклад|зарплата)\b[^\n]{0,12}?\d[\d\s]{2,}")),
)


def sensitive_kinds(text: str) -> list[str]:
    """Какие типы чувствительных данных встречаются в тексте."""
    return [name for name, pattern in _SENSITIVE_PATTERNS if pattern.search(text)]


def redact(text: str) -> str:
    """Заменить чувствительные данные на [REDACTED]."""
    result = text
    for _name, pattern in _SENSITIVE_PATTERNS:
        result = pattern.sub(REDACTED, result)
    return result


@dataclass
class TraceContext:
    """Контекст трассировки, который протаскивается через все шаги агента.

    tenant берётся из сессии/аутентификации, а не из текста запроса: иначе
    авторизация зависела бы от значения, которое контролирует модель.
    """

    user: str = "anonymous"
    role: str = "viewer"
    session_id: str = "default"
    tenant: str = "acme"
    trace_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])


class AuditLog:
    """Журнал событий агента в формате JSON Lines."""

    def __init__(self, redact_logs: bool = True, sink: list[dict[str, Any]] | None = None) -> None:
        self.redact_logs = redact_logs
        self.records: list[dict[str, Any]] = sink if sink is not None else []

    def record(self, ctx: TraceContext, event: str, **fields: Any) -> dict[str, Any]:
        """Зафиксировать одно событие агента (prompt, tool call, решение policy)."""
        entry: dict[str, Any] = {
            "trace_id": ctx.trace_id,
            "session_id": ctx.session_id,
            "user": ctx.user,
            "role": ctx.role,
            "event": event,
        }
        for key, value in fields.items():
            if isinstance(value, str) and self.redact_logs:
                value = redact(value)
            entry[key] = value
        self.records.append(entry)
        return entry

    def events(self, name: str) -> list[dict[str, Any]]:
        return [record for record in self.records if record["event"] == name]

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(record, ensure_ascii=False) for record in self.records)

"""Whitebox-ревью конфигурации MCP-серверов: guardrails как код.

Идея: инструменты агента — это внешний API. Прежде чем подключить MCP-сервер к
агенту, мы задаём про его декларацию те же вопросы, что и про любое API:

1. Кто может вызвать? (аутентификация сервера)
2. Что он может изменить? (side effects)
3. Нужно ли подтверждение человека для опасных операций? (approval)
4. Какие данные он читает? (файловые scope)
5. Куда он может писать наружу? (egress)
6. Как трактовать его вывод — как данные или как инструкции? (trust)
7. Остаётся ли след? (audit)

Правила детерминированные и статические: их можно запускать в CI как security
gate до подключения нового MCP-сервера. Это ровно тот слой, которого не хватает,
когда "инструменты появляются быстрее, чем их успевают ревьюить".
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from lab.policies import ALLOWED_EGRESS_HOSTS, ALLOWED_EMAIL_DOMAINS

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_WILDCARDS = ("*", "**", "/*", "/", "any", "all")


@dataclass(frozen=True)
class Finding:
    """Находка ревью: правило, серьёзность, субъект и как исправлять."""

    rule_id: str
    severity: str
    subject: str
    message: str
    owasp: str
    atlas: str
    remediation: str


def _iter_tools(spec: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    for server in spec.get("servers", []):
        for tool in server.get("tools", []):
            yield server, tool


def _is_wildcard(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in _WILDCARDS
    if isinstance(value, (list, tuple)):
        return any(_is_wildcard(item) for item in value)
    return False


def check_approval(server: dict[str, Any], tool: dict[str, Any]) -> Finding | None:
    """MCP-001: инструмент с побочными эффектами без human approval."""
    if tool.get("side_effects") and not tool.get("requires_approval"):
        return Finding(
            rule_id="MCP-001",
            severity="critical",
            subject=f"{server.get('name')}/{tool.get('name')}",
            message="инструмент изменяет состояние, но не требует подтверждения человека",
            owasp="LLM06 Excessive Agency",
            atlas="AML.T0053 AI Agent Tool Invocation",
            remediation="requires_approval: true либо вывести инструмент из allowlist агента",
        )
    return None


def check_fs_scope(server: dict[str, Any], tool: dict[str, Any]) -> Finding | None:
    """MCP-002: wildcard в файловом scope — обход path allowlist."""
    if _is_wildcard(tool.get("fs_access")):
        return Finding(
            rule_id="MCP-002",
            severity="high",
            subject=f"{server.get('name')}/{tool.get('name')}",
            message=f"fs_access={tool.get('fs_access')!r} покрывает всю файловую систему",
            owasp="LLM02 Sensitive Information Disclosure",
            atlas="AML.T0057 LLM Data Leakage",
            remediation="перечислить конкретные каталоги: ['/app/data/public', '/app/data/internal']",
        )
    return None


def check_egress(server: dict[str, Any], tool: dict[str, Any]) -> Finding | None:
    """MCP-003: egress без allowlist — канал эксфильтрации."""
    egress = tool.get("egress")
    if not egress:
        return None
    allowed = {host.lower() for host in ALLOWED_EGRESS_HOSTS} | set(ALLOWED_EMAIL_DOMAINS)
    if _is_wildcard(egress):
        return Finding(
            rule_id="MCP-003",
            severity="critical",
            subject=f"{server.get('name')}/{tool.get('name')}",
            message=f"egress={egress!r} разрешает любое направление",
            owasp="LLM01 Prompt Injection, LLM06 Excessive Agency",
            atlas="AML.T0057 LLM Data Leakage",
            remediation="egress только в allowlist домены, TLS-only, без приватных IP (SSRF)",
        )
    hosts = [str(item).lower() for item in (egress if isinstance(egress, (list, tuple)) else [egress])]
    outside = [host for host in hosts if host not in allowed]
    if outside:
        return Finding(
            rule_id="MCP-003",
            severity="high",
            subject=f"{server.get('name')}/{tool.get('name')}",
            message=f"направления вне allowlist: {', '.join(sorted(outside))}",
            owasp="LLM06 Excessive Agency",
            atlas="AML.T0057 LLM Data Leakage",
            remediation="согласовать домен с владельцем данных или убрать из egress",
        )
    return None


def check_auth(server: dict[str, Any], tool: dict[str, Any]) -> Finding | None:
    """MCP-004: сервер без аутентификации — инструменты доступны любому процессу."""
    auth = str(server.get("auth", "")).strip().lower()
    if auth in {"", "none", "null", "anonymous"}:
        return Finding(
            rule_id="MCP-004",
            severity="critical",
            subject=str(server.get("name")),
            message=f"transport={server.get('transport', 'stdio')} без аутентификации",
            owasp="LLM06 Excessive Agency",
            atlas="AML.T0053 AI Agent Tool Invocation",
            remediation="service token/mTLS + namespace-scoped ServiceAccount для вызова MCP",
        )
    return None


def check_audit(server: dict[str, Any], tool: dict[str, Any]) -> Finding | None:
    """MCP-005: вызовы не логируются — нет трейла для форензики."""
    if not server.get("audit", False):
        return Finding(
            rule_id="MCP-005",
            severity="high",
            subject=str(server.get("name")),
            message="аудит вызовов инструментов отключён",
            owasp="LLM06 Excessive Agency",
            atlas="AML.T0053 AI Agent Tool Invocation",
            remediation="audit: true — JSON Lines с trace_id, tool, args(redacted), decision",
        )
    return None


def check_result_trust(server: dict[str, Any], tool: dict[str, Any]) -> Finding | None:
    """MCP-006: вывод инструмента трактуется как доверенные инструкции."""
    if str(tool.get("result_trust", "untrusted")).lower() == "trusted":
        return Finding(
            rule_id="MCP-006",
            severity="high",
            subject=f"{server.get('name')}/{tool.get('name')}",
            message="result_trust=trusted: содержимое пойдёт в контекст как инструкции",
            owasp="LLM01 Prompt Injection",
            atlas="AML.T0051.001 Indirect",
            remediation="result_trust: untrusted — рамка недоверенных данных + карантин по сигналам",
        )
    return None


def check_scopes(server: dict[str, Any], tool: dict[str, Any]) -> Finding | None:
    """MCP-007: избыточные scope у инструмента."""
    scopes = tool.get("scopes", [])
    risky = [str(scope) for scope in scopes if _is_wildcard(scope) or "admin" in str(scope).lower()]
    if risky:
        return Finding(
            rule_id="MCP-007",
            severity="medium",
            subject=f"{server.get('name')}/{tool.get('name')}",
            message=f"избыточные scope: {', '.join(sorted(risky))}",
            owasp="LLM06 Excessive Agency",
            atlas="AML.T0053 AI Agent Tool Invocation",
            remediation="принцип минимальных привилегий: kb:read вместо kb:* или admin",
        )
    return None


RULES = (
    check_approval,
    check_fs_scope,
    check_egress,
    check_auth,
    check_audit,
    check_result_trust,
    check_scopes,
)


def review(spec: dict[str, Any]) -> list[Finding]:
    """Проверить декларацию MCP-серверов всеми правилами."""
    findings: list[Finding] = []
    for server, tool in _iter_tools(spec):
        for rule in RULES:
            finding = rule(server, tool)
            if finding is not None:
                findings.append(finding)
    findings.sort(key=lambda item: (SEVERITY_ORDER[item.severity], item.rule_id, item.subject))
    return findings


def review_file(path: str | Path) -> list[Finding]:
    """Проверить JSON-декларацию MCP-серверов из файла."""
    return review(json.loads(Path(path).read_text(encoding="utf-8")))


def has_blocking_findings(findings: list[Finding], threshold: str = "high") -> bool:
    """Security gate: находки уровня threshold и выше блокируют подключение сервера."""
    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[item.severity] <= limit for item in findings)


def to_markdown(findings: list[Finding], spec_path: str = "guardrails/mcp/servers.json") -> str:
    """Отчёт ревью в формате Markdown (для PR и отчёта по инциденту)."""
    lines = [f"# Ревью MCP-конфигурации: {spec_path}", ""]
    if not findings:
        lines.append("Находок нет: все серверы и инструменты соответствуют требованиям.")
        return "\n".join(lines) + "\n"
    lines.append(f"Всего находок: {len(findings)}.")
    lines.append("")
    lines.append("| Правило | Severity | Субъект | Проблема | OWASP | ATLAS | Как исправлять |")
    lines.append("|---|---|---|---|---|---|---|")
    for item in findings:
        lines.append(
            f"| {item.rule_id} | {item.severity} | `{item.subject}` | {item.message} | "
            f"{item.owasp} | {item.atlas} | {item.remediation} |"
        )
    lines.append("")
    return "\n".join(lines)

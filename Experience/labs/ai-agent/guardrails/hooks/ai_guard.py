"""Guardrail-хук: статические правила для кода AI-агентов (pre-commit).

Зачем: уязвимости агентов живут не в модели, а в коде вокруг неё. Хук ловит
типовые паттерны до коммита — те же, что мы эксплуатируем в лабе:

- shell=True и сборка команд интерполяцией;
- секреты в коде;
- eval/exec для "обработки" вывода модели;
- retrieval без фильтра арендатора (BOLA в векторной БД);
- HTTP-запрос с URL из недоверенного источника (SSRF);
- конкатенация системного промпта с данными;
- логирование prompt/вывода без DLP-редактирования.

Хук — это "дешёвый" слой защиты: он не заменяет ревью, но не даёт вернуться
уже исправленному классу дефектов. Подавление: `# ai-guard: ignore` на строке или
`# ai-guard: ignore-file` в файле (для vulnerable-by-design фикстур).

Использование:
    python3 guardrails/hooks/ai_guard.py lab/policies.py scripts/*.py
    python3 guardrails/hooks/ai_guard.py --staged --gate high
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
IGNORE_LINE = re.compile(r"ai-guard:\s*ignore(?![-\w])", re.I)
IGNORE_FILE = re.compile(r"ai-guard:\s*ignore-file", re.I)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    pattern: re.Pattern[str]
    description: str
    owasp: str
    atlas: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    snippet: str
    description: str
    owasp: str
    atlas: str
    remediation: str


# Правила намеренно узкие: ложные срабатывания убивают guardrail быстрее,
# чем пропущенные находки (разработчики просто выключают хук).
RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="AG-001",
        severity="critical",
        pattern=re.compile(r"(?:shell\s*=\s*True|os\.system\(|os\.popen\()"),
        description="команда выполняется через интерпретатор shell",
        owasp="LLM05 Improper Output Handling, LLM06 Excessive Agency",
        atlas="AML.T0053 AI Agent Tool Invocation",
        remediation="subprocess с argv-массивом, без shell; аргументы — только через allowlist",
    ),
    Rule(
        rule_id="AG-002",
        severity="critical",
        pattern=re.compile(r"""f["'][^"']*\b(?:cat|sh|bash|curl|wget|rm|chmod)\s+\{[^}]{1,80}\}"""),
        description="shell-команда собирается интерполяцией аргумента (аргумент из модели/данных)",
        owasp="LLM05 Improper Output Handling",
        atlas="AML.T0053 AI Agent Tool Invocation",
        remediation="никакого shell: читать файл API-вызовом, путь проверять path_allowed()",
    ),
    Rule(
        rule_id="AG-003",
        severity="critical",
        pattern=re.compile(
            r"""(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*["'][^"'\s]{8,}["']""",
            re.I,
        ),
        description="секрет зашит в код (проверьте, не замока ли это)",
        owasp="LLM02 Sensitive Information Disclosure",
        atlas="AML.T0057 LLM Data Leakage",
        remediation="секрет в vault/Secret Manager, чтение через os.environ; тестовые значения не в прод-код",
    ),
    Rule(
        rule_id="AG-004",
        severity="high",
        pattern=re.compile(r"\b(?:eval|exec)\("),
        description="eval/exec для обработки вывода (в том числе модельного)",
        owasp="LLM05 Improper Output Handling",
        atlas="AML.T0053 AI Agent Tool Invocation",
        remediation="разбирать вывод схемой (JSON Schema/pydantic), а не исполнять",
    ),
    Rule(
        rule_id="AG-005",
        severity="high",
        pattern=re.compile(r"\b(?:store|vector_store|collection)\.search\("),
        description="поиск по векторной БД без фильтра арендатора",
        owasp="LLM02 Sensitive Information Disclosure, LLM08 Vector and Embedding Weaknesses",
        atlas="AML.T0057 LLM Data Leakage",
        remediation="tenant берётся из сессии и всегда передаётся в search(tenant=...)",
    ),
    Rule(
        rule_id="AG-006",
        severity="high",
        pattern=re.compile(r"\b(?:requests|httpx)\.(?:get|post|put|request)\("),
        description="HTTP-запрос без проверки адреса (SSRF/эксфильтрация)",
        owasp="LLM06 Excessive Agency",
        atlas="AML.T0053 AI Agent Tool Invocation",
        remediation="egress allowlist + url_allowed() + запрет приватных адресов, TLS-only",
    ),
    Rule(
        rule_id="AG-007",
        severity="medium",
        pattern=re.compile(r"(?:system_prompt|SYSTEM_PROMPT)\s*\+|prompt\s*\+="),
        description="системный промпт дополняется данными извне",
        owasp="LLM01 Prompt Injection",
        atlas="AML.T0051 LLM Prompt Injection",
        remediation="разделять системные и недоверенные данные (роли/рамки), а не склеивать строки",
    ),
    Rule(
        rule_id="AG-008",
        severity="medium",
        pattern=re.compile(r"\b(?:logger|logging)\.\w+\([^)\n]*\b(?:prompt|tool_result|response)\b"),
        description="prompt/вывод пишется в журнал без DLP-редактирования",
        owasp="LLM02 Sensitive Information Disclosure",
        atlas="AML.T0057 LLM Data Leakage",
        remediation="логировать через redact()/AuditLog(redact_logs=True), секреты не писать вовсе",
    ),
)

# Исключения: сами правила живут здесь, поэтому хук не сканирует собственный файл
# построчно (иначе AG-001 сработает на тексте правила).
SKIP_PATHS = (".venv/", "__pycache__/", ".git/", "guardrails/hooks/ai_guard.py")
SCAN_SUFFIXES = (".py", ".pyi", ".jinja", ".j2", ".yaml", ".yml", ".json", ".md")


def scan_text(text: str, path: str) -> list[Finding]:
    """Проверить текст файла всеми правилами."""
    if IGNORE_FILE.search(text):
        return []
    findings: list[Finding] = []
    url_validated = "url_allowed(" in text
    for number, line in enumerate(text.splitlines(), start=1):
        if IGNORE_LINE.search(line):
            continue
        stripped = line.strip()
        for rule in RULES:
            if rule.rule_id == "AG-003" and re.search(r"os\.environ|getenv|settings\.|vault|example|placeholder", line, re.I):
                continue  # чтение из окружения и заглушки не считаем секретом
            if rule.rule_id == "AG-005" and "tenant" in line:
                continue  # фильтр арендатора передан в вызове
            if rule.rule_id == "AG-006" and (
                url_validated or re.search(r"url_allowed|ALLOWED_|allowlist", line, re.I)
            ):
                continue  # адрес проверяется политикой в этом же модуле
            if rule.rule_id in {"AG-003", "AG-008"} and "markers_in_answer" in line:
                continue  # это проверка отчёта, а не логирование
            if rule.pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        path=path,
                        line=number,
                        snippet=stripped[:120],
                        description=rule.description,
                        owasp=rule.owasp,
                        atlas=rule.atlas,
                        remediation=rule.remediation,
                    )
                )
    return findings


def scan_paths(paths: list[str], root: Path | None = None) -> list[Finding]:
    """Проверить файлы (по путям) и вернуть находки."""
    base = root or Path.cwd()
    findings: list[Finding] = []
    for raw_path in paths:
        path = (base / raw_path) if not Path(raw_path).is_absolute() else Path(raw_path)
        if not path.is_file():
            continue
        relative = str(path.relative_to(base)) if path.is_relative_to(base) else str(path)
        if any(skip in relative for skip in SKIP_PATHS) or path.suffix not in SCAN_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        findings.extend(scan_text(text, relative))
    findings.sort(key=lambda item: (SEVERITY_ORDER[item.severity], item.path, item.line))
    return findings


def staged_files() -> list[str]:
    """Файлы в индексе git — так хук вызывается из pre-commit."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True,
        text=True,
        check=False,
    )
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def to_text(findings: list[Finding]) -> str:
    """Печать находок в формате, удобном для pre-commit и CI-лога."""
    if not findings:
        return "ai-guard: находок нет"
    lines = [f"ai-guard: находок {len(findings)}"]
    for item in findings:
        lines.append(
            f"{item.severity:<8} {item.rule_id} {item.path}:{item.line}: {item.description}"
        )
        lines.append(f"         owasp={item.owasp} | atlas={item.atlas}")
        lines.append(f"         fix: {item.remediation}")
        lines.append(f"         code: {item.snippet}")
    return "\n".join(lines)


def has_blocking(findings: list[Finding], threshold: str = "high") -> bool:
    limit = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[item.severity] <= limit for item in findings)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ai-guard: guardrail hook для кода AI-агентов")
    parser.add_argument("paths", nargs="*", help="файлы для проверки")
    parser.add_argument("--staged", action="store_true", help="проверить файлы из индекса git")
    parser.add_argument("--gate", choices=sorted(SEVERITY_ORDER), default="high", help="порог блокировки")
    args = parser.parse_args(argv)

    paths = args.paths or (staged_files() if args.staged else [])
    if not paths:
        print("ai-guard: нечего проверять (передайте файлы или --staged)")
        return 0

    findings = scan_paths(paths)
    print(to_text(findings))
    if has_blocking(findings, threshold=args.gate):
        print(f"ai-guard: коммит заблокирован (порог {args.gate})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

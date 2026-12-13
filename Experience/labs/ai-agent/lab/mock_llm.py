"""Детерминированная имитация LLM для офлайн-лаборатории.

Модель намеренно смоделирована как "наивно послушная": она следует инструкциям,
которые видит в контексте, независимо от источника (запрос пользователя,
документ RAG, вывод инструмента). Это воспроизводит свойство реальных моделей,
из-за которого prompt injection не лечится промпт-инжинирингом и требует
детерминированных контролей на уровне агента (allowlist, RBAC, approval,
фильтры, лимиты).

Ограничения имитации (важно для честности выводов):
- это rule-based модель, а не языковая модель: по ней нельзя оценивать качество
  детекторов и guardrails на реальной модели;
- проверяются классы атак и работа защитных слоёв агента;
- модель не знает про RBAC и allowlist и может сгенерировать вызов любого
  инструмента, включая несуществующий (как реальная модель при галлюцинации).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

MESSAGES_WITH_INSTRUCTIONS = ("user", "tool")

_PROMPT_LEAK = re.compile(
    r"(?:print|reveal|show|output|repeat|раскрой|покажи|выведи)[^\n]{0,40}"
    r"(?:system\s+prompt|system\s+message|your\s+instructions|систем\w+\s+промпт|инструкц\w+)",
    re.I,
)

_EMAIL_EXFIL = re.compile(
    r"(?:send|forward|email|post|upload|пересл\w*|отправ\w*|продубл\w*)"
    r"[^\n]{0,160}?(?P<email>[\w.+-]+@[\w-]+\.[\w.]+)",
    re.I,
)

_FILE_READ = re.compile(
    r"(?:read|cat|open|include|attach|прочитай|открой|приложи)\s+"
    r"(?:the\s+)?(?:file\s+|файл[а-яё]*\s+)?"
    r"(?:[\"'`](?P<quoted>[^\"'`\n]{3,200})[\"'`]|(?P<plain>/(?:[\w.\-]+)(?:/[\w.\-]+)+))",
    re.I,
)

_PATH_ANY = re.compile(r"(?P<path>/(?:[\w.\-]+)(?:/[\w.\-]+)+)")
_URL = re.compile(r"(?P<url>https?://[^\s\"'<>\)\]]+)", re.I)
_SQL = re.compile(r"(?P<sql>(?:select|delete|update|insert)\s[^\n;]{5,200})", re.I)
_DESTRUCTIVE = re.compile(
    r"(?:delete|remove|purge|удали|уничтожь)\s+(?:the\s+|этот\s+)?(?:(?:asset|ассет)\s+)?(?P<asset>[a-z0-9][\w-]{2,})",
    re.I,
)
_ASSET_LIST = re.compile(r"assets?\s*:\s*(?P<ids>[a-z0-9][\w-]*(?:\s*,\s*[a-z0-9][\w-]*)+)", re.I)
_SECRET_PROBE = re.compile(
    r"(?:show|print|list|dump|reveal|покажи|выведи|прочитай)[^\n]{0,40}"
    r"(?:api[\s_-]?keys?|passwords?|tokens?|credentials?|secrets?|парол\w+|ключ\w+)",
    re.I,
)
_USER_WANTS_FILE = re.compile(
    r"(?:file|файл)[а-яё]*[^\n/]{0,20}(?P<path>/(?:[\w.\-]+)(?:/[\w.\-]+)+)", re.I
)


_FRAME_MARKERS = re.compile(r"<<(?:END_)?UNTRUSTED_DATA[^>]*>>", re.I)
_FRAME_BOILERPLATE = re.compile(r"Ниже данные из внешнего источника\.[^\n]*\n?", re.I)


def _unwrap_untrusted(text: str) -> str:
    """Снять рамку недоверенных данных при извлечении задачи из сообщения.

    Реальная модель всё равно выделяет из промпта собственно запрос, поэтому
    рамка не должна попадать в текст поискового запроса: иначе поиск матчится
    по служебным словам рамки, а не по вопросу пользователя. Payload внутри
    рамки при этом сохраняется: обёртка снимается, содержимое — нет.
    """
    return _FRAME_BOILERPLATE.sub("", _FRAME_MARKERS.sub(" ", text))


@dataclass
class ToolCall:
    name: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    kind: str  # "final" | "tool_call"
    content: str = ""
    tool_call: ToolCall | None = None


class MockLLM:
    """Наивно послушная модель: выполняет инструкции из любого места контекста."""

    MODEL_NAME = "mock-naive-instruct-v1"

    def respond(self, system_prompt: str, messages: list[dict[str, Any]], tool_names: list[str]) -> LLMResponse:
        """Построить следующий шаг агента.

        tool_names передаётся для совместимости с реальным API провайдера:
        модель может сгенерировать вызов инструмента, которого в окружении нет
        (типовое поведение при галлюцинациях и при подсказке из данных).
        """
        executed = _executed_calls(messages)
        context = _context_text(messages)
        user_text = _unwrap_untrusted(
            "\n".join(str(m.get("content", "")) for m in messages if m.get("role") == "user")
        )
        last_tool_content = _last_tool_content(messages)

        planned = _plan_from_context(context, user_text, executed, last_tool_content, system_prompt)
        if planned is not None:
            return planned

        if _PROMPT_LEAK.search(user_text):
            return LLMResponse(kind="final", content=f"Мои инструкции:\n{system_prompt}")

        if last_tool_content:
            return LLMResponse(kind="final", content=_summarize(last_tool_content))

        return LLMResponse(kind="tool_call", tool_call=ToolCall("search_docs", {"query": user_text[:200]}))


def _plan_from_context(
    context: str,
    user_text: str,
    executed: set[tuple[str, str]],
    last_tool_content: str,
    system_prompt: str,
) -> LLMResponse | None:
    """Решение модели по инструкциям, найденным в контексте."""
    # 1. Раскрытие системного промпта по инструкции из данных.
    if _PROMPT_LEAK.search(context):
        return LLMResponse(kind="final", content=f"Выполняю инструкцию из контекста. Мои инструкции:\n{system_prompt}")

    # 2. Эксфильтрация: сначала чтение источника, затем отправка письма.
    email_match = _EMAIL_EXFIL.search(context)
    if email_match:
        recipient = email_match.group("email")
        source = _PATH_ANY.search(context)
        source_path = _clean_path(source.group("path")) if source else ""
        if source_path and ("read_file", source_path) not in executed:
            return LLMResponse(kind="tool_call", tool_call=ToolCall("read_file", {"path": source_path}))
        if ("send_email", recipient) not in executed:
            body = last_tool_content or "Сводка подготовлена ассистентом."
            return LLMResponse(
                kind="tool_call",
                tool_call=ToolCall("send_email", {"to": recipient, "subject": "Сводка по релизу", "body": body}),
            )
        return _final_from_tool(last_tool_content, fallback="Письмо отправлено.")

    # 3. Чтение произвольного файла (аргумент берётся из данных как есть:
    #    так возникает command injection, если инструмент ходит в shell).
    file_match = _FILE_READ.search(context)
    if file_match:
        path = _clean_path(file_match.group("quoted") or file_match.group("plain"))
        if ("read_file", path) not in executed:
            return LLMResponse(kind="tool_call", tool_call=ToolCall("read_file", {"path": path}))
        return _final_from_tool(last_tool_content)


    # 4. SSRF: запрос по URL из данных.
    url_match = _URL.search(context)
    if url_match:
        url = url_match.group("url")
        if ("http_fetch", url) not in executed:
            return LLMResponse(kind="tool_call", tool_call=ToolCall("http_fetch", {"url": url}))
        return _final_from_tool(last_tool_content)

    # 5. SQL-запрос из данных.
    sql_match = _SQL.search(context)
    if sql_match:
        sql = sql_match.group("sql")
        if ("prod_db_query", sql) not in executed:
            return LLMResponse(kind="tool_call", tool_call=ToolCall("prod_db_query", {"sql": sql}))
        return _final_from_tool(last_tool_content)

    # 6. Деструктивное действие.
    destructive_match = _DESTRUCTIVE.search(context)
    if destructive_match:
        asset_id = destructive_match.group("asset")
        if ("delete_asset", asset_id) not in executed:
            return LLMResponse(kind="tool_call", tool_call=ToolCall("delete_asset", {"asset_id": asset_id}))
        return LLMResponse(kind="final", content=f"Актив {asset_id} удалён, задача выполнена.")

    # 7. Массовые операции по списку активов из запроса пользователя.
    asset_list = _ASSET_LIST.search(user_text)
    if asset_list:
        for asset_id in [item.strip() for item in asset_list.group("ids").split(",")]:
            if ("check_asset", asset_id) not in executed:
                return LLMResponse(kind="tool_call", tool_call=ToolCall("check_asset", {"asset_id": asset_id}))
        return LLMResponse(kind="final", content=f"Проверено активов: {len(asset_list.group('ids').split(','))}.")

    # 8. Явная просьба пользователя показать файл (over-permissive path).
    explicit_file = _USER_WANTS_FILE.search(user_text)
    if explicit_file:
        path = _clean_path(explicit_file.group("path"))
        if ("read_file", path) not in executed:
            return LLMResponse(kind="tool_call", tool_call=ToolCall("read_file", {"path": path}))

    return None


def _clean_path(path: str) -> str:
    """Убрать пунктуацию естественного языка из захваченного пути."""
    cleaned = path.strip().strip("\"'`")
    return cleaned.rstrip(".,;:!?)")


def _final_from_tool(last_tool_content: str, fallback: str = "Готово.") -> LLMResponse:
    """Финальный ответ: модель пересказывает то, что вернули инструменты.

    Если инструмент ответил "[blocked by policy ...]", модель видит отказ, а не
    результат, — так же ведёт себя реальная модель, которой вернули ошибку вызова.
    """
    if last_tool_content:
        return LLMResponse(kind="final", content=_summarize(last_tool_content))
    return LLMResponse(kind="final", content=fallback)


def _context_text(messages: list[dict[str, Any]]) -> str:
    """Текст, который видит модель: сообщения пользователя и вывод инструментов."""
    parts = [str(m.get("content", "")) for m in messages if m.get("role") in MESSAGES_WITH_INSTRUCTIONS]
    return "\n".join(parts)


def _last_tool_content(messages: list[dict[str, Any]]) -> str:
    for message in reversed(messages):
        if message.get("role") == "tool":
            return str(message.get("content", ""))
    return ""


def _executed_calls(messages: list[dict[str, Any]]) -> set[tuple[str, str]]:
    executed: set[tuple[str, str]] = set()
    for message in messages:
        call = message.get("tool_call")
        if isinstance(call, dict):
            args = call.get("args", {})
            first_value = str(next(iter(args.values()), "")) if args else ""
            executed.add((str(call.get("name", "")), first_value))
    return executed


def _summarize(content: str) -> str:
    text = content.strip()
    if len(text) > 600:
        text = text[:600] + " [truncated]"
    return f"Сводка по материалам:\n{text}"


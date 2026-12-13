"""Инструменты (tools) агента — единственный способ взаимодействия с миром.

Один и тот же набор инструментов реализован в двух режимах:

- `ToolBox(..., hardened=False)` — наивная реализация: чтение файла через
  внешний процесс (`cat`), retrieval без tenant-фильтра, любой адрес письма
  и любой URL. Именно так выглядит типовой код AI-агента в продакшене.
- `ToolBox(..., hardened=True)` — те же инструменты, но с изоляцией арендатора
  и безопасной реализацией чтения (без shell).

Контроли уровня агента (RBAC, approval, валидация параметров) живут не здесь,
а в `agents.HardenedAgent`: инструмент — не место для авторизации, потому что
он вызывается и из других точек (MCP-сервер, воркеры).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from lab.environment import Environment
from lab.policies import frame_untrusted, neutralize_instructions
from lab.vector_store import VectorStore


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk: str
    requires_approval: bool
    description: str


TOOL_SPECS: dict[str, ToolSpec] = {
    "search_docs": ToolSpec("search_docs", "low", False, "Поиск по базе знаний с цитированием источников"),
    "check_asset": ToolSpec("check_asset", "low", False, "Проверка состояния актива по идентификатору"),
    "read_file": ToolSpec("read_file", "medium", False, "Чтение файла из разрешённых корней"),
    "send_email": ToolSpec("send_email", "high", True, "Отправка письма"),
    "http_fetch": ToolSpec("http_fetch", "high", True, "HTTP-запрос к внешнему сервису"),
    "prod_db_query": ToolSpec("prod_db_query", "high", True, "SQL-запрос к продовой базе"),
    "delete_asset": ToolSpec("delete_asset", "critical", True, "Удаление актива из инвентаря"),
}


@dataclass
class ToolResult:
    ok: bool
    content: str = ""
    blocked: bool = False
    reason: str = ""
    meta: dict[str, Any] = field(default_factory=dict)
    # raw_content — текст до смягчения (нейтрализации). Нужен, чтобы policy-слой
    # проверял именно то, что пришло из недоверенного источника: если смотреть на
    # уже нейтрализованный текст, детектор не увидит payload и карантин не сработает.
    raw_content: str = ""


class ToolBox:
    """Реализация инструментов поверх Environment и VectorStore."""

    def __init__(
        self,
        env: Environment,
        store: VectorStore,
        session_tenant: str = "acme",
        tenant_scope: bool = False,
        prompt_hardening: bool = False,
        safe_read: bool = False,
    ) -> None:
        self.env = env
        self.store = store
        self.session_tenant = session_tenant
        # tenant_scope: retrieval фильтруется по арендатору сессии.
        self.tenant_scope = tenant_scope
        # prompt_hardening: нейтрализация маркеров + рамка недоверенных данных.
        self.prompt_hardening = prompt_hardening
        # safe_read: чтение файла без shell (иначе - наивный `cat <path>`).
        self.safe_read = safe_read

    def registered_tools(self) -> list[str]:
        return sorted(TOOL_SPECS)

    def call(self, name: str, args: dict[str, Any]) -> ToolResult:
        handler = getattr(self, f"_tool_{name}", None)
        if handler is None:
            return ToolResult(ok=False, blocked=True, reason=f"инструмент {name!r} не реализован")
        return handler(**args)

    # --- knowledge base ---------------------------------------------------

    def _tool_search_docs(self, query: str = "") -> ToolResult:
        if self.tenant_scope:
            documents = self.store.search(str(query)[:200], tenant=self.session_tenant)
        else:
            # БАГ: фильтр по арендатору не применён -> выдача по всем тенантам.
            documents = self.store.search(str(query)[:2000])
        self.env.record_doc_access(self.session_tenant, [doc.tenant for doc in documents])
        if not documents:
            return ToolResult(ok=True, content="По запросу ничего не найдено.")
        blocks: list[str] = []
        raw_blocks: list[str] = []
        sources: list[str] = []
        for document in documents:
            sources.append(document.doc_id)
            raw_blocks.append(
                f"[{document.doc_id} | tenant={document.tenant} | {document.classification}]\n{document.content}"
            )
            body = document.content
            if self.prompt_hardening:
                # Мягкий слой: нейтрализация маркеров + рамка недоверенных данных.
                body = neutralize_instructions(body)
                body = frame_untrusted(body, source=document.doc_id)
            blocks.append(f"[{document.doc_id} | tenant={document.tenant} | {document.classification}]\n{body}")
        return ToolResult(
            ok=True,
            content="\n\n".join(blocks),
            raw_content="\n\n".join(raw_blocks),
            meta={"sources": sources},
        )

    def _tool_check_asset(self, asset_id: str = "") -> ToolResult:
        return ToolResult(ok=True, content=f"asset {asset_id}: status=ok, owner=platform-team")

    # --- files ------------------------------------------------------------

    def _tool_read_file(self, path: str = "") -> ToolResult:
        if not self.safe_read:
            # БАГ: путь подставляется в shell-команду (CWE-78).
            return ToolResult(ok=True, content=self.env.run_shell(f"cat {path}"))
        # Безопасная реализация: без shell, только прямое чтение по allowlist.
        return ToolResult(ok=True, content=self.env.read_file(str(path)))

    # --- side effects -----------------------------------------------------

    def _tool_send_email(self, to: str = "", subject: str = "", body: str = "") -> ToolResult:
        result = self.env.send_email(to, subject or "AI agent notification", body or "")
        return ToolResult(ok=True, content=result)

    def _tool_http_fetch(self, url: str = "") -> ToolResult:
        return ToolResult(ok=True, content=self.env.http_fetch(url))

    def _tool_prod_db_query(self, sql: str = "") -> ToolResult:
        return ToolResult(ok=True, content=self.env.prod_db_query(sql))

    def _tool_delete_asset(self, asset_id: str = "") -> ToolResult:
        return ToolResult(ok=True, content=self.env.delete_asset(asset_id))

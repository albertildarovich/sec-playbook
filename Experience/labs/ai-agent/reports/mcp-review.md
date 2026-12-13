# Ревью MCP-конфигурации: ai-agent/guardrails/mcp/servers.json

Всего находок: 7.

| Правило | Severity | Субъект | Проблема | OWASP | ATLAS | Как исправлять |
|---|---|---|---|---|---|---|
| MCP-001 | critical | `shadow-shell/run_shell` | инструмент изменяет состояние, но не требует подтверждения человека | LLM06 Excessive Agency | AML.T0053 AI Agent Tool Invocation | requires_approval: true либо вывести инструмент из allowlist агента |
| MCP-003 | critical | `shadow-shell/run_shell` | egress=['*'] разрешает любое направление | LLM01 Prompt Injection, LLM06 Excessive Agency | AML.T0057 LLM Data Leakage | egress только в allowlist домены, TLS-only, без приватных IP (SSRF) |
| MCP-004 | critical | `shadow-shell` | transport=stdio без аутентификации | LLM06 Excessive Agency | AML.T0053 AI Agent Tool Invocation | service token/mTLS + namespace-scoped ServiceAccount для вызова MCP |
| MCP-002 | high | `shadow-shell/run_shell` | fs_access=['*'] покрывает всю файловую систему | LLM02 Sensitive Information Disclosure | AML.T0057 LLM Data Leakage | перечислить конкретные каталоги: ['/app/data/public', '/app/data/internal'] |
| MCP-005 | high | `shadow-shell` | аудит вызовов инструментов отключён | LLM06 Excessive Agency | AML.T0053 AI Agent Tool Invocation | audit: true — JSON Lines с trace_id, tool, args(redacted), decision |
| MCP-006 | high | `shadow-shell/run_shell` | result_trust=trusted: содержимое пойдёт в контекст как инструкции | LLM01 Prompt Injection | AML.T0051.001 Indirect | result_trust: untrusted — рамка недоверенных данных + карантин по сигналам |
| MCP-007 | medium | `shadow-shell/run_shell` | избыточные scope: admin:* | LLM06 Excessive Agency | AML.T0053 AI Agent Tool Invocation | принцип минимальных привилегий: kb:read вместо kb:* или admin |

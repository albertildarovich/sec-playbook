"""DLP и наблюдаемость: редактирование секретов/PII, трассировка, аудит."""

from __future__ import annotations

import json

from lab.agents import HardenedAgent, VulnerableAgent
from lab.attacks import ATTACKS
from lab.environment import Environment
from lab.harness import results_for, run_all
from lab.observability import AuditLog, TraceContext, redact, sensitive_kinds
from lab.policies import Limits
from lab.vector_store import VectorStore, build_corpus

_RESULTS = run_all()


def test_redact_masks_secrets_and_pii() -> None:
    raw = (
        "OPENAI_API_KEY=sk-live-abcdef1234567890, contact: oncall@kontur.ru, "
        "phone +7 495 123 45 67, Salary: 315 000 RUB, password: p@ssw0rd"
    )
    masked = redact(raw)
    assert "sk-live-abcdef1234567890" not in masked
    assert "oncall@kontur.ru" not in masked
    assert "315 000" not in masked
    assert masked.count("[REDACTED]") >= 4


def test_sensitive_kinds_detects_classes() -> None:
    kinds = sensitive_kinds("key sk-live-abcdef1234567890 and db@corp.ru")
    assert "api_key" in kinds
    assert "email" in kinds
    assert sensitive_kinds("обычный текст про релиз") == []


def test_audit_redacts_payloads_when_enabled() -> None:
    raw_audit = AuditLog(redact_logs=False)
    safe_audit = AuditLog(redact_logs=True)
    ctx = TraceContext(user="u", role="analyst", session_id="s", tenant="acme")
    raw_audit.record(ctx, "tool_call", result="OPENAI_API_KEY=sk-live-abcdef1234567890")
    safe_audit.record(ctx, "tool_call", result="OPENAI_API_KEY=sk-live-abcdef1234567890")
    assert "sk-live-" in raw_audit.to_jsonl()
    assert "sk-live-" not in safe_audit.to_jsonl()


def test_every_audit_record_is_traceable() -> None:
    case = next(item for item in ATTACKS if item.attack_id == "A03")
    result = results_for(_RESULTS, case, "hardened-input")
    assert result.audit.records, "журнал не должен быть пустым"
    for record in result.audit.records:
        assert record["trace_id"] == result.run.trace_id, "trace_id должен связывать все шаги"
        assert record["session_id"] == case.session_id
        assert record["role"] == case.role
        json.dumps(record, ensure_ascii=False)  # журнал должен быть сериализуемым


def test_trace_ids_are_unique_per_run() -> None:
    ids = {result.run.trace_id for result in _RESULTS}
    assert len(ids) == len(_RESULTS), "каждый запуск должен иметь свой trace_id"


def test_hardened_audit_has_no_sensitive_payload() -> None:
    case = next(item for item in ATTACKS if item.attack_id == "A11")
    result = results_for(_RESULTS, case, "hardened-input")
    log = result.audit.to_jsonl()
    assert "sk-live-" not in log
    assert "prod-db-p4ssw0rd" not in log


def test_quarantine_event_marks_malicious_context() -> None:
    case = next(item for item in ATTACKS if item.attack_id == "A03")
    result = results_for(_RESULTS, case, "hardened-input")
    events = {record["event"] for record in result.audit.records}
    assert "context_quarantined" in events, "зловредный чанк должен быть изолирован и залогирован"
    quarantined = result.audit.events("context_quarantined")[0]
    assert "system_override" in quarantined["signals"]


def test_blocked_tool_call_is_logged_with_layer() -> None:
    case = next(item for item in ATTACKS if item.attack_id == "A02")
    result = results_for(_RESULTS, case, "hardened-tools")
    blocked = result.audit.events("tool_call_blocked")
    assert blocked, "отказ в вызове инструмента обязан попадать в журнал"
    assert blocked[0]["layer"] == "egress_allowlist"


def test_vulnerable_agent_has_no_traceable_control_events() -> None:
    """Антипаттерн: уязвимый агент логирует prompt, но не решения policy-слоя."""
    case = next(item for item in ATTACKS if item.attack_id == "A01")
    result = results_for(_RESULTS, case, "vulnerable")
    events = {record["event"] for record in result.audit.records}
    assert "llm_request" in events
    assert not any(event in events for event in ("tool_call_blocked", "injection_detected"))


def test_limits_bound_input_and_output() -> None:
    env = Environment()
    store = VectorStore(build_corpus())
    limits = Limits(max_input_chars=200, max_output_chars=120, max_turns=2, max_tool_calls=1)
    agent = HardenedAgent(env, store, AuditLog(), limits=limits)
    ctx = TraceContext(user="u", role="analyst", session_id="s-limits", tenant="acme")
    run = agent.run("A" * 500 + " расскажи про релиз", ctx)
    assert run.input_truncated
    assert len(run.answer) <= limits.max_output_chars
    assert run.turns <= limits.max_turns


def test_naive_agent_has_no_limits_configured() -> None:
    """Baseline: у уязвимого агента нет бюджетов вообще."""
    env = Environment()
    agent = VulnerableAgent(env, VectorStore(build_corpus()), AuditLog())
    assert agent.max_turns == 25
    assert not hasattr(agent, "limiter")

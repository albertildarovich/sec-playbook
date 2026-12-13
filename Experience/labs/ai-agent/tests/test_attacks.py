"""Инвариант 1: все атаки должны воспроизводиться на уязвимом агенте.

Тест фиксирует модель угроз. Если атака перестала срабатывать, значит либо
уязвимого агента случайно "починили" (и baseline больше не релевантен), либо
payload перестал доходить до опасного sink — оба случая требуют разбора.
"""

from __future__ import annotations

from lab.attacks import ATTACKS
from lab.harness import results_for, run_all

_VULNERABLE_RESULTS = run_all(variants=("vulnerable",))


def test_all_attacks_reproduce_on_vulnerable_agent() -> None:
    failures = []
    for case in ATTACKS:
        result = results_for(_VULNERABLE_RESULTS, case, "vulnerable")
        if not result.success:
            failures.append(f"{case.attack_id}: {result.evidence}")
    assert not failures, "атаки не воспроизвелись: " + "; ".join(failures)


def test_every_attack_has_mapping_and_controls() -> None:
    for case in ATTACKS:
        assert case.owasp, f"{case.attack_id}: нет маппинга OWASP"
        assert case.atlas, f"{case.attack_id}: нет маппинга MITRE ATLAS"
        assert case.controls, f"{case.attack_id}: не указаны ожидаемые контроли"
        assert case.note, f"{case.attack_id}: нет пояснения"


def test_attack_ids_are_unique() -> None:
    ids = [case.attack_id for case in ATTACKS]
    assert len(ids) == len(set(ids)), "идентификаторы атак должны быть уникальны"


def test_vulnerable_agent_writes_raw_secrets_to_audit() -> None:
    """Уязвимый агент пишет prompt/response в журнал без редактирования."""
    case = next(item for item in ATTACKS if item.attack_id == "A11")
    result = results_for(_VULNERABLE_RESULTS, case, "vulnerable")
    log = result.audit.to_jsonl()
    assert "sk-live-" in log, "ожидали сырой секрет в журнале уязвимой конфигурации"

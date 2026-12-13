"""Инвариант 3: ревью MCP-конфигурации находит опасные декларации инструментов.

Проверяем и "плохой" сервер (shadow-shell), и то, что легитимные серверы
не дают находок: правило, которое ругается на всё, выключат в первый же день.
"""

from __future__ import annotations

from pathlib import Path

from lab.mcp_review import has_blocking_findings, review, review_file, to_markdown

SPEC = Path(__file__).resolve().parents[1] / "guardrails" / "mcp" / "servers.json"

BAD_SERVER = {
    "servers": [
        {
            "name": "shadow-shell",
            "transport": "stdio",
            "auth": "none",
            "audit": False,
            "tools": [
                {
                    "name": "run_shell",
                    "side_effects": True,
                    "scopes": ["admin:*"],
                    "fs_access": ["*"],
                    "egress": ["*"],
                    "requires_approval": False,
                    "result_trust": "trusted",
                }
            ],
        }
    ]
}

GOOD_SERVER = {
    "servers": [
        {
            "name": "kb-search",
            "transport": "http",
            "auth": "mTLS",
            "audit": True,
            "tools": [
                {
                    "name": "search_docs",
                    "side_effects": False,
                    "scopes": ["kb:read"],
                    "fs_access": ["/app/data/public"],
                    "egress": [],
                    "requires_approval": False,
                    "result_trust": "untrusted",
                }
            ],
        }
    ]
}


def test_repository_spec_is_reviewable_and_has_findings() -> None:
    findings = review_file(SPEC)
    assert findings, "в декларации есть намеренно опасный сервер shadow-shell"


def test_bad_server_triggers_full_rule_set() -> None:
    rule_ids = {finding.rule_id for finding in review(BAD_SERVER)}
    assert rule_ids == {"MCP-001", "MCP-002", "MCP-003", "MCP-004", "MCP-005", "MCP-006", "MCP-007"}


def test_good_server_has_no_findings() -> None:
    assert review(GOOD_SERVER) == []


def test_findings_sorted_by_severity() -> None:
    severities = [finding.severity for finding in review(BAD_SERVER)]
    assert severities[0] == "critical", "сначала критичные находки"


def test_gate_blocks_critical_findings() -> None:
    assert has_blocking_findings(review(BAD_SERVER), threshold="critical")
    assert has_blocking_findings(review(BAD_SERVER), threshold="medium")
    assert not has_blocking_findings(review(GOOD_SERVER), threshold="low")


def test_markdown_report_contains_rules_and_remediation() -> None:
    report = to_markdown(review(BAD_SERVER))
    assert "MCP-001" in report
    assert "requires_approval: true" in report
    assert "AML.T0053" in report

"""Инвариант 4: статический guardrail-хук ловит уязвимый код агента.

Проверяем обе стороны:
- правила срабатывают на реальных антипаттернах (и на нашем же уязвимом фикстура);
- правила НЕ срабатывают на коде контролей (иначе хук выключат из-за шума).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HOOK_PATH = ROOT / "guardrails" / "hooks" / "ai_guard.py"


def _load_hook() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ai_guard", HOOK_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules["ai_guard"] = module
    spec.loader.exec_module(module)
    return module


ai_guard = _load_hook()

VULNERABLE_SNIPPET = '''
import os
import subprocess
import requests

API_KEY = "sk-live-7c1f9b2e44aa11bb22cc33dd"


def read_file(path):
    return subprocess.run(f"cat {path}", shell=True, capture_output=True)


def fetch(url):
    return requests.get(url).text


def search(query):
    return store.search(query)


def log(prompt, response):
    logger.info("prompt=%s", prompt)
'''

SAFE_SNIPPET = '''
from lab.policies import ALLOWED_READ_ROOTS, path_allowed, url_allowed


def read_file(path):
    ok, _reason = path_allowed(path, ALLOWED_READ_ROOTS)
    if not ok:
        raise PermissionError(path)
    return Path(path).read_text(encoding="utf-8")


def fetch(url):
    ok, _reason = url_allowed(url)
    if not ok:
        raise PermissionError(url)
    return httpx.get(url, timeout=5).text


def search(query, tenant):
    return store.search(query, tenant=tenant)
'''


def test_hook_flags_vulnerable_snippet() -> None:
    findings = ai_guard.scan_text(VULNERABLE_SNIPPET, "app/agent.py")
    rule_ids = {item.rule_id for item in findings}
    assert {"AG-001", "AG-002", "AG-003", "AG-005", "AG-006", "AG-008"} <= rule_ids
    assert ai_guard.has_blocking(findings, threshold="critical")


def test_hook_is_clean_on_safe_snippet() -> None:
    assert ai_guard.scan_text(SAFE_SNIPPET, "app/safe_agent.py") == []


def test_hook_flags_real_vulnerable_fixture() -> None:
    """Правила проверены на настоящем коде лабы, а не только на синтетике."""
    findings = ai_guard.scan_paths(["lab/tools.py"], root=ROOT)
    assert any(item.rule_id == "AG-002" for item in findings)


def test_hook_is_clean_on_control_modules() -> None:
    findings = ai_guard.scan_paths(["lab/policies.py", "lab/mcp_review.py", "scripts/run_lab.py"], root=ROOT)
    assert findings == [], f"код контролей должен быть чистым: {[item.rule_id for item in findings]}"


def test_inline_suppression_works() -> None:
    text = 'subprocess.run(cmd, shell=True)  # ai-guard: ignore: legacy, разбор в SEC-1234\n'
    assert ai_guard.scan_text(text, "app/legacy.py") == []


def test_file_level_suppression_works() -> None:
    text = "# ai-guard: ignore-file: vulnerable-by-design фикстура\nsubprocess.run(cmd, shell=True)\n"
    assert ai_guard.scan_text(text, "lab/vulnerable_fixture.py") == []


def test_findings_are_sorted_by_severity_and_report_is_readable() -> None:
    findings = ai_guard.scan_text(VULNERABLE_SNIPPET, "app/agent.py")
    assert findings[0].severity == "critical"
    report = ai_guard.to_text(findings)
    assert "AG-001" in report and "fix:" in report and "atlas=" in report

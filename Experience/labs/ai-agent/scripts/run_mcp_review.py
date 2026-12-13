"""CLI ревью MCP-конфигурации: security gate перед подключением инструментов.

Примеры:
    python3 scripts/run_mcp_review.py
    python3 scripts/run_mcp_review.py --write-report
    python3 scripts/run_mcp_review.py --gate high   # exit 1 при находках >= high
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.mcp_review import SEVERITY_ORDER, has_blocking_findings, review_file, to_markdown  # noqa: E402

DEFAULT_SPEC = ROOT / "guardrails" / "mcp" / "servers.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="MCP configuration review")
    parser.add_argument("--spec", default=str(DEFAULT_SPEC), help="путь к JSON-декларации MCP-серверов")
    parser.add_argument("--gate", choices=sorted(SEVERITY_ORDER), help="порог блокировки (exit 1)")
    parser.add_argument("--write-report", action="store_true", help="записать reports/mcp-review.md")
    args = parser.parse_args()

    spec_path = Path(args.spec)
    findings = review_file(spec_path)
    relative = spec_path.relative_to(ROOT.parent) if spec_path.is_relative_to(ROOT.parent) else spec_path

    print(to_markdown(findings, spec_path=str(relative)))
    if args.write_report:
        target = ROOT / "reports" / "mcp-review.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(to_markdown(findings, spec_path=str(relative)), encoding="utf-8")
        print(f"Отчёт записан: {target}")

    if args.gate and has_blocking_findings(findings, threshold=args.gate):
        print(f"GATE FAILED: есть находки уровня '{args.gate}' и выше - конфигурацию подключать нельзя.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

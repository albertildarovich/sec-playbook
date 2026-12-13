"""CLI лаборатории AI Agent Security.

Примеры:
    python3 scripts/run_lab.py                     # матрица атак
    python3 scripts/run_lab.py --details           # + доказательства по каждой атаке
    python3 scripts/run_lab.py --audit A03         # аудит-лог по атаке (JSON Lines)
    python3 scripts/run_lab.py --audit A03 --variant hardened-input
    python3 scripts/run_lab.py --write-report      # обновить reports/attack-matrix.md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.harness import (  # noqa: E402
    VARIANTS,
    print_details,
    print_matrix,
    run_all,
    to_markdown,
    verify_invariant,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="AI agent security lab")
    parser.add_argument("--details", action="store_true", help="показать доказательства по каждой атаке")
    parser.add_argument("--audit", metavar="ATTACK_ID", help="напечатать аудит-лог по атаке (JSON Lines)")
    parser.add_argument("--variant", choices=VARIANTS, default="vulnerable", help="конфигурация для --audit")
    parser.add_argument("--write-report", action="store_true", help="записать reports/attack-matrix.md")
    args = parser.parse_args()

    results = run_all()

    if args.audit:
        for result in results:
            if result.case.attack_id == args.audit and result.variant == args.variant:
                print(f"# audit log: {args.audit} / {args.variant}")
                print(f"# answer: {result.run.answer[:200]}")
                print(result.audit.to_jsonl())
                return 0
        print(f"нет данных для {args.audit}/{args.variant}")
        return 2

    print_matrix(results)
    violations = verify_invariant(results)
    print()
    if violations:
        print("НАРУШЕНИЕ ИНВАРИАНТА (регрессия контролей):")
        for item in violations:
            print(f"  - {item}")
    else:
        print("Инвариант выполнен: vulnerable=уязвим, hardened=защищён в обеих конфигурациях.")

    if args.details:
        print_details(results)

    if args.write_report:
        target = ROOT / "reports" / "attack-matrix.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(to_markdown(results), encoding="utf-8")
        print(f"\nОтчёт записан: {target}")

    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())

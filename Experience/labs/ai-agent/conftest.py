"""pytest-конфигурация: корень лаборатории должен быть в sys.path.

Это нужно, чтобы работал запуск `pytest` из любого каталога: тесты импортируют
пакет `lab` и модули `guardrails`.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Mini AppSec / ASOC Lab — итоговый отчёт

Дата: 2026-12-15.

## Резюме

Построен сквозной процесс управления результатами AppSec-сканирования для OWASP Juice Shop: SAST, DAST, SCA, Container Security и Secret Detection импортированы в DefectDojo, проверены reimport/deduplication, выполнены ручной triage и False Positive workflow, исправлена SQL injection, проведены полный повторный scan и закрытие finding.

Ключевой remediation-результат: Semgrep finding 32 (High SQL injection) переведён в `active=false`, `is_mitigated=true`; exploit после патча получает HTTP 401, а валидная аутентификация возвращает HTTP 200.

## Scope и компоненты

| Компонент | Версия | Назначение |
|-----------|--------|------------|
| DefectDojo | 3.6.100 | Findings, triage, SLA, reimport и lifecycle |
| OWASP Juice Shop | v20.5.0 | Локальное намеренно уязвимое приложение |
| Semgrep | 1.189.0 | SAST |
| OWASP ZAP | 2.17.1 | DAST baseline |
| Trivy | 0.77.0 | Filesystem SCA и Container Security |
| Gitleaks | 8.30.1 | Secret Detection |

Модель DefectDojo:

```text
Training
└── OWASP Juice Shop
    └── Mini AppSec ASOC
        ├── Semgrep
        ├── OWASP ZAP
        ├── Trivy Filesystem
        ├── Trivy Image
        └── Gitleaks
```

Оба HTTP service доступны только через loopback. После remediation Juice Shop работает на `mini-appsec-asoc/juice-shop:v20.5.0-fixed` и имеет Docker status `healthy`.

## Baseline-результаты

| Test | Raw results | Finding records после первого import | Назначение |
|------|------------:|-------------------------------------:|------------|
| Semgrep | 43 | 43 | Исходный код |
| OWASP ZAP | 7 alert groups | 7 | Работающее приложение |
| Trivy Filesystem | 133 | 133 | Зависимости исходников |
| Trivy Image | 178 | 178 | Пакеты контейнерного image |
| Gitleaks | 75 | 74 | Секреты в Git history |
| **Всего** | — | **435** | |

Разница Gitleaks raw/imported (75 и 74) отражает обработку результатов parser/deduplication DefectDojo. Суммы по Tests описывают finding records и не являются числом уникальных root causes: filesystem и image scans могут пересекаться.

## Reimport, дедупликация и triage

Повторный baseline import дал **0 created**, **434 untouched**, **1 closed**, **0 reactivated**. Дубликаты не создавались, а исходный ZAP False Positive сохранил своё состояние.

Вручную проверены четыре разных типа находок:

| ID | Finding | Вердикт | Состояние после всего прогона |
|---:|---------|---------|-------------------------------|
| 32 | Sequelize SQL injection | TP, High | Closed/mitigated после исправления |
| 44 | CSP Header Not Set | TP, Medium | Active, verified |
| 50 | Storable but Non-Cacheable Content | FP, Info | Inactive, false positive |
| 375 | Hard-coded RS256 private key | TP, High | Active, verified |

Доказательства и Notes: [`triage.md`](./triage.md).

## After-fix результаты

| Test | Active | Исторические records | Created | Untouched | Closed |
|------|-------:|---------------------:|--------:|----------:|-------:|
| Semgrep | 42 | 43 | 0 | 42 | 1 |
| OWASP ZAP | 8 | 9 | 2 | 6 | 0 |
| Trivy Filesystem | 133 | 133 | 0 | 133 | 0 |
| Trivy Image | 177 | 178 | 0 | 177 | 0 |
| Gitleaks | 74 | 74 | 0 | 74 | 0 |
| **Всего** | **434** | **437** | **2** | **432** | **1** |

Два созданных ZAP findings — informational результаты plugin `10049` (ID 436 и 437). Они требуют отдельного triage; исходный FP finding 50 сохранён.

### Активные findings по severity

| Severity | После baseline triage/reimport | После исправления и after-fix import | Изменение |
|----------|-------------------------------:|-------------------------------------:|----------:|
| Critical | 20 | 20 | 0 |
| High | 198 | 197 | -1 |
| Medium | 174 | 174 | 0 |
| Low | 38 | 38 | 0 |
| Info | 3 | 5 | +2 |
| **Всего** | **433** | **434** | **+1** |

Рост общего active count на единицу объясняется двумя новыми informational ZAP findings при одновременном закрытии одной High SQL injection. Поэтому количество findings само по себе не является метрикой улучшения без учёта severity и состава scan results.

В DefectDojo также есть три записи с `is_mitigated=true`: исправленная SQL injection, FP finding 50 и автоматически закрытый при baseline reimport Trivy finding 266. Только SQL injection в рамках лаборатории получила полный цикл ручного before/after verification.

## Приоритизация и SLA

Учебная политика:

| Severity | SLA | Действие |
|----------|----:|----------|
| Critical | 7 дней | Немедленный triage и приоритетное исправление |
| High | 30 дней | Запланировать исправление в ближайшем цикле |
| Medium | 90 дней | Исправление по приоритету риска |
| Low | 180 дней | Backlog и системное устранение причины |

Сканерский severity требует контекстной проверки exposure, exploitability, затронутых данных и compensating controls.

### Рекомендуемый порядок дальнейшей работы

1. **Critical/High dependency findings:** проверить reachable/vulnerable code, доступность fixed versions и пересечения между Trivy FS/Image; назначить владельцев и сроки.
2. **Finding 375:** для реального приложения вынести signing key в secret manager, выполнить ротацию и отозвать прежний ключ.
3. **Finding 44:** определить и протестировать подходящую CSP в report-only режиме, затем включить enforcement.
4. **Findings 436/437:** проверить содержимое и cache requirements новых ZAP instances; после доказательства принять TP/FP решение.
5. **Остальные Medium/Low:** сгруппировать по root cause и компоненту, чтобы измерять remediation по исправленным причинам, а не по числу records.

## Ограничения результатов

- ZAP baseline является начальным DAST-проверочным проходом и не заменяет аутентифицированное ручное тестирование всего приложения.
- Trivy FS и Trivy Image представляют разные views одного продукта и могут дублировать dependency risk.
- `closed` по reimport означает отсутствие finding в новом полном отчёте; для выбранной SQL injection дополнительно выполнены HTTP regression checks.
- Raw-отчёты и API responses находятся локально в ignored-каталоге `reports/`; секреты и credentials не входят в Git.

## Воспроизведение

```bash
./scripts/bootstrap.sh
./scripts/scan.sh baseline
./scripts/import.sh baseline
./scripts/apply-fix.sh
./scripts/scan.sh after-fix
./scripts/import.sh after-fix
```

Подробности исправления: [`remediation.md`](./remediation.md). Автоматизация находится в `scripts/`, pinned-версии — в `scripts/versions.sh`.

## Заключение

Все девять пунктов учебного плана выполнены: развёртывание, пять scanner workflows, import, объектная модель DefectDojo, deduplication/FP, ручной triage, remediation с повторным сканированием и итоговая отчётность. Лаборатория демонстрирует как техническое исправление, так и необходимость непрерывного triage новых результатов.

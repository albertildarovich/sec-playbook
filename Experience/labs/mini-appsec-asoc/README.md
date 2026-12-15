# Mini AppSec / ASOC Lab: DefectDojo + OWASP Juice Shop

> **Цель:** построить сквозной процесс управления уязвимостями — от запуска сканеров до triage, исправления, повторного импорта и отчётности в OWASP DefectDojo.

## Статус

[DONE] Полный практический прогон выполнен 2026-12-15: baseline, deduplication, triage, remediation, after-fix reimport и итоговая отчётность.

- Пять scanner Tests, 435 baseline finding records.
- Четыре ручных triage-кейса, включая сохранённый False Positive.
- SQL injection finding 32 исправлен и закрыт после повторного Semgrep import.
- После after-fix import: 434 active findings из 437 исторических records; новые ZAP findings вынесены в дальнейший triage.
- Проверенные выводы: [`triage.md`](./triage.md), [`remediation.md`](./remediation.md), [`report.md`](./report.md).

## Что отрабатывается

- Развёртывание DefectDojo Open Source через Docker Compose.
- SAST, DAST, SCA, Container Security и Secret Detection для одного продукта.
- Модель `Product Type → Product → Engagement → Test`.
- Импорт и повторный импорт через DefectDojo API v2.
- Reimport matching, дедупликация и сохранение статуса False Positive.
- Ручная проверка находок и риск-ориентированная приоритизация.
- Исправление уязвимости, повторное сканирование и закрытие finding.
- SLA, метрики и итоговый отчёт для разработчиков и руководства.

## Архитектура

```text
                         ┌──────────────────────────────┐
                         │ DefectDojo 3.6.100           │
                         │ http://127.0.0.1:8080        │
                         │                              │
                         │ Training                     │
                         │ └── OWASP Juice Shop         │
                         │     └── Mini AppSec ASOC     │
                         └──────────────▲───────────────┘
                                        │ API v2 reimport
               ┌────────────────────────┼────────────────────────┐
               │                        │                        │
        Semgrep / ZAP             Trivy fs / image           Gitleaks
          SAST / DAST               SCA / Container           Secrets
               │                        │                        │
               └────────────────────────┼────────────────────────┘
                                        │
                         ┌──────────────┴───────────────┐
                         │ OWASP Juice Shop v20.5.0     │
                         │ http://127.0.0.1:3000        │
                         └──────────────────────────────┘
```

Один scanner закреплён за одним Test. Это позволяет повторно загружать результаты в тот же Test и отслеживать историю изменений, вместо создания новых Tests при каждом запуске.

## Версии

| Компонент | Версия | Назначение |
|-----------|--------|------------|
| DefectDojo | 3.6.100 | Централизация находок, triage, SLA и отчётность |
| OWASP Juice Shop | v20.5.0 | Намеренно уязвимое приложение |
| Semgrep | 1.189.0 | SAST |
| OWASP ZAP | 2.17.1 | DAST |
| Trivy | 0.77.0 | SCA и сканирование контейнерного образа |
| Gitleaks | 8.30.1 | Поиск секретов в Git-репозитории |

Версии находятся в [`scripts/versions.sh`](./scripts/versions.sh). Исходники DefectDojo и Juice Shop загружаются по соответствующим Git-тегам.

## Требования

- Linux.
- Docker и Docker Compose v2.
- Git, curl и Python 3.
- Рекомендуется минимум 4 CPU, 8 GB RAM и 8 GB свободного места.
- Доступ в интернет для загрузки исходников, образов, правил Semgrep и базы Trivy.

DefectDojo и Juice Shop публикуются только на `127.0.0.1`. Сканировать следует исключительно этот локальный учебный стенд.

## Структура

```text
mini-appsec-asoc/
├── README.md
├── compose.yaml                       # Juice Shop
├── defectdojo-compose.override.yaml   # loopback-only DefectDojo
├── scripts/
│   ├── versions.sh
│   ├── bootstrap.sh
│   ├── scan.sh
│   ├── import.sh
│   └── apply-fix.sh
├── fixes/                             # минимальный патч выбранной уязвимости
├── triage.md                          # TP/FP, приоритеты и дедупликация
├── remediation.md                     # исправление и повторный импорт
├── report.md                          # итоговый отчёт и метрики
├── .runtime/                          # локальные checkouts, cache и credentials
└── reports/                           # сгенерированные отчёты сканеров
```

`.runtime/` и `reports/` исключены из Git. В репозиторий входят воспроизводимая автоматизация и проверенные выводы; raw-отчёты и учётные данные остаются локально.

## 1. Запуск стенда

```bash
cd Experience/labs/mini-appsec-asoc
./scripts/bootstrap.sh
```

Скрипт:

1. Проверяет зависимости.
2. Клонирует pinned-версии DefectDojo и Juice Shop в `.runtime/`.
3. Создаёт случайные ключи DefectDojo в `.runtime/defectdojo.env`.
4. Запускает официальный DefectDojo Docker Compose и локальный Juice Shop.
5. Ждёт готовности HTTP endpoints.
6. Создаёт локальный admin password и API token с правами файла `0600`.

После запуска:

- DefectDojo: <http://127.0.0.1:8080>
- Juice Shop: <http://127.0.0.1:3000>
- Логин, пароль и API token: `.runtime/credentials.env`.

Не передавайте этот файл и не добавляйте его в Git.

Проверка контейнеров:

```bash
docker compose -f compose.yaml ps
docker ps --filter name=mini-appsec-asoc-dojo
```

## 2. Baseline-сканирование

```bash
./scripts/scan.sh baseline
```

Создаются пять входных отчётов и дополнительный ZAP JSON для локального анализа:

| Файл в `reports/baseline/` | Scan Type в DefectDojo | Test |
|----------------------------|------------------------|------|
| `semgrep.json` | `Semgrep JSON Report` | `Semgrep` |
| `zap.xml` | `ZAP Scan` | `OWASP ZAP` |
| `trivy-fs.json` | `Trivy Scan` | `Trivy Filesystem` |
| `trivy-image.json` | `Trivy Scan` | `Trivy Image` |
| `gitleaks.json` | `Gitleaks Scan` | `Gitleaks` |

ZAP baseline возвращает коды `1` или `2` при обнаружении WARN/FAIL; скрипт принимает эти коды, но прерывается при инфраструктурной ошибке. Для всех отчётов выполняется проверка непустого файла и корректности JSON. ZAP XML используется для импорта, поскольку этого формата ожидает parser DefectDojo.

Повторный прогон в другую директорию:

```bash
./scripts/scan.sh after-fix
```

Имя запуска может содержать строчные латинские буквы, цифры и дефисы. Если отчёт уже существует и не пуст, соответствующий этап пропускается; для повторного сканирования используйте новое имя запуска.

## 3. Импорт в DefectDojo

```bash
./scripts/import.sh baseline
```

Скрипт использует:

```text
POST /api/v2/reimport-scan/
Authorization: Token <DD_API_KEY>
```

Параметры импорта:

- `auto_create_context=true` — создаёт Product Type, Product и Engagement при первом запуске.
- `test_title=<scanner>` — сохраняет постоянный Test для каждого сканера.
- `deduplication_on_engagement=true` — включает deduplication внутри Engagement.
- `deduplication_execution_mode=sync` — завершает deduplication до ответа API, делая проверку counts воспроизводимой.
- `close_old_findings=true` — закрывает отсутствующие в полном повторном отчёте findings.
- `branch_tag`, `commit_hash`, `build_id` — связывают результаты с ревизией и запуском.

Ожидаемый HTTP-ответ — `201`. Ответы API сохраняются рядом с соответствующими raw-отчётами. API token не выводится в журнал.

### Те же операции через UI

1. Открыть **Products → Add Product** и создать `OWASP Juice Shop` в Product Type `Training`. При API-импорте эти объекты уже будут созданы.
2. Открыть Product и создать Engagement `Mini AppSec ASOC`.
3. В Engagement выбрать **Import Scan Results**.
4. Указать Scan Type, загрузить файл и задать название Test из таблицы выше.
5. Для следующего результата открыть существующий Test → **Re-Import Findings**.
6. Проверить **Import History**: `created`, `untouched`, `closed`, `reactivated`.

## 4. Дедупликация и triage

Повторный импорт неизменного полного отчёта:

```bash
./scripts/import.sh baseline
```

Ожидаемый результат: совпавшие findings получают статус `untouched`, а общее число активных находок не растёт.

Важно различать три механизма:

- **Reimport matching** сопоставляет новый результат с findings текущего Test.
- **Same-tool deduplication** объединяет дубликаты одного инструмента по настроенному hashcode/алгоритму.
- **Cross-tool deduplication** работает между разными инструментами и не заменяет ручную проверку эквивалентности.

Для triage:

1. Открыть finding и проверить file/line, request/response или package/CVE.
2. Воспроизвести проблему на локальном Juice Shop либо доказать неэксплуатируемость.
3. Указать CWE, затронутый asset и обоснование вердикта.
4. Для FP выбрать **False Positive** и добавить Note с доказательством.
5. Для TP назначить severity с учётом exposure и exploitability, владельца и remediation.
6. После reimport убедиться, что FP сохранил решение.

Фактические кейсы: [`triage.md`](./triage.md).

## 5. Исправление и повторное сканирование

Выбранная находка исправляется в `.runtime/juice-shop`. Патч хранится в `fixes/` и применяется к pinned-ревизии:

```bash
./scripts/apply-fix.sh
```

Скрипт также создаёт небольшой производный Docker image с исправленным compiled route и перезапускает Juice Shop. Это позволяет проверить исправление через HTTP без полной пересборки frontend.

Затем выполняется targeted-проверка, полный повторный scan того же scope и reimport:

```bash
./scripts/scan.sh after-fix
./scripts/import.sh after-fix
```

`close_old_findings=true` корректен здесь, потому что после исправления повторяется тот же полный scope. Для частичного сканирования эту опцию следует отключить, иначе findings вне текущего отчёта могут быть ошибочно закрыты.

Доказательства исправления: [`remediation.md`](./remediation.md).

## 6. SLA и приоритизация

Учебная политика:

| Severity | Пример SLA | Действие |
|----------|------------|----------|
| Critical | 7 дней | Немедленный triage, приоритетное исправление |
| High | 30 дней | Запланировать исправление в ближайшем цикле |
| Medium | 90 дней | Исправление по приоритету риска |
| Low | 180 дней | Backlog и системное устранение причины |

CVSS/severity сканера — исходный сигнал. Итоговый приоритет учитывает доступность endpoint, необходимость аутентификации, наличие exploit, затронутые данные и возможность компенсирующего контроля.

Итоговые метрики и рекомендации: [`report.md`](./report.md).

## Остановка

```bash
docker compose -f compose.yaml down

docker compose \
  --project-name mini-appsec-asoc-dojo \
  --env-file .runtime/defectdojo.env \
  -f .runtime/defectdojo/docker-compose.yml \
  -f defectdojo-compose.override.yaml \
  down
```

Данные DefectDojo сохраняются в Docker volumes и будут доступны после следующего `bootstrap.sh`.

## Troubleshooting

| Проблема | Проверка |
|----------|----------|
| DefectDojo долго не отвечает | Дождаться завершения `initializer`; проверить `docker ps` и логи контейнеров |
| API возвращает `401` | Проверить `DD_API_KEY` в `.runtime/credentials.env` |
| Parser отклоняет отчёт | Сверить Scan Type с таблицей и убедиться, что ZAP импортируется из XML |
| Reimport закрывает слишком много findings | Проверить, совпадает ли scan scope; для частичного отчёта отключить `close_old_findings` |
| Finding закрывается и создаётся заново | Проверить изменение file/line и настройки Reimport Deduplication |
| Trivy не загружает БД | Проверить сеть и локальный cache `.runtime/cache/trivy` |
| ZAP недоступна цель | Убедиться, что Juice Shop healthy и Docker network `mini-appsec-asoc-lab` существует |

## Связанные материалы

- [OWASP Juice Shop Lab](../juice-shop/README.md)
- [SAST Pipeline](../sast-pipeline/README.md)
- [DAST: OWASP ZAP](../dast-zap/README.md)
- [SCA Pipeline](../sca-pipeline/README.md)
- [DefectDojo: установка Open Source](https://docs.defectdojo.com/get_started/open_source/installation/)
- [DefectDojo: Reimport](https://docs.defectdojo.com/import_data/import_intro/reimport/)
- [DefectDojo: поддерживаемые parsers](https://docs.defectdojo.com/supported_tools/)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)

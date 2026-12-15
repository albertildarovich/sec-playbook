# Remediation: SQL injection в Juice Shop login

Дата: 2026-12-15.

## Выбранная находка

- **DefectDojo ID:** 32.
- **Test:** Semgrep.
- **Rule:** `javascript.sequelize.security.audit.sequelize-injection-express.express-sequelize-injection`.
- **Severity:** High.
- **Файл:** `routes/login.ts:34`.

Уязвимый код формировал SQL через интерполяцию пользовательского email и hash пароля. Значения попадали в запрос без параметризации, что позволяло изменить логику условия `WHERE`.

## Доказательство до исправления

Проверки выполнялись против локального `http://127.0.0.1:3000/rest/user/login`:

| Проверка | Результат |
|----------|-----------|
| Email `' OR 1=1--`, произвольный пароль | HTTP 200, authentication bypass |
| Несуществующий email и неверный пароль | HTTP 401 |

Authentication token в отчёты и файлы evidence не сохранялся.

## Исправление

Патч: [`fixes/fix-selected-finding.patch`](./fixes/fix-selected-finding.patch).

```diff
- models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
+ models.sequelize.query(`SELECT * FROM Users WHERE email = $1 AND password = $2 AND deletedAt IS NULL`,
+   { bind: [ req.body.email || '', security.hash(req.body.password || '') ], model: UserModel, plain: true })
```

Параметры `$1` и `$2` передаются через `bind`, поэтому пользовательский ввод остаётся данными и не изменяет структуру SQL.

Применение:

```bash
./scripts/apply-fix.sh
```

Скрипт:

1. Применяет patch к pinned-исходникам `.runtime/juice-shop`.
2. Изменяет соответствующий compiled route.
3. Создаёт image `mini-appsec-asoc/juice-shop:v20.5.0-fixed` на основе pinned Juice Shop image.
4. Перезапускает локальный контейнер и ждёт HTTP readiness.

## Targeted-проверка после исправления

| Проверка | Ожидание | Фактический результат |
|----------|----------|-----------------------|
| Email `' OR 1=1--`, произвольный пароль | HTTP 401 | HTTP 401 |
| Несуществующий email и неверный пароль | HTTP 401 | HTTP 401 |
| `admin@juice-sh.op` с валидным учебным паролем | HTTP 200 | HTTP 200 |
| Docker healthcheck | Healthy | Healthy |

Таким образом, exploit устранён, а обычная аутентификация продолжает работать.

## Полный повторный scan

```bash
./scripts/scan.sh after-fix
./scripts/import.sh after-fix
```

Raw-результаты:

| Scanner | Baseline | After fix | Изменение |
|---------|---------:|----------:|-----------|
| Semgrep | 43 | 42 | Выбранное SQL-injection правило больше не обнаружено |
| OWASP ZAP | 7 alert groups | 8 alert groups | Два новых informational findings после import |
| Trivy Filesystem | 133 | 133 | Без изменений |
| Trivy Image | 178 | 178 | Без изменений |
| Gitleaks | 75 raw results | 75 raw results | Без изменений |

Все после-исправительные JSON-файлы и ZAP XML успешно разобраны при проверке.

## Результат reimport

| Test | Created | Untouched | Closed | Reactivated |
|------|--------:|----------:|-------:|------------:|
| Semgrep | 0 | 42 | 1 | 0 |
| OWASP ZAP | 2 | 6 | 0 | 0 |
| Trivy Filesystem | 0 | 133 | 0 | 0 |
| Trivy Image | 0 | 177 | 0 | 0 |
| Gitleaks | 0 | 74 | 0 | 0 |

Состояние finding 32 подтверждено непосредственно в DefectDojo:

```text
active=False
verified=True
false_p=False
is_mitigated=True
```

В Notes добавлено системное событие `Mitigated by Semgrep JSON Report re-upload.`; прежняя ручная Note с доказательством TP сохранена.

## Итог

Выбранная SQL injection исправлена в исходнике и работающем контейнере, проверена вручную, удалена из результатов полного Semgrep scan и закрыта в DefectDojo без создания replacement finding. Остальные активные результаты остаются в процессе triage/remediation и перечислены в [`report.md`](./report.md).

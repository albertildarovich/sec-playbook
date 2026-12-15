# Triage, дедупликация и False Positives

Дата практического прогона: 2026-12-15.

## Объект и методика

Проверялся продукт `OWASP Juice Shop` в Engagement `Mini AppSec ASOC`. Результаты пяти Tests импортировались через DefectDojo API v2 с включёнными `deduplication_on_engagement=true` и синхронной дедупликацией.

Для каждой ручной проверки фиксировались:

- источник finding и затронутый asset;
- воспроизводимое доказательство;
- вердикт TP/FP и обоснование;
- severity, срок SLA и последующее состояние после reimport.

Значения секретов и authentication tokens в доказательства не включались.

## Проверка reimport и дедупликации

Полный baseline-отчёт каждого сканера был повторно загружен в тот же Test после первоначального triage.

| Test | Created | Untouched | Closed | Reactivated | Итог |
|------|--------:|----------:|-------:|------------:|------|
| Semgrep | 0 | 43 | 0 | 0 | Finding-дубликаты не созданы |
| OWASP ZAP | 0 | 7 | 0 | 0 | FP finding 50 сохранён |
| Trivy Filesystem | 0 | 133 | 0 | 0 | Finding-дубликаты не созданы |
| Trivy Image | 0 | 177 | 1 | 0 | Finding 266 закрыт как отсутствующий в полном отчёте |
| Gitleaks | 0 | 74 | 0 | 0 | Finding-дубликаты не созданы |
| **Всего** | **0** | **434** | **1** | **0** | **435 исторических records** |

`close_old_findings=true` использовался только при повторении полного scan scope. Finding 266 (`CVE-2026-144291`, Glob 7.2.3) был автоматически закрыт DefectDojo при baseline reimport; это наблюдение за жизненным циклом finding, а не вручную доказанное исправление пакета.

## Ручные кейсы

### Finding 32 — SQL injection в login

- **Источник:** Semgrep, High.
- **Локация:** `routes/login.ts:34`.
- **Вердикт:** True Positive.
- **Доказательство:** перед исправлением запрос с email `' OR 1=1--` и произвольным паролем вернул HTTP 200 и выполнил вход как `admin@juice-sh.op`. Обычный несуществующий аккаунт получил HTTP 401.
- **Причина:** email и hash пароля интерполировались непосредственно в SQL-запрос Sequelize.
- **Приоритет:** High, учебный SLA 30 дней; фактическая дата SLA — 2027-01-14.
- **Итог:** исправлен параметризованным запросом; после after-fix reimport `active=false`, `verified=true`, `is_mitigated=true`.

Подробности: [`remediation.md`](./remediation.md).

### Finding 44 — Content Security Policy Header Not Set

- **Источник:** OWASP ZAP, Medium.
- **Вердикт:** True Positive.
- **Доказательство:** локальный HTTP request к `/` вернул 200 с `Cache-Control: public, max-age=0`, но без заголовка `Content-Security-Policy`.
- **Риск:** отсутствует дополнительный browser-side контроль ограничения источников scripts/styles и смягчения некоторых XSS-сценариев.
- **Приоритет:** Medium, учебный SLA 90 дней; фактическая дата SLA — 2027-03-15.
- **Итог:** active, verified; remediation передан в backlog.

### Finding 50 — Storable but Non-Cacheable Content

- **Источник:** OWASP ZAP, Info.
- **Вердикт:** False Positive для проверенного контекста.
- **Доказательство:** просмотрены `/`, favicon, rolldown runtime JavaScript и `sitemap.xml`. Это публичные ответы без session-specific или пользовательских данных; эвристика cacheability не выявила confidentiality impact.
- **Действие:** установлен `False Positive`, finding стал inactive и получил Note с обоснованием.
- **После reimport:** исходный finding 50 сохранил `false_p=true` и `is_mitigated=true`.

### Finding 375 — Hard-coded private signing key

- **Источник:** Gitleaks, High.
- **Локация:** `lib/insecurity.ts:21`.
- **Вердикт:** True Positive.
- **Доказательство:** анализ вызовов показал, что ключ используется функцией `authorize()` для подписи каждого RS256 JWT; это функциональный signing key, а не неиспользуемый test fixture.
- **Приоритет:** High, учебный SLA 30 дней; фактическая дата SLA — 2027-01-14.
- **Итог:** active, verified. Для реального приложения требуются перенос ключа в secret manager, ротация и отзыв скомпрометированного материала.

## Наблюдение после after-fix import

Свежий ZAP scan создал два новых informational findings для plugin `10049`:

| ID | Название | Состояние | Следующее действие |
|---:|----------|-----------|--------------------|
| 436 | Storable but Non-Cacheable Content | Active | Проверить изменившийся набор instances и применить FP-решение только после анализа содержимого |
| 437 | Storable and Cacheable Content | Active | Проверить публичность ответа и требования к cache policy |

Появление finding 436 с тем же названием, что у FP finding 50, показывает практическое ограничение hash-based matching: изменение результата может привести к новому ID, поэтому прежний FP не следует автоматически переносить на новый объект без проверки.

## Итоговые правила triage

1. Reimport matching проверять внутри одного постоянного Test для сканера.
2. Сканерский severity использовать как исходный сигнал, затем учитывать exposure, exploitability и данные.
3. FP закрывать только с Note, содержащей воспроизводимое обоснование.
4. После каждого reimport проверять `created`, `untouched`, `closed`, `reactivated` и сохранность triage-решений.
5. Автоматически закрытый finding считать доказанным исправлением только после ручной или targeted-проверки.

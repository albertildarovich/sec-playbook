# Content Security Policy — интерактивная лаборатория

Наглядная песочница по CSP: собираете политику → применяете к уязвимому
приложению → запускаете XSS/эксфильтрацию/clickjacking → в реальном времени
видите, что браузер заблокировал (live-монитор нарушений через `report-uri`)
и что прошло (данные на «сервере атакующего»).

## Запуск

```bash
cd Experience/labs/CSP
node server.js
# открыть http://localhost:3100
```

Требуется только Node.js (≥ 18), внешних зависимостей нет. Порты не
пересекаются с OAuth-лабой (3000/4000/5001) — обе можно держать запущенными.

## Архитектура

| Сервис | Порт | Роль |
|--------|------|------|
| Dashboard | 3100 | Policy builder, консоль атак, монитор нарушений, «сервер атакующего» (`/attacker/collect`, `/attacker/evil.js`, `/attacker/frame.html`) |
| Target App | 4100 | Уязвимая гостевая книга: stored XSS (сообщения), reflected XSS (`?q=`), cookie без HttpOnly, легитимный inline-скрипт с nonce, калькулятор на `eval()` |

Браузер сам исполняет политику: при нарушении шлёт отчёт на
`POST :3100/api/csp-report` (директива `report-uri`), дашборд показывает его
вживую с объяснением на русском.

## Профили политик

| Профиль | Заголовок | Что показывает |
|---------|-----------|----------------|
| none | — | Все атаки выполняются: базовая линия «без защиты» |
| weak | `default-src * 'unsafe-inline' 'unsafe-eval'` | Типичная бесполезная конфигурация «лишь бы работало» |
| basic | `default-src 'self'` | Скрипты и картинки режутся, **но** `form-action`, `base-uri`, `frame-ancestors` НЕ наследуются от `default-src` — фишинг-форма, подмена `<base>` и clickjacking остаются открытыми |
| strict | `default-src 'none'` + явные директивы + `script-src 'self' 'nonce-…'` | Эталон: легитимный inline-скрипт работает по nonce, всё инъецированное блокируется |
| custom | собирается в builder | Эксперименты: например, добавьте origin атакующего в `script-src` и посмотрите, как whitelist всё ломает |

Любой профиль можно переключить в **Report-Only**
(`Content-Security-Policy-Report-Only`) — браузер не блокирует, но шлёт
отчёты: режим пилотного внедрения CSP.

## Сценарии (карточки атак в дашборде)

| # | Атака | Какая директива защищает | Маппинг |
|---|-------|--------------------------|---------|
| 1 | Inline `<script>` — кража cookie | `script-src` (без `unsafe-inline`) | CWE-79, OWASP A03 |
| 2 | Обработчик `onerror=` | `script-src-attr` | CWE-79 |
| 3 | Внешний скрипт с origin атакующего | `script-src` (whitelist) | CWE-829, supply chain |
| 4 | Эксфильтрация через `<img>` | `img-src` | data exfiltration |
| 5 | Эксфильтрация через `fetch` | `connect-src` | CWE-200 |
| 6 | `eval()` | `script-src` без `unsafe-eval` | CWE-95 |
| 7 | Подмена `<base href>` | `base-uri 'none'` | CWE-79 |
| 8 | Фишинговая форма | `form-action` | CWE-79 |
| 9 | Clickjacking через iframe | `frame-ancestors` | CWE-1021 |

## Ключевые выводы (для собеседования)

- CSP — защита **в браузере**, сервер лишь передаёт заголовок; блокирует
  именно браузер и сам присылает отчёты (`report-uri`; новый механизм —
  `report-to` + заголовок `Reporting-Endpoints`).
- `form-action`, `base-uri`, `frame-ancestors`, `object-src` **не
  наследуются** от `default-src` — их задают явно.
- `'unsafe-inline'` в `script-src` обнуляет защиту от XSS; выход — nonce или
  hash (`'nonce-…'`, `'sha256-…'`), тогда инъецированные inline-скрипты не
  имеют валидного nonce.
- `connect-src` — барьер эксфильтрации: без него XSS вывозит данные даже при
  заблокированных картинках.
- Nonce генерируется **на каждый ответ** из CSPRNG; предсказуемый/статичный
  nonce не работает.
- Report-Only — обязательный этап внедрения: сначала собираете отчёты, потом
  включаете enforce.
- Ограничения CSP: не спасает от DOM-XSS через разрешённые скрипты, от утечек
  через навигацию (`<a href>`), prefetch/DNS; JSONP-endpoint в whitelist =
  обход.

## Структура

```
CSP/
├── server.js        # оба сервиса, zero-dependency
├── public/
│   ├── index.html   # дашборд (включая раздел «0 · Теория»: директивы, fallback, типичные ошибки)
│   ├── app.js       # builder, атаки, live-монитор (SSE)
│   └── style.css
└── README.md
```

## Связанные материалы

- CSP Level 3 (W3C), MDN: Content-Security-Policy
- `Knowledge/fundamentals/` — основы веб-безопасности
- OWASP A03 Injection, CWE-79/95/200/829/1021

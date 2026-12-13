# OAuth 2.0 / OIDC / JWT — интерактивная лаборатория

Наглядная песочница для подготовки к собеседованию AppSec/Pentest: визуализация
Authorization Code flow + PKCE, разбор JWT, OpenID Connect и восемь атак,
которые можно запустить кнопкой и сравнить поведение в secure/vulnerable режимах.

## Запуск

```bash
cd Experience/labs/OAuth2.0
node server.js
# открыть http://localhost:3000
```

Требуется только Node.js (≥ 18). Внешних зависимостей нет — `npm install` не нужен.

## Архитектура

Один процесс поднимает три сервиса (раздельные порты = реальные редиректы,
cookie и CORS, как в жизни):

| Сервис | Порт | Роль |
|--------|------|------|
| Dashboard | 3000 | Панель: sequence-диаграмма в реальном времени, JWT Inspector, панель атак, «сервер атакующего» (`/attacker/*`) |
| Authorization Server | 4000 | `/authorize`, `/token`, `/userinfo`, `/api/profile` (Resource API), `/.well-known/jwks.json`, `/.well-known/openid-configuration` |
| Client App | 5001 | Кнопка «Войти через OAuth 2.0», `/login`, `/callback`, профиль пользователя |

Демо-пользователи: `alice/alice123` (жертва), `bob/bob123` (атакующий).
Клиенты: `demo-client` (redirect на Client App), `evil-client` (redirect на «сервер атакующего»).

Все события (каждый HTTP-шаг потока) стримятся в дашборд по SSE и рисуются
стрелками на sequence-диаграмме; клик по событию показывает детали запроса/ответа.

## Что потрогать руками

1. **Поток**: «Открыть Client App и войти» — реальный редиректный flow в новой
   вкладке, каждый шаг подсвечивается. Или «Авто-проход как Alice» — те же шаги
   выполняет скрипт прямо на странице.
2. **JWT Inspector**: загрузите выпущенный токен, посмотрите header/payload,
   перевод `iat`/`exp` в даты, проверьте подпись на AS.
3. **Атаки**: у каждой карточки — «Подготовить среду» (включает нужный флаг),
   «Запустить атаку», результат и митигация. Затем переключите глобальный
   режим в 🛡 Secure и запустите ту же атаку — она будет заблокирована.

## Атаки и маппинг

| # | Атака | Флаг | Маппинг |
|---|-------|------|---------|
| 1 | Подделка токена `alg=none` | `algNone` | CWE-347, RFC 8725 §2.2, OWASP API2:2023 |
| 2 | RS256→HS256 confusion (публичный ключ как HMAC-секрет) | `algConfusion` | CWE-327, RFC 8725 §2.1 |
| 3 | Брутфорс слабого секрета HS256 (в браузере, WebCrypto) | `weakSecret` | CWE-798, CWE-521 |
| 4 | Пропуск валидации `exp`/`aud` (истёкший токен, чужой audience) | `skipClaims` | CWE-613, CWE-345, RFC 8725 §3.2/3.4 |
| 5 | Кража authorization code через `redirect_uri` | `openRedirect` | CWE-601, RFC 6749 §10.6, OAuth SecBCP §4.1 |
| 6 | Login CSRF (нет `state`) | `noState` | CWE-352, RFC 6749 §10.12 |
| 7 | Implicit flow: токен в URL fragment | `implicitFlow` | CWE-522, OAuth 2.1 (deprecated) |
| 8 | PKCE downgrade (обмен без `code_verifier`) | `pkceDowngrade` | RFC 7636, OAuth SecBCP §2.1.1, CWE-306 |

Ключевые митигации: белый список алгоритмов при верификации JWT (не доверять
`alg` из токена); секреты ≥ 256 бит из CSPRNG или асимметричная подпись;
обязательная проверка `exp`/`iss`/`aud`; точное сравнение `redirect_uri`;
всегда `state` + PKCE; Authorization Code + PKCE вместо implicit (OAuth 2.1).

## Структура

```
OAuth2.0/
├── server.js                  # все три сервиса, zero-dependency
├── public/
│   ├── index.html             # дашборд (включая раздел «0 · Теория»: роли, flow, state/nonce/PKCE, JWT, ID vs access token)
│   ├── app.js                 # диаграмма, JWT-инспектор, логика атак (WebCrypto)
│   ├── style.css
│   └── attacker-implicit.html # «страница атакующего», крадёт токен из location.hash
└── README.md
```

Демо-хелперы (не существуют в реальных AS, помечены в коде): авто-логин
`auto=<user>&format=json` в `/authorize` — чтобы скрипты атак проходили flow
без HTML-формы; `/demo/mint` — выпуск «утёкшего» токена с заданными claims;
`POST /api/verify` — проверка токена для инспектора.

## Связанные материалы

- `Knowledge/authentication/` — теория по аутентификации
- RFC 6749 (OAuth 2.0), RFC 6750 (Bearer), RFC 7636 (PKCE), RFC 8725 (JWT BCP),
  OpenID Connect Core 1.0, OAuth 2.0 Security BCP (draft-ietf-oauth-security-topics)

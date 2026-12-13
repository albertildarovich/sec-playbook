'use strict';
/**
 * OAuth 2.0 / OIDC / JWT — интерактивная учебная лаборатория.
 * Один процесс поднимает три сервиса:
 *   :3000 — Dashboard (визуализация потока, JWT-инспектор, панель атак)
 *   :4000 — Authorization Server (+ Resource API)
 *   :5001 — Client App
 *
 * Запуск: node server.js  →  открыть http://localhost:3000
 * Внешних зависимостей нет — только стандартная библиотека Node.js.
 */
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ORIGIN = {
  dashboard: 'http://localhost:3000',
  as: 'http://localhost:4000',
  client: 'http://localhost:5001',
};

// ---------------------------------------------------------------------------
// Конфигурация уязвимостей. Каждый флаг включает конкретную слабость.
// Всё выключается/включается из дашборда в рантайме.
// ---------------------------------------------------------------------------
const flags = {
  algNone: false,       // AS принимает токены с alg=none
  algConfusion: false,  // AS (при RS256) принимает HS256, где секрет = публичный ключ
  weakSecret: false,    // HS256 подписывается слабым секретом "secret"
  skipClaims: false,    // AS не проверяет exp / iss / aud
  openRedirect: false,  // AS принимает любой redirect_uri
  noState: false,       // Client не использует и не проверяет state
  implicitFlow: false,  // AS разрешает response_type=token (implicit)
  pkceDowngrade: false, // AS допускает authorize/token без PKCE
};
let signingAlg = 'RS256'; // 'RS256' | 'HS256'

// ---------------------------------------------------------------------------
// Криптография
// ---------------------------------------------------------------------------
const SECRET_STRONG = crypto.randomBytes(32).toString('hex'); // меняется при каждом запуске
const SECRET_WEAK = 'secret';
const currentSecret = () => (flags.weakSecret ? SECRET_WEAK : SECRET_STRONG);

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
const jwk = publicKey.export({ format: 'jwk' });
jwk.kid = 'demo-key-1';
jwk.alg = 'RS256';
jwk.use = 'sig';

const b64u = (x) => Buffer.from(typeof x === 'string' ? x : JSON.stringify(x)).toString('base64url');
const timingEq = (a, b) => {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
};

function signToken(payload, algOverride) {
  const alg = algOverride || signingAlg;
  const header = { alg, typ: 'JWT' };
  if (alg === 'RS256') header.kid = 'demo-key-1';
  const data = b64u(header) + '.' + b64u(payload);
  let sig = '';
  if (alg === 'HS256') sig = crypto.createHmac('sha256', currentSecret()).update(data).digest('base64url');
  if (alg === 'RS256') sig = crypto.sign('sha256', Buffer.from(data), privatePem).toString('base64url');
  return data + '.' + sig;
}

// Единая точка валидации токена. Здесь же живут уязвимые ветки.
function verifyToken(token, { audience } = {}) {
  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, error: 'формат токена неверный (нужно 3 части)' };
  const [h, p, s] = parts;
  let header, payload;
  try {
    header = JSON.parse(Buffer.from(h, 'base64url').toString());
    payload = JSON.parse(Buffer.from(p, 'base64url').toString());
  } catch {
    return { ok: false, error: 'не удалось декодировать header/payload' };
  }
  const data = h + '.' + p;

  if (header.alg === 'none') {
    if (!flags.algNone) return { ok: false, header, payload, error: 'alg=none запрещён политикой сервера' };
    return checkClaims(header, payload, audience, 'ПОДПИСЬ НЕ ПРОВЕРЯЛАСЬ (alg=none принят)');
  }
  if (header.alg === 'HS256') {
    if (signingAlg === 'RS256') {
      // Классическая конфьюзия: сервер настроен на RS256, но доверяет alg из токена
      // и проверяет HMAC, беря публичный ключ как секрет.
      if (!flags.algConfusion) {
        return { ok: false, header, payload, error: 'алгоритм из токена (HS256) не совпадает с политикой сервера (RS256) — конфьюзия заблокирована' };
      }
      const expected = crypto.createHmac('sha256', publicPem).update(data).digest('base64url');
      if (!timingEq(expected, s)) return { ok: false, header, payload, error: 'HMAC-подпись не совпала' };
      return checkClaims(header, payload, audience, 'принят HS256 с публичным ключом в роли секрета (RS256→HS256 confusion)');
    }
    const expected = crypto.createHmac('sha256', currentSecret()).update(data).digest('base64url');
    if (!timingEq(expected, s)) return { ok: false, header, payload, error: 'подпись HS256 не совпала' };
    return checkClaims(header, payload, audience);
  }
  if (header.alg === 'RS256') {
    let ok = false;
    try {
      ok = crypto.verify('sha256', Buffer.from(data), publicPem, Buffer.from(s, 'base64url'));
    } catch { /* broken signature */ }
    if (!ok) return { ok: false, header, payload, error: 'подпись RS256 не совпала' };
    return checkClaims(header, payload, audience);
  }
  return { ok: false, header, payload, error: `неподдерживаемый alg: ${header.alg}` };
}

function checkClaims(header, payload, audience, warning) {
  if (flags.skipClaims) {
    return { ok: true, header, payload, warning: warning || 'проверки iss/aud/exp ОТКЛЮЧЕНЫ (skipClaims)' };
  }
  const now = Math.floor(Date.now() / 1000);
  if (payload.exp != null && payload.exp < now) {
    return { ok: false, header, payload, error: `токен истёк: exp=${payload.exp}, сейчас=${now}` };
  }
  if (payload.iss !== ORIGIN.as) {
    return { ok: false, header, payload, error: `неверный iss: ожидался ${ORIGIN.as}, получен ${payload.iss}` };
  }
  if (audience && payload.aud !== audience) {
    return { ok: false, header, payload, error: `неверный aud: ресурс ожидает "${audience}", в токене "${payload.aud}"` };
  }
  return { ok: true, header, payload, warning };
}

// ---------------------------------------------------------------------------
// Данные (in-memory)
// ---------------------------------------------------------------------------
const users = {
  alice: { password: 'alice123', sub: 'user-alice', name: 'Alice (жертва)', email: 'alice@example.com', admin: false },
  bob: { password: 'bob123', sub: 'user-bob', name: 'Bob (атакующий)', email: 'bob@example.com', admin: false },
};
const clients = {
  'demo-client': { redirectUris: [`${ORIGIN.client}/callback`] },
  'evil-client': { redirectUris: [`${ORIGIN.dashboard}/attacker/capture`] },
};
const codes = new Map();      // authorization code -> контекст
const sessions = new Map();   // sid (client app) -> сессия
const loot = [];              // перехваченное атакующим
const lastTokens = { access_token: null, id_token: null, meta: null };

// ---------------------------------------------------------------------------
// Шина событий для sequence-диаграммы (SSE)
// ---------------------------------------------------------------------------
const events = [];
const sseClients = new Set();
let eventId = 0;
function pushEvent(from, to, title, detail = '', type = 'http') {
  const ev = { id: ++eventId, ts: Date.now(), from, to, title, detail, type };
  events.push(ev);
  if (events.length > 500) events.splice(0, events.length - 500);
  const line = `data: ${JSON.stringify(ev)}\n\n`;
  for (const res of sseClients) {
    try { res.write(line); } catch { sseClients.delete(res); }
  }
  return ev;
}

// ---------------------------------------------------------------------------
// HTTP-хелперы
// ---------------------------------------------------------------------------
function send(res, status, body, contentType = 'text/plain; charset=utf-8', extra = {}, cors = false) {
  const headers = { 'Content-Type': contentType, ...extra };
  if (cors) {
    headers['Access-Control-Allow-Origin'] = '*';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
  }
  res.writeHead(status, headers);
  res.end(body);
}
const json = (res, status, obj, cors = false) =>
  send(res, status, JSON.stringify(obj, null, 2), 'application/json; charset=utf-8', {}, cors);
const html = (res, body, status = 200) => send(res, status, body, 'text/html; charset=utf-8');
const redirect = (res, location, extra = {}) => send(res, 302, '', 'text/plain', { Location: location, ...extra });
const readBody = (req) => new Promise((resolve) => {
  let data = '';
  req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
  req.on('end', () => resolve(data));
});

function page(title, body) {
  return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>${title}</title>
<style>
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#e6edf3;max-width:560px;margin:60px auto;padding:0 20px}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:24px}
input{width:100%;box-sizing:border-box;margin:6px 0 14px;padding:10px;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:#e6edf3}
button{background:#238636;color:#fff;border:0;padding:10px 18px;border-radius:6px;cursor:pointer;font-size:15px}
button.gray{background:#30363d}
h1{font-size:22px} small{color:#8b949e}
pre{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:12px;overflow:auto;font-size:12px}
.badge{display:inline-block;background:#1f6feb33;color:#58a6ff;border:1px solid #1f6feb;border-radius:12px;padding:2px 10px;font-size:12px}
a{color:#58a6ff}
</style></head><body>${body}</body></html>`;
}

// ===========================================================================
// AUTHORIZATION SERVER (порт 4000)
// ===========================================================================
function issueAccessToken(user, clientId, scope, expOffset = 3600) {
  const now = Math.floor(Date.now() / 1000);
  return signToken({
    iss: ORIGIN.as, sub: user.sub, name: user.name, email: user.email, aud: clientId,
    scope, admin: user.admin, iat: now, exp: now + expOffset,
  });
}
function issueIdToken(user, clientId, nonce) {
  const now = Math.floor(Date.now() / 1000);
  return signToken({
    iss: ORIGIN.as, sub: user.sub, aud: clientId, name: user.name,
    email: user.email, nonce: nonce || undefined, iat: now, exp: now + 3600,
  });
}

function completeAuthorize(res, { user, clientId, redirectUri, scope, state, nonce, codeChallenge, responseType, format }) {
  if (responseType === 'token') {
    const at = issueAccessToken(user, clientId, scope);
    lastTokens.access_token = at;
    lastTokens.meta = { via: 'implicit flow', user: user.sub, clientId };
    const frag = new URLSearchParams({ access_token: at, token_type: 'Bearer', expires_in: '3600' });
    if (state != null) frag.set('state', state);
    const loc = `${redirectUri}#${frag}`;
    pushEvent('as', 'browser', 'Implicit: 302 → redirect_uri#access_token=…',
      `Токен уезжает во FRAGMENT URL — остаётся в истории браузера, виден скриптам страницы:\n${loc.slice(0, 140)}…`, 'attack');
    return format === 'json' ? json(res, 200, { redirect: loc }, true) : redirect(res, loc);
  }
  const code = crypto.randomBytes(16).toString('hex');
  codes.set(code, { sub: user.sub, clientId, redirectUri, scope, nonce, codeChallenge, created: Date.now() });
  const u = new URL(redirectUri);
  u.searchParams.set('code', code);
  if (state != null) u.searchParams.set('state', state);
  pushEvent('as', 'browser', '302 → redirect_uri?code=…', `code=${code}\nstate=${state ?? '(нет)'}\nredirect_uri=${redirectUri}`);
  return format === 'json' ? json(res, 200, { redirect: u.toString(), code }, true) : redirect(res, u.toString());
}

async function asHandler(req, res) {
  if (req.method === 'OPTIONS') return send(res, 204, '', 'text/plain', {}, true);
  const url = new URL(req.url, ORIGIN.as);
  const p = url.pathname;

  // --- discovery / ключи ---
  if (p === '/.well-known/openid-configuration') {
    return json(res, 200, {
      issuer: ORIGIN.as,
      authorization_endpoint: `${ORIGIN.as}/authorize`,
      token_endpoint: `${ORIGIN.as}/token`,
      userinfo_endpoint: `${ORIGIN.as}/userinfo`,
      jwks_uri: `${ORIGIN.as}/.well-known/jwks.json`,
      response_types_supported: flags.implicitFlow ? ['code', 'token'] : ['code'],
      grant_types_supported: ['authorization_code'],
      id_token_signing_alg_values_supported: ['RS256', 'HS256'],
    }, true);
  }
  if (p === '/.well-known/jwks.json') return json(res, 200, { keys: [jwk] }, true);
  if (p === '/public.pem') return send(res, 200, publicPem, 'text/plain', {}, true);

  // --- /authorize ---
  if (p === '/authorize' && req.method === 'GET') {
    const q = url.searchParams;
    const responseType = q.get('response_type') || 'code';
    const clientId = q.get('client_id') || '';
    const redirectUri = q.get('redirect_uri') || '';
    const scope = q.get('scope') || '';
    const state = q.get('state');
    const nonce = q.get('nonce');
    const codeChallenge = q.get('code_challenge');
    const auto = q.get('auto');      // demo-helper: авто-логин без формы
    const format = q.get('format');  // 'json' — вернуть redirect телом (для скриптов атак)

    pushEvent('browser', 'as', `GET /authorize (response_type=${responseType})`,
      `client_id=${clientId}\nredirect_uri=${redirectUri}\nscope=${scope}\nstate=${state ?? '(нет)'}\ncode_challenge=${codeChallenge ? codeChallenge.slice(0, 24) + '…' : '(нет)'}`);

    const client = clients[clientId];
    if (!client) {
      pushEvent('as', 'browser', '400 unknown client_id', '', 'attack');
      return json(res, 400, { error: 'unknown_client', error_description: `client_id "${clientId}" не зарегистрирован` }, true);
    }
    if (responseType === 'token' && !flags.implicitFlow) {
      pushEvent('as', 'browser', '400 implicit flow отключён', 'Сервер принимает только response_type=code', 'attack');
      return json(res, 400, { error: 'unsupported_response_type', error_description: 'implicit flow (response_type=token) отключён политикой сервера' }, true);
    }
    if (responseType === 'code' && !codeChallenge && !flags.pkceDowngrade) {
      pushEvent('as', 'browser', '400 PKCE обязателен', 'В secure-режиме authorize без code_challenge отклоняется', 'attack');
      return json(res, 400, { error: 'invalid_request', error_description: 'PKCE обязателен: передайте code_challenge' }, true);
    }
    if (!client.redirectUris.includes(redirectUri)) {
      if (!flags.openRedirect) {
        pushEvent('as', 'attacker', '400 redirect_uri отклонён', `redirect_uri "${redirectUri}" не в whitelist клиента ${clientId}`, 'attack');
        return json(res, 400, { error: 'invalid_request', error_description: `redirect_uri не разрешён для клиента ${clientId}` }, true);
      }
      pushEvent('as', 'attacker', 'redirect_uri НЕ проверяется (openRedirect)', `Принят чужой redirect_uri: ${redirectUri}`, 'attack');
    }

    const ctx = { clientId, redirectUri, scope, state, nonce, codeChallenge, responseType, format };
    if (auto) {
      const user = users[auto];
      if (!user) return json(res, 400, { error: 'unknown_user' }, true);
      pushEvent('as', 'as', `Авто-логин (demo): ${auto}`, 'В реальном AS здесь была бы форма логина и consent');
      return completeAuthorize(res, { user, ...ctx });
    }
    // Форма логина
    const hidden = Object.entries({ response_type: responseType, client_id: clientId, redirect_uri: redirectUri, scope, state: state ?? '', nonce: nonce ?? '', code_challenge: codeChallenge ?? '' })
      .map(([k, v]) => `<input type="hidden" name="${k}" value="${v}">`).join('');
    return html(res, page('Вход — Authorization Server', `
<div class="card">
  <h1>Authorization Server</h1>
  <small>Клиент <b>${clientId}</b> запрашивает доступ (scope: <span class="badge">${scope || '—'}</span>)</small>
  <form method="POST" action="/authorize">
    ${hidden}
    <label>Логин</label><input name="username" value="alice">
    <label>Пароль</label><input name="password" type="password" value="alice123">
    <button type="submit">Войти и разрешить</button>
  </form>
  <small>Демо-учётки: <b>alice/alice123</b> (жертва), <b>bob/bob123</b> (атакующий)</small>
</div>`));
  }
  if (p === '/authorize' && req.method === 'POST') {
    const body = Object.fromEntries(new URLSearchParams(await readBody(req)));
    const user = users[body.username];
    if (!user || user.password !== body.password) {
      pushEvent('as', 'browser', '401 неверный логин/пароль', '', 'attack');
      return html(res, page('Ошибка', '<div class="card"><h1>401</h1><p>Неверный логин или пароль.</p></div>'), 401);
    }
    pushEvent('browser', 'as', `POST /authorize (логин: ${body.username})`, 'Учётные данные проверены, пользователь дал согласие');
    return completeAuthorize(res, {
      user, clientId: body.client_id, redirectUri: body.redirect_uri, scope: body.scope,
      state: body.state || null, nonce: body.nonce || null, codeChallenge: body.code_challenge || null,
      responseType: body.response_type || 'code', format: null,
    });
  }

  // --- /token ---
  if (p === '/token' && req.method === 'POST') {
    const body = Object.fromEntries(new URLSearchParams(await readBody(req)));
    if (body.grant_type !== 'authorization_code') {
      return json(res, 400, { error: 'unsupported_grant_type' }, true);
    }
    const c = codes.get(body.code);
    if (!c) {
      pushEvent('as', 'client', '400 invalid_grant', 'Код не найден, истёк или уже использован', 'attack');
      return json(res, 400, { error: 'invalid_grant', error_description: 'код не найден или уже использован' }, true);
    }
    if (body.redirect_uri !== c.redirectUri) {
      pushEvent('as', 'client', '400 redirect_uri не совпал', `в коде: ${c.redirectUri}\nв запросе: ${body.redirect_uri}`, 'attack');
      return json(res, 400, { error: 'invalid_grant', error_description: 'redirect_uri не совпадает с тем, что был в /authorize' }, true);
    }
    // PKCE
    if (c.codeChallenge) {
      if (!body.code_verifier) {
        if (!flags.pkceDowngrade) {
          pushEvent('as', 'client', '400 PKCE: code_verifier обязателен', 'Код выпущен с code_challenge — обмен без verifier заблокирован', 'attack');
          return json(res, 400, { error: 'invalid_grant', error_description: 'PKCE: требуется code_verifier' }, true);
        }
        pushEvent('as', 'attacker', 'PKCE DOWNGRADE: обмен без code_verifier РАЗРЕШЁН', 'AS проигнорировал code_challenge, привязанный к коду', 'attack');
      } else {
        const calc = crypto.createHash('sha256').update(body.code_verifier).digest('base64url');
        if (calc !== c.codeChallenge) {
          pushEvent('as', 'client', '400 PKCE: verifier не совпал', '', 'attack');
          return json(res, 400, { error: 'invalid_grant', error_description: 'PKCE: code_verifier не прошёл проверку' }, true);
        }
        pushEvent('as', 'as', 'PKCE: SHA256(verifier) == code_challenge ✓', 'Перехват кода бесполезен без verifier');
      }
    }
    codes.delete(body.code); // одноразовый код
    const user = Object.values(users).find((u) => u.sub === c.sub);
    const accessToken = issueAccessToken(user, c.clientId, c.scope);
    const idToken = c.scope.includes('openid') ? issueIdToken(user, c.clientId, c.nonce) : undefined;
    lastTokens.access_token = accessToken;
    lastTokens.id_token = idToken || null;
    lastTokens.meta = { via: 'authorization_code', user: user.sub, clientId: c.clientId, alg: signingAlg };
    return json(res, 200, { access_token: accessToken, token_type: 'Bearer', expires_in: 3600, id_token: idToken }, true);
  }

  // --- /userinfo (OIDC) ---
  if (p === '/userinfo') {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const v = verifyToken(token);
    if (!v.ok) {
      pushEvent('as', 'client', '401 /userinfo — токен отклонён', v.error, 'attack');
      return json(res, 401, { error: 'invalid_token', error_description: v.error }, true);
    }
    return json(res, 200, { sub: v.payload.sub, name: v.payload.name, email: v.payload.email, admin: !!v.payload.admin, _warning: v.warning }, true);
  }

  // --- /api/profile (Resource Server; ожидает aud=demo-client) ---
  if (p === '/api/profile') {
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const v = verifyToken(token, { audience: 'demo-client' });
    if (!v.ok) {
      pushEvent('as', 'attacker', '401 /api/profile — токен отклонён', v.error, 'attack');
      return json(res, 401, { error: 'invalid_token', error_description: v.error }, true);
    }
    pushEvent('as', v.payload.admin ? 'attacker' : 'client', '200 /api/profile — токен ПРИНЯТ' + (v.payload.admin ? ' (admin!)' : ''),
      `sub=${v.payload.sub}\nadmin=${!!v.payload.admin}${v.warning ? '\n⚠ ' + v.warning : ''}`, v.payload.admin ? 'attack' : 'http');
    return json(res, 200, {
      profile: { sub: v.payload.sub, name: v.payload.name, admin: !!v.payload.admin },
      secret_data: v.payload.admin ? 'ADMIN-ONLY: список всех пользователей, ключи API' : 'обычные данные профиля',
      _warning: v.warning,
    }, true);
  }

  // --- /api/verify — для JWT-инспектора дашборда ---
  if (p === '/api/verify' && req.method === 'POST') {
    const body = JSON.parse((await readBody(req)) || '{}');
    return json(res, 200, verifyToken(body.token || '', { audience: body.audience }), true);
  }

  // --- /demo/mint — выпуск «утёкшего» токена с заданными claims (учебный хелпер) ---
  if (p === '/demo/mint') {
    const q = url.searchParams;
    const user = users[q.get('user')] || users.alice;
    const expOffset = parseInt(q.get('expOffset') || '3600', 10);
    const clientId = q.get('aud') || 'demo-client';
    const token = issueAccessToken(user, clientId, 'openid profile', expOffset);
    pushEvent('as', 'attacker', `Демо: выпущен токен (aud=${clientId}, exp ${expOffset < 0 ? 'в прошлом' : '+1ч'})`,
      'Имитация старого/чужого утёкшего токена для атаки на валидацию claims', 'attack');
    return json(res, 200, { access_token: token }, true);
  }

  return json(res, 404, { error: 'not_found' }, true);
}

// ===========================================================================
// CLIENT APP (порт 5001)
// ===========================================================================
function parseCookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map((c) => {
    const i = c.indexOf('=');
    return [c.slice(0, i).trim(), decodeURIComponent(c.slice(i + 1).trim())];
  }));
}

async function clientHandler(req, res) {
  const url = new URL(req.url, ORIGIN.client);
  const p = url.pathname;

  if (p === '/') {
    const s = sessions.get(parseCookies(req).sid);
    if (s && s.user) {
      return html(res, page('Client App — профиль', `
<div class="card">
  <h1>Client App</h1>
  <p>Вы вошли как <b>${s.user.name}</b> <span class="badge">${s.user.sub}</span></p>
  <small>Access token (первые 60 символов):</small>
  <pre>${(s.tokens.access_token || '').slice(0, 60)}…</pre>
  <small>Claims из /userinfo:</small>
  <pre>${JSON.stringify(s.user, null, 2)}</pre>
  <form method="GET" action="/logout" style="display:inline"><button class="gray">Выйти</button></form>
  <a href="${ORIGIN.dashboard}">← в дашборд</a>
</div>`));
    }
    return html(res, page('Client App', `
<div class="card">
  <h1>Client App</h1>
  <p>Демо-приложение, которое логинит пользователя через OAuth 2.0 / OIDC.</p>
  <form method="GET" action="/login"><button>Войти через OAuth 2.0</button></form>
  <small>Откройте дашборд (<a href="${ORIGIN.dashboard}">${ORIGIN.dashboard}</a>) — там подсветится каждый шаг.</small>
</div>`));
  }

  if (p === '/login') {
    const sid = crypto.randomBytes(16).toString('hex');
    const useState = !flags.noState;
    const st = useState ? crypto.randomBytes(8).toString('hex') : null;
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    sessions.set(sid, { state: st, verifier });
    const u = new URL(`${ORIGIN.as}/authorize`);
    u.searchParams.set('response_type', 'code');
    u.searchParams.set('client_id', 'demo-client');
    u.searchParams.set('redirect_uri', `${ORIGIN.client}/callback`);
    u.searchParams.set('scope', 'openid profile email');
    if (st) u.searchParams.set('state', st);
    u.searchParams.set('code_challenge', challenge);
    u.searchParams.set('code_challenge_method', 'S256');
    pushEvent('client', 'browser', '302 → AS /authorize',
      `state=${st ?? 'ОТСУТСТВУЕТ (noState mode)'}\ncode_challenge=${challenge.slice(0, 24)}…\n(verifier сохранён в сессии клиента)`);
    return redirect(res, u.toString(), { 'Set-Cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/` });
  }

  if (p === '/callback') {
    const code = url.searchParams.get('code');
    const st = url.searchParams.get('state');
    const err = url.searchParams.get('error');
    pushEvent('browser', 'client', 'GET /callback?code=…', `code=${(code || '').slice(0, 16)}…\nstate=${st ?? '(нет)'}`);
    if (err) return html(res, page('Ошибка', `<div class="card"><h1>Ошибка</h1><p>AS вернул: ${err}</p></div>`), 400);

    let s = sessions.get(parseCookies(req).sid);
    if (!s) {
      if (!flags.noState) {
        pushEvent('client', 'client', 'Callback без сессии отклонён', 'Нет cookie/state — нечего сверить, возможный CSRF', 'attack');
        return html(res, page('Отклонено', '<div class="card"><h1>403</h1><p>Callback без сессии отклонён (нет state для сверки).</p></div>'), 403);
      }
      // Уязвимый клиент: создаёт сессию на лету — классический login CSRF
      const sid = crypto.randomBytes(16).toString('hex');
      s = { state: null, verifier: null };
      sessions.set(sid, s);
      res.setHeader('Set-Cookie', `sid=${sid}; HttpOnly; SameSite=Lax; Path=/`);
      pushEvent('client', 'attacker', 'Callback БЕЗ state принят!', 'Клиент создал сессию на лету и примет чужой code — login CSRF', 'attack');
    } else if (!flags.noState) {
      if (!st || st !== s.state) {
        pushEvent('client', 'client', 'STATE MISMATCH — запрос отклонён', `ожидался: ${s.state}\nполучен: ${st}`, 'attack');
        return html(res, page('Отклонено', `<div class="card"><h1>403</h1><p>CSRF-защита: параметр state не совпал. Запрос отклонён.</p></div>`), 403);
      }
    }

    if (!code) return html(res, page('Ошибка', '<div class="card"><h1>400</h1><p>Нет параметра code.</p></div>'), 400);

    pushEvent('client', 'as', 'POST /token (back-channel, сервер-сервер)',
      `grant_type=authorization_code\ncode=…\nredirect_uri=${ORIGIN.client}/callback\ncode_verifier=${s.verifier ? s.verifier.slice(0, 20) + '…' : 'ОТСУТСТВУЕТ'}`);
    const resp = await fetch(`${ORIGIN.as}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code', code,
        redirect_uri: `${ORIGIN.client}/callback`, client_id: 'demo-client',
        ...(s.verifier ? { code_verifier: s.verifier } : {}),
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      pushEvent('as', 'client', `${resp.status} ${data.error}`, data.error_description || '', 'attack');
      return html(res, page('Ошибка', `<div class="card"><h1>Ошибка обмена кода</h1><pre>${JSON.stringify(data, null, 2)}</pre></div>`), 400);
    }
    pushEvent('as', 'client', '200 OK: access_token + id_token', `access_token: ${data.access_token.slice(0, 48)}…\nid_token: ${(data.id_token || '—').slice(0, 48)}…`);

    const uiResp = await fetch(`${ORIGIN.as}/userinfo`, { headers: { Authorization: `Bearer ${data.access_token}` } });
    const claims = await uiResp.json();
    s.user = claims;
    s.tokens = data;
    return redirect(res, '/');
  }

  if (p === '/logout') {
    const sid = parseCookies(req).sid;
    if (sid) sessions.delete(sid);
    pushEvent('browser', 'client', 'GET /logout', 'Сессия удалена');
    return redirect(res, '/', { 'Set-Cookie': 'sid=; Max-Age=0; Path=/' });
  }

  return html(res, page('404', '<div class="card"><h1>404</h1></div>'), 404);
}

// ===========================================================================
// DASHBOARD (порт 3000): статика + API + эндпоинты атакующего
// ===========================================================================
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json' };

async function dashHandler(req, res) {
  const url = new URL(req.url, ORIGIN.dashboard);
  const p = url.pathname;

  if (p === '/api/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write(`data: ${JSON.stringify({ id: 0, type: 'history', items: events })}\n\n`);
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
    return;
  }
  if (p === '/api/state' && req.method === 'GET') {
    return json(res, 200, { flags, signingAlg, origins: ORIGIN, ports: 'dashboard :3000 · AS :4000 · client :5001' });
  }
  if (p === '/api/flags' && req.method === 'POST') {
    const body = JSON.parse((await readBody(req)) || '{}');
    if (body.mode === 'secure') {
      Object.keys(flags).forEach((k) => (flags[k] = false));
      signingAlg = 'RS256';
    } else if (body.mode === 'vulnerable') {
      Object.keys(flags).forEach((k) => (flags[k] = true));
      signingAlg = 'HS256';
    }
    if (body.flags) Object.assign(flags, body.flags);
    if (body.signingAlg) signingAlg = body.signingAlg;
    pushEvent('dashboard', 'as', 'Конфигурация изменена',
      `режим: ${body.mode || '(точечно)'}\n` + Object.entries(flags).filter(([, v]) => v).map(([k]) => '⚠ ' + k).join('\n') + `\nsigning: ${signingAlg}`);
    return json(res, 200, { flags, signingAlg });
  }
  if (p === '/api/event' && req.method === 'POST') {
    const ev = JSON.parse((await readBody(req)) || '{}');
    pushEvent(ev.from || 'browser', ev.to || 'browser', ev.title || '…', ev.detail || '', ev.type || 'note');
    return json(res, 200, { ok: true });
  }
  if (p === '/api/reset' && req.method === 'POST') {
    events.length = 0;
    codes.clear();
    sessions.clear();
    loot.length = 0;
    lastTokens.access_token = lastTokens.id_token = lastTokens.meta = null;
    pushEvent('dashboard', 'dashboard', 'Состояние сброшено', 'Коды, сессии, журнал и перехваченные данные очищены');
    return json(res, 200, { ok: true });
  }
  if (p === '/api/last-token') return json(res, 200, lastTokens);
  if (p === '/api/loot') return json(res, 200, loot);

  // Эндпоинт "сервера атакующего": сюда уводят код/токен
  if (p === '/attacker/capture') {
    let data = Object.fromEntries(url.searchParams);
    if (req.method === 'POST') data = { ...data, ...JSON.parse((await readBody(req)) || '{}') };
    const item = { ts: new Date().toISOString(), kind: data.access_token ? 'token' : data.code ? 'authorization_code' : 'data', data };
    loot.push(item);
    pushEvent('browser', 'attacker', `ПЕРЕХВАТ: ${item.kind}`, JSON.stringify(data, null, 2), 'attack');
    return html(res, page('Перехвачено', `
<div class="card">
  <h1>🎣 Сервер атакующего</h1>
  <p>Данные жертвы перехвачены:</p>
  <pre>${JSON.stringify(data, null, 2)}</pre>
  <small>Вернитесь в <a href="${ORIGIN.dashboard}">дашборд</a> — атака видна на диаграмме и в разделе «Перехваченное».</small>
</div>`));
  }

  // Статика
  let file = p === '/' ? 'index.html' : p.slice(1);
  const fp = path.normalize(path.join(__dirname, 'public', file));
  if (!fp.startsWith(path.join(__dirname, 'public'))) return send(res, 403, 'forbidden');
  fs.readFile(fp, (err, content) => {
    if (err) return send(res, 404, 'not found');
    send(res, 200, content, MIME[path.extname(fp)] || 'application/octet-stream');
  });
}

// ===========================================================================
// Запуск
// ===========================================================================
function listen(name, port, handler) {
  const srv = http.createServer((req, res) => {
    handler(req, res).catch((e) => {
      console.error(`[${name}]`, e);
      if (!res.headersSent) json(res, 500, { error: 'internal', detail: String(e) });
      else res.end();
    });
  });
  srv.on('error', (e) => {
    if (e.code === 'EADDRINUSE') {
      console.error(`✖ Порт ${port} занят (${name}). Освободите порт или остановите процесс: lsof -i :${port}`);
      process.exit(1);
    }
    throw e;
  });
  srv.listen(port, () => console.log(`✔ ${name.padEnd(22)} http://localhost:${port}`));
}

listen('Dashboard (панель)', 3000, dashHandler);
listen('Authorization Server', 4000, asHandler);
listen('Client App', 5001, clientHandler);
console.log('\nОткройте в браузере: http://localhost:3000\n');

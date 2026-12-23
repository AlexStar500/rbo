/**
 * R.B.O. (RainBallOrigins) — единый сервер аккаунтов и OAuth 2.0 / SSO.
 * ---------------------------------------------------------------------
 * Один файл, без wrangler и сборки: просто вставьте его в Cloudflare Worker
 * и привяжите KV namespace как AUTH_KV (см. README.md).
 *
 * Что умеет:
 *   • Регистрация и вход по логину/email + паролю (PBKDF2-SHA256, 100 000 итераций).
 *   • Сессии в HttpOnly cookie rbo_session (SSO для всех *.rb-o.ru).
 *   • OAuth 2.0 Authorization Code + PKCE (S256) для сайтов экосистемы:
 *     /oauth/authorize, /oauth/token, /oauth/userinfo, /oauth/revoke,
 *     /oauth/introspect, /.well-known/oauth-authorization-server.
 *   • Опционально — вход через GitHub (GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET).
 *   • Страницы входа, регистрации, согласия и личного кабинета (login.rb-o.ru).
 *   • API управления OAuth-клиентами по ADMIN_TOKEN.
 *
 * Обязательные привязки / переменные:
 *   AUTH_KV   — KV namespace (обязательно).
 * Необязательные переменные окружения:
 *   PUBLIC_ORIGIN       — внешний адрес воркера (по умолчанию берётся из запроса).
 *   COOKIE_DOMAIN       — домен cookie (по умолчанию .rb-o.ru для хостов rb-o.ru).
 *   GITHUB_CLIENT_ID    — OAuth App GitHub (callback: <origin>/auth/github/callback).
 *   GITHUB_CLIENT_SECRET
 *   ADMIN_TOKEN         — Bearer-токен для /api/admin/clients*.
 *   OAUTH_CLIENTS       — JSON-объект дополнительных OAuth-клиентов.
 *   EXTRA_ORIGINS       — дополнительные разрешённые Origin через запятую (CORS).
 */

/* ------------------------------------------------------------------ */
/*  Константы                                                          */
/* ------------------------------------------------------------------ */

const DEFAULT_ISSUER = 'https://login.rb-o.ru';
const SUPPORTED_SCOPES = ['openid', 'profile', 'email'];

const ACCESS_TTL = 60 * 60; // 1 час
const REFRESH_TTL = 60 * 60 * 24 * 30; // 30 дней
const SESSION_TTL = 60 * 60 * 24 * 30; // 30 дней
const CODE_TTL = 60 * 5; // 5 минут
const CSRF_TTL = 60 * 10; // 10 минут
const CONSENT_TTL = 60 * 60 * 24 * 180; // 180 дней
const RESET_TTL = 60 * 60; // 1 час

const PASSWORD_ITERATIONS = 100000; // максимум PBKDF2 в Cloudflare Workers
const SESSION_COOKIE = 'rbo_session';

const USERNAME_RE = /^[a-z0-9_]{3,24}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const RESERVED_USERNAMES = new Set([
  'admin', 'root', 'system', 'support', 'rbo', 'api', 'oauth', 'login', 'web',
  'www', 'mail', 'null', 'undefined', 'anonymous', 'guest'
]);

// Валидный по формату «пустой» хэш — для выравнивания времени ответа при несуществующем пользователе.
const DUMMY_PASSWORD_HASH =
  'pbkdf2$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

const DEFAULT_CLIENTS = {
  web: {
    client_id: 'web',
    name: 'R.B.O. — портал',
    description: 'Главная страница экосистемы RainBallOrigins',
    homepage: 'https://web.rb-o.ru/',
    redirect_uris: ['https://web.rb-o.ru/', 'http://localhost:8080/'],
    public: true,
    scopes: ['openid', 'profile', 'email']
  },
  bord: {
    client_id: 'bord',
    name: 'Bord',
    description: 'Онлайн-текстовый редактор с экспортом в PDF',
    homepage: 'https://bord.rb-o.ru/',
    redirect_uris: ['https://bord.rb-o.ru/'],
    public: true,
    scopes: ['openid', 'profile', 'email']
  },
  mafia: {
    client_id: 'mafia',
    name: 'МАФИЯ · Ночной город',
    description: 'Атмосферная браузерная мафия с живыми игроками и ботами',
    homepage: 'https://mafia.rb-o.ru/',
    redirect_uris: ['https://mafia.rb-o.ru/'],
    public: true,
    scopes: ['openid', 'profile', 'email']
  },
  nephro: {
    client_id: 'nephro',
    name: 'NEPHRO HUB',
    description: 'Браузерные инструменты: текст, изображения, 3D, пароли, градиенты и утилиты',
    homepage: 'https://nephro.rb-o.ru/',
    redirect_uris: ['https://nephro.rb-o.ru/'],
    public: true,
    scopes: ['openid', 'profile', 'email']
  },
  polsking: {
    client_id: 'polsking',
    name: 'Polsking',
    description: 'Игровой тренажёр польского языка',
    homepage: 'https://polsking.rb-o.ru/',
    redirect_uris: ['https://polsking.rb-o.ru/'],
    public: true,
    scopes: ['openid', 'profile', 'email']
  }
};

const SCOPE_LABELS = {
  openid: ['Подтвердить личность', 'Приложение узнает ваш внутренний ID в R.B.O.'],
  profile: ['Профиль', 'Имя пользователя (@username) и отображаемое имя'],
  email: ['Email-адрес', 'Ваш email, если он указан в профиле']
};

const GH_ICON =
  '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56v-2.17c-3.2.7-3.88-1.37-3.88-1.37-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.23-1.28-5.23-5.7 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.1 11.1 0 0 1 5.8 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.18 1.84 1.18 3.1 0 4.43-2.69 5.41-5.25 5.69.41.36.78 1.05.78 2.13v3.16c0 .31.21.68.8.56A10.52 10.52 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>';

const EYE_ICON =
  '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';

const FAVICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#8ab4ff"/><stop offset="1" stop-color="#38e1d6"/></linearGradient></defs><rect width="64" height="64" rx="18" fill="#0a1020"/><rect x="6" y="6" width="52" height="52" rx="15" fill="url(#g)"/><text x="32" y="44" text-anchor="middle" font-family="Arial,Helvetica,sans-serif" font-weight="800" font-size="34" fill="#04101f">R</text></svg>';

/* ------------------------------------------------------------------ */
/*  Базовые утилиты                                                    */
/* ------------------------------------------------------------------ */

const enc = new TextEncoder();

function b64url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function randomToken(bytes = 32) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return b64url(arr);
}

async function sha256b64url(text) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(String(text)));
  return b64url(new Uint8Array(digest));
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function initialOf(value) {
  const chars = Array.from(String(value || '?').trim());
  return (chars[0] || '?').toUpperCase();
}

function avatarColor(seed) {
  const s = String(seed || '');
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) % 360;
  return 'hsl(' + h + ' 72% 62%)';
}

const MONTHS_RU = [
  'января', 'февраля', 'марта', 'апреля', 'мая', 'июня',
  'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря'
];

function formatDate(value) {
  const d = new Date(value);
  if (isNaN(d.getTime())) return '—';
  return d.getUTCDate() + ' ' + MONTHS_RU[d.getUTCMonth()] + ' ' + d.getUTCFullYear();
}

function safeNext(raw) {
  if (typeof raw !== 'string' || !raw) return '/';
  if (raw.length > 2000) return '/';
  if (raw[0] !== '/' || raw[1] === '/' || raw[1] === '\\') return '/';
  if (/[\r\n]/.test(raw)) return '/';
  return raw;
}

function safeNextOr(raw, fallback) {
  const v = safeNext(raw);
  return v === '/' && raw !== '/' ? fallback : v;
}

function nowIso() {
  return new Date().toISOString();
}

/* ------------------------------------------------------------------ */
/*  Пароли                                                             */
/* ------------------------------------------------------------------ */

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256
  );
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const bits = await pbkdf2(password, salt, PASSWORD_ITERATIONS);
  return 'pbkdf2$' + PASSWORD_ITERATIONS + '$' + b64url(salt) + '$' + b64url(new Uint8Array(bits));
}

async function verifyPassword(password, stored) {
  try {
    const parts = String(stored).split('$');
    if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
    const iterations = parseInt(parts[1], 10);
    if (!Number.isFinite(iterations) || iterations < 1 || iterations > 100000) return false;
    const salt = b64urlDecode(parts[2]);
    const expected = b64urlDecode(parts[3]);
    if (!salt.length || expected.length !== 32) return false;
    const bits = new Uint8Array(await pbkdf2(password, salt, iterations));
    if (bits.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < bits.length; i++) diff |= bits[i] ^ expected[i];
    return diff === 0;
  } catch (e) {
    return false;
  }
}

async function hashSecret(secret) {
  return sha256b64url(secret);
}

/* ------------------------------------------------------------------ */
/*  HTTP-хелперы                                                       */
/* ------------------------------------------------------------------ */

const HTML_HEADERS = {
  'Content-Type': 'text/html; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  // form-action намеренно не задаём: Chrome применяет его и к редиректу после POST
  // согласия на redirect_uri клиента (другой origin), из-за чего вход ломался бы.
  'Content-Security-Policy':
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...headers
    }
  });
}

function jsonCors(data, status, request, env, headers = {}) {
  return json(data, status, { ...corsHeaders(request, env), ...headers });
}

function oauthError(error, description, status = 400, headers = {}) {
  const payload = { error };
  if (description) payload.error_description = description;
  return json(payload, status, headers);
}

function html(body, status = 200) {
  return new Response(body, { status, headers: HTML_HEADERS });
}

function redirectTo(location, status = 302, headers = {}) {
  return new Response(null, {
    status,
    headers: { Location: location, 'Cache-Control': 'no-store', ...headers }
  });
}

function isAllowedOrigin(origin, env) {
  if (!origin) return false;
  if (/^https:\/\/([a-z0-9-]+\.)*rb-o\.ru$/i.test(origin)) return true;
  if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) return true;
  const extra = env && env.EXTRA_ORIGINS;
  if (extra) {
    const list = String(extra).split(',').map(s => s.trim()).filter(Boolean);
    if (list.includes(origin)) return true;
  }
  return false;
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin'
  };
  if (origin && isAllowedOrigin(origin, env)) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Access-Control-Allow-Credentials'] = 'true';
  }
  return headers;
}

function isSameSiteRequest(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return true;
  return origin === originOf(request, env) || isAllowedOrigin(origin, env);
}

function originOf(request, env) {
  const configured = env && env.PUBLIC_ORIGIN;
  if (configured) return String(configured).replace(/\/+$/, '');
  return new URL(request.url).origin;
}

/**
 * Читает тело запроса (JSON, form-urlencoded или multipart) в URLSearchParams.
 * Возвращает { params, isJson }.
 */
async function readParams(request) {
  const ct = (request.headers.get('Content-Type') || '').toLowerCase();
  if (ct.includes('application/json')) {
    const body = await request.json().catch(() => null);
    const params = new URLSearchParams();
    if (body && typeof body === 'object' && !Array.isArray(body)) {
      for (const [k, v] of Object.entries(body)) {
        if (v === undefined || v === null) continue;
        params.set(k, typeof v === 'string' ? v : String(v));
      }
    }
    return { params, isJson: true, raw: body };
  }
  if (ct.includes('multipart/form-data')) {
    const fd = await request.formData().catch(() => null);
    const params = new URLSearchParams();
    if (fd) {
      for (const [k, v] of fd.entries()) if (typeof v === 'string') params.set(k, v);
    }
    return { params, isJson: false, raw: null };
  }
  const text = await request.text().catch(() => '');
  return { params: new URLSearchParams(text), isJson: false, raw: null };
}

/* ------------------------------------------------------------------ */
/*  KV-хранилище                                                       */
/*  user:<username>   uid:<id> → username   email:<email> → username  */
/*  sess:<sha>        code:<sha>            refresh/access:<sha>       */
/*  consent:<uid>:<client>   csrf:<sha>     client:<id>               */
/* ------------------------------------------------------------------ */

function kv(env) {
  return env.AUTH_KV;
}

async function kvGetJson(env, key) {
  const raw = await kv(env).get(key);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch (e) {
    return null;
  }
}

async function kvPutJson(env, key, value, options) {
  await kv(env).put(key, JSON.stringify(value), options || {});
}

async function listAllKeys(env, prefix) {
  const out = [];
  let cursor;
  for (let i = 0; i < 20; i++) {
    const options = { prefix };
    if (cursor) options.cursor = cursor;
    const res = await kv(env).list(options);
    for (const k of res.keys || []) out.push(typeof k === 'string' ? k : k.name);
    if (res.list_complete || !res.cursor) break;
    cursor = res.cursor;
  }
  return out;
}

async function getUserById(env, id) {
  if (!id) return null;
  const username = await kv(env).get('uid:' + id);
  if (!username) return null;
  return kvGetJson(env, 'user:' + username);
}

async function findUserByIdentifier(env, identifier) {
  const value = String(identifier || '').trim().toLowerCase();
  if (!value) return null;
  const direct = await kvGetJson(env, 'user:' + value);
  if (direct) return direct;
  if (value.includes('@')) {
    const username = await kv(env).get('email:' + value);
    if (username) return kvGetJson(env, 'user:' + username);
  }
  return null;
}

// Используется при смене пароля: проверить, что username не занят.
async function usernameExists(env, username) {
  return !!(await kvGetJson(env, 'user:' + username));
}

/* ------------------------------------------------------------------ */
/*  Сессии (cookie rbo_session)                                        */
/* ------------------------------------------------------------------ */

function parseCookies(request) {
  const header = request.headers.get('Cookie') || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const raw = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(raw);
    } catch (e) {
      out[key] = raw;
    }
  }
  return out;
}

function cookieDomainSuffix(request, env) {
  if (env.COOKIE_DOMAIN) return '; Domain=' + env.COOKIE_DOMAIN;
  const host = new URL(request.url).hostname.toLowerCase();
  if (host === 'rb-o.ru' || host.endsWith('.rb-o.ru')) return '; Domain=.rb-o.ru';
  return '';
}

function buildSessionCookie(token, maxAge, request, env) {
  return (
    SESSION_COOKIE + '=' + token +
    '; Path=/; HttpOnly; SameSite=Lax' +
    (maxAge > 0 ? '; Secure' : '; Secure') +
    '; Max-Age=' + maxAge +
    cookieDomainSuffix(request, env)
  );
}

function clearSessionCookie(request, env) {
  return buildSessionCookie('', 0, request, env);
}

async function createSession(env, userId, request) {
  const token = randomToken(32);
  const sid = await sha256b64url(token);
  const now = Date.now();
  await kvPutJson(
    env,
    'sess:' + sid,
    {
      user_id: userId,
      created_at: now,
      expires_at: now + SESSION_TTL * 1000,
      ua: String(request.headers.get('User-Agent') || '').slice(0, 160)
    },
    { expirationTtl: SESSION_TTL }
  );
  return { token, sid, maxAge: SESSION_TTL };
}

async function getAuthSession(request, env) {
  const cookies = parseCookies(request);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const sid = await sha256b64url(token);
  const sess = await kvGetJson(env, 'sess:' + sid);
  if (!sess) return null;
  if (!sess.expires_at || sess.expires_at < Date.now()) {
    await kv(env).delete('sess:' + sid);
    return null;
  }
  const user = await getUserById(env, sess.user_id);
  if (!user) {
    await kv(env).delete('sess:' + sid);
    return null;
  }
  return { sid, sess, user };
}

async function getBearerAuth(request, env) {
  const header = request.headers.get('Authorization') || '';
  const m = /^Bearer\s+(\S+)$/i.exec(header);
  if (!m) return null;
  const hash = await sha256b64url(m[1]);
  const record = await kvGetJson(env, 'access:' + hash);
  if (!record) return null;
  if (record.expires_at && record.expires_at < Date.now()) return null;
  const user = await getUserById(env, record.user_id);
  if (!user) return null;
  return { hash, record, user };
}

async function deleteAllUserSessions(env, userId) {
  const keys = await listAllKeys(env, 'sess:');
  for (const key of keys) {
    const sess = await kvGetJson(env, key);
    if (sess && sess.user_id === userId) await kv(env).delete(key);
  }
}

/* ------------------------------------------------------------------ */
/*  Пользователи                                                       */
/* ------------------------------------------------------------------ */

function publicUser(user, opts) {
  const o = opts || {};
  const out = {
    id: user.id,
    username: user.username,
    display_name: user.display_name || user.username,
    avatar_color: avatarColor(user.id),
    created_at: user.created_at
  };
  if (o.includeEmail) {
    out.email = user.email || null;
    out.email_verified = !!user.email_verified;
  }
  if (o.includeProvider) {
    out.provider = user.provider || 'local';
    out.github_login = user.github_login || null;
  }
  return out;
}

function userInfoForScope(user, scope) {
  const scopes = new Set(String(scope || '').split(/\s+/).filter(Boolean));
  const info = { sub: user.id };
  if (scopes.has('profile')) {
    info.id = user.id;
    info.username = user.username;
    info.preferred_username = user.username;
    info.display_name = user.display_name || user.username;
    info.name = user.display_name || user.username;
    info.avatar_color = avatarColor(user.id);
  }
  if (scopes.has('email')) {
    info.email = user.email || null;
    info.email_verified = !!user.email_verified;
  }
  return info;
}

/* ------------------------------------------------------------------ */
/*  OAuth-клиенты                                                      */
/* ------------------------------------------------------------------ */

function normalizeClient(raw) {
  const c = raw || {};
  const redirectUris = Array.isArray(c.redirect_uris)
    ? c.redirect_uris.filter(u => typeof u === 'string')
    : [];
  const scopes = (Array.isArray(c.scopes) ? c.scopes : SUPPORTED_SCOPES)
    .map(String)
    .filter(s => SUPPORTED_SCOPES.includes(s));
  return {
    client_id: String(c.client_id || ''),
    name: String(c.name || c.client_id || 'Приложение').slice(0, 80),
    description: String(c.description || '').slice(0, 240),
    homepage: typeof c.homepage === 'string' ? c.homepage : '',
    redirect_uris: redirectUris,
    public: c.public === false ? false : !c.secret_hash,
    secret_hash: typeof c.secret_hash === 'string' ? c.secret_hash : null,
    scopes: scopes.length ? scopes : SUPPORTED_SCOPES.slice()
  };
}

async function withSecretHash(raw) {
  const c = normalizeClient(raw);
  if (!c.secret_hash && raw && raw.secret) {
    c.secret_hash = await hashSecret(String(raw.secret));
    c.public = false;
  }
  return c;
}

async function getClient(env, clientId) {
  if (!clientId || typeof clientId !== 'string') return null;
  if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(clientId)) return null;
  const stored = await kvGetJson(env, 'client:' + clientId);
  if (stored) return withSecretHash(stored);
  if (Object.prototype.hasOwnProperty.call(DEFAULT_CLIENTS, clientId)) {
    return normalizeClient({ ...DEFAULT_CLIENTS[clientId], client_id: clientId });
  }
  if (env.OAUTH_CLIENTS) {
    try {
      const extra = JSON.parse(env.OAUTH_CLIENTS);
      if (extra && typeof extra === 'object' && Object.prototype.hasOwnProperty.call(extra, clientId)) {
        const raw = extra[clientId];
        if (raw && typeof raw === 'object') return withSecretHash({ ...raw, client_id: clientId });
      }
    } catch (e) {
      console.error('OAUTH_CLIENTS: некорректный JSON', e);
    }
  }
  return null;
}

function isLoopbackUrl(uri) {
  try {
    const u = new URL(uri);
    return (
      u.protocol === 'http:' &&
      (u.hostname === 'localhost' || u.hostname === '127.0.0.1') &&
      u.pathname === '/' &&
      !u.search &&
      !u.hash &&
      !u.username &&
      !u.password
    );
  } catch (e) {
    return false;
  }
}

function isRedirectUriAllowed(client, uri) {
  if (!uri || typeof uri !== 'string') return false;
  if (client.redirect_uris.includes(uri)) return true;
  // RFC 8252: для loopback-клиентов (локальная разработка) разрешаем любой порт.
  if (isLoopbackUrl(uri)) {
    const hasLoopback = client.redirect_uris.some(isLoopbackUrl);
    if (hasLoopback) return true;
  }
  return false;
}

function isValidRedirectUriForRegistration(uri) {
  if (typeof uri !== 'string' || uri.length > 500) return false;
  try {
    const u = new URL(uri);
    if (u.hash || u.username || u.password) return false;
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) return true;
    return false;
  } catch (e) {
    return false;
  }
}

async function authenticateClient(request, env, params) {
  let clientId = params.get('client_id');
  let clientSecret = params.get('client_secret');
  const auth = request.headers.get('Authorization') || '';
  if (/^Basic\s+/i.test(auth)) {
    try {
      const decoded = atob(auth.replace(/^Basic\s+/i, '').trim());
      const idx = decoded.indexOf(':');
      if (idx >= 0) {
        clientId = decodeURIComponent(decoded.slice(0, idx));
        clientSecret = decodeURIComponent(decoded.slice(idx + 1));
      }
    } catch (e) {
      return { error: 'invalid_client', description: 'Некорректный заголовок Authorization' };
    }
  }
  if (!clientId) return { error: 'invalid_client', description: 'Не указан client_id' };
  const raw = await getClient(env, clientId);
  if (!raw) return { error: 'invalid_client', description: 'Неизвестный client_id' };
  const client = raw;
  if (!client.public) {
    if (!clientSecret) {
      return { error: 'invalid_client', description: 'Для конфиденциального клиента нужен client_secret' };
    }
    const hash = await hashSecret(clientSecret);
    if (!client.secret_hash || !timingSafeEqualStr(hash, client.secret_hash)) {
      return { error: 'invalid_client', description: 'Неверный client_secret' };
    }
  }
  return { client };
}

function parseScope(raw, client) {
  const allowed = client.scopes && client.scopes.length ? client.scopes : SUPPORTED_SCOPES;
  let list = String(raw || '').split(/\s+/).filter(Boolean);
  if (!list.length) {
    list = ['openid', 'profile'].filter(s => allowed.includes(s));
    if (!list.length) list = [allowed[0]];
  }
  list = [...new Set(list)];
  for (const s of list) {
    if (!allowed.includes(s)) return null;
  }
  return list.join(' ');
}

/* ------------------------------------------------------------------ */
/*  Токены и согласия                                                  */
/* ------------------------------------------------------------------ */

async function storeAccessToken(env, hash, record) {
  await kvPutJson(env, 'access:' + hash, record, { expirationTtl: ACCESS_TTL });
  await kv(env).put('uaccess:' + record.user_id + ':' + hash, record.client_id, {
    expirationTtl: ACCESS_TTL
  });
}

async function storeRefreshToken(env, hash, record) {
  await kvPutJson(env, 'refresh:' + hash, record, { expirationTtl: REFRESH_TTL });
  await kv(env).put('urefresh:' + record.user_id + ':' + hash, record.client_id, {
    expirationTtl: REFRESH_TTL
  });
}

async function deleteAccessToken(env, userId, hash) {
  await Promise.all([
    kv(env).delete('access:' + hash),
    kv(env).delete('uaccess:' + userId + ':' + hash)
  ]);
}

async function deleteRefreshToken(env, userId, hash) {
  await Promise.all([
    kv(env).delete('refresh:' + hash),
    kv(env).delete('urefresh:' + userId + ':' + hash)
  ]);
}

async function issueTokens(env, { user, client, scope }) {
  const now = Date.now();
  const accessToken = randomToken(32);
  const refreshToken = randomToken(32);
  const accessHash = await sha256b64url(accessToken);
  const refreshHash = await sha256b64url(refreshToken);
  await Promise.all([
    storeAccessToken(env, accessHash, {
      user_id: user.id,
      client_id: client.client_id,
      scope,
      created_at: now,
      expires_at: now + ACCESS_TTL * 1000
    }),
    storeRefreshToken(env, refreshHash, {
      user_id: user.id,
      client_id: client.client_id,
      scope,
      created_at: now,
      expires_at: now + REFRESH_TTL * 1000
    })
  ]);
  return {
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: ACCESS_TTL,
    refresh_token: refreshToken,
    scope
  };
}

async function revokeAllUserTokens(env, userId) {
  const groups = [
    { index: 'uaccess:', target: 'access:' },
    { index: 'urefresh:', target: 'refresh:' }
  ];
  for (const group of groups) {
    const prefix = group.index + userId + ':';
    const keys = await listAllKeys(env, prefix);
    for (const key of keys) {
      const hash = key.slice(prefix.length);
      await Promise.all([kv(env).delete(key), kv(env).delete(group.target + hash)]);
    }
  }
}

async function revokeUserClientTokens(env, userId, clientId) {
  const groups = [
    { index: 'uaccess:', target: 'access:' },
    { index: 'urefresh:', target: 'refresh:' }
  ];
  for (const group of groups) {
    const prefix = group.index + userId + ':';
    const keys = await listAllKeys(env, prefix);
    for (const key of keys) {
      const hash = key.slice(prefix.length);
      const rec = await kvGetJson(env, group.target + hash);
      if (rec && rec.client_id === clientId) {
        await Promise.all([kv(env).delete(key), kv(env).delete(group.target + hash)]);
      }
    }
  }
}

async function saveConsent(env, userId, clientId, scope) {
  const key = 'consent:' + userId + ':' + clientId;
  const prev = await kvGetJson(env, key);
  const set = new Set(Array.isArray(prev && prev.scopes) ? prev.scopes : []);
  for (const s of String(scope).split(/\s+/).filter(Boolean)) set.add(s);
  await kvPutJson(
    env,
    key,
    { scopes: [...set], granted_at: Date.now() },
    { expirationTtl: CONSENT_TTL }
  );
}

/* ------------------------------------------------------------------ */
/*  CSS и HTML-шаблоны                                                 */
/* ------------------------------------------------------------------ */

const PAGE_CSS = `
:root{--bg:#060913;--line:rgba(148,163,184,.16);--line2:rgba(148,163,184,.3);--text:#e9eefb;--muted:#93a0bd;--accent:#7aa8ff;--accent2:#38e1d6;--danger:#ff7a8a;--ok:#4ade9c}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100vh;font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;color:var(--text);line-height:1.5;background:radial-gradient(900px 520px at 8% -10%,rgba(76,113,255,.3),transparent 62%),radial-gradient(720px 480px at 96% 2%,rgba(45,212,191,.18),transparent 60%),radial-gradient(760px 520px at 50% 118%,rgba(139,92,246,.22),transparent 62%),var(--bg);-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
button{font:inherit}
.wrap{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:30px 16px 26px}
.brand{display:inline-flex;align-items:center;gap:12px;color:var(--text);text-decoration:none}
.brand:hover{text-decoration:none}
.logo{width:44px;height:44px;border-radius:14px;display:grid;place-items:center;font-weight:800;font-size:20px;color:#04101f;background:linear-gradient(135deg,#8ab4ff,#38e1d6);box-shadow:0 10px 34px rgba(56,225,214,.24)}
.brand b{display:block;font-size:16px;letter-spacing:.18em;line-height:1.15;font-weight:800}
.brand small{display:block;color:var(--muted);font-size:10.5px;letter-spacing:.16em;text-transform:uppercase;font-weight:600;margin-top:2px}
.card{width:100%;max-width:430px;margin-top:20px;padding:28px;border-radius:24px;border:1px solid var(--line);background:linear-gradient(180deg,rgba(19,27,48,.92),rgba(10,16,30,.93));box-shadow:0 30px 80px rgba(0,0,0,.5),inset 0 1px 0 rgba(255,255,255,.05)}
.card.wide{max-width:600px}
h1{font-size:24px;line-height:1.2;letter-spacing:-.02em;margin:0 0 6px;font-weight:800}
h2{font-size:17px;margin:0 0 12px;letter-spacing:-.01em;font-weight:700}
.sub{margin:0 0 20px;color:var(--muted);font-size:14px}
.field{margin-bottom:14px}
.field label,label{display:block;font-size:13px;font-weight:600;color:#c6d1ea;margin:0 0 7px}
input[type=text],input[type=email],input[type=password]{display:block;width:100%;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:rgba(6,10,20,.6);color:var(--text);font:inherit;font-size:15px;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:rgba(122,168,255,.7);box-shadow:0 0 0 4px rgba(122,168,255,.14)}
input::placeholder{color:#5f6d8c}
.pw{position:relative;display:block}
.pw input{padding-right:48px}
.pw-toggle{position:absolute;right:6px;top:50%;transform:translateY(-50%);width:36px;height:36px;border:0;border-radius:9px;background:transparent;color:var(--muted);cursor:pointer;display:grid;place-items:center;padding:0}
.pw-toggle:hover{background:rgba(148,163,184,.12);color:var(--text)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;width:100%;padding:12px 16px;border-radius:12px;border:1px solid transparent;font-weight:700;font-size:15px;cursor:pointer;text-decoration:none;transition:transform .12s,filter .15s,background .15s,border-color .15s}
.btn:hover{text-decoration:none}
.btn:active{transform:translateY(1px)}
.btn.primary{color:#04121f;background:linear-gradient(135deg,#8ab4ff,#38e1d6);box-shadow:0 12px 30px rgba(56,225,214,.18)}
.btn.primary:hover{filter:brightness(1.06)}
.btn.ghost{color:var(--text);background:rgba(148,163,184,.08);border-color:var(--line)}
.btn.ghost:hover{background:rgba(148,163,184,.14);border-color:var(--line2)}
.btn.small{width:auto;padding:8px 13px;font-size:13px;border-radius:10px}
.btn[disabled]{opacity:.6;cursor:not-allowed}
.alert{margin:0 0 16px;padding:11px 13px;border-radius:12px;font-size:13.5px;border:1px solid rgba(255,122,138,.35);background:rgba(255,122,138,.1);color:#ffc0c8}
.alert.ok{border-color:rgba(74,222,156,.35);background:rgba(74,222,156,.1);color:#b8f5d8}
.divider{display:flex;align-items:center;gap:12px;margin:18px 0;color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.12em}
.divider:before,.divider:after{content:"";height:1px;flex:1;background:var(--line)}
.btn.github{color:#fff;background:#1f2430;border-color:rgba(255,255,255,.14)}
.btn.github:hover{background:#2a3140}
.alt{margin:18px 0 0;text-align:center;font-size:14px;color:var(--muted)}
.foot{margin-top:20px;font-size:12.5px;color:#6f7d9c;text-align:center}
.foot a{color:#93a6cf}
.muted{color:var(--muted)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.app-head{display:flex;gap:14px;align-items:center;margin-bottom:18px}
.app-icon{width:50px;height:50px;flex:none;border-radius:15px;display:grid;place-items:center;font-weight:800;font-size:20px;color:#04101f;background:linear-gradient(135deg,#8ab4ff,#38e1d6)}
.app-head h1{margin:0 0 2px;font-size:21px}
.app-head .sub{margin:0;font-size:13px}
.account-pill{display:flex;align-items:center;gap:12px;padding:12px 14px;border-radius:14px;background:rgba(148,163,184,.07);border:1px solid var(--line);margin-bottom:20px}
.avatar{width:38px;height:38px;flex:none;border-radius:50%;display:grid;place-items:center;font-weight:800;color:#06101f;font-size:16px}
.avatar.big{width:64px;height:64px;font-size:26px}
.account-pill small{display:block;font-size:11px;color:var(--muted);line-height:1.2}
.account-pill b{display:block;font-size:14px;line-height:1.3;word-break:break-word}
.account-pill .uname{display:block;font-size:12px;color:var(--muted);line-height:1.3}
.account-pill .linklike{margin-left:auto;background:none;border:0;color:var(--accent);font-size:12.5px;cursor:pointer;padding:6px 4px;text-align:right;flex:none}
.account-pill .linklike:hover{text-decoration:underline}
.scopes{list-style:none;margin:0 0 18px;padding:0;display:flex;flex-direction:column;gap:9px}
.scopes li{display:flex;gap:11px;align-items:flex-start;padding:11px 13px;border-radius:13px;background:rgba(148,163,184,.06);border:1px solid var(--line)}
.scopes .tick{width:22px;height:22px;flex:none;border-radius:50%;display:grid;place-items:center;background:rgba(74,222,156,.14);color:var(--ok);font-size:12px;font-weight:800;margin-top:1px}
.scopes b{display:block;font-size:13.5px}
.scopes span{display:block;font-size:12.5px;color:var(--muted)}
.hint{font-size:12.5px;color:var(--muted);margin:0 0 18px}
.hint.ok{color:#8ff0c4}
.hint.err{color:#ffb0ba}
.decision{display:flex;gap:10px}
.decision .btn{flex:1}
.profile-head{display:flex;align-items:center;gap:16px;margin-bottom:22px}
.profile-head h1{margin:0 0 3px;font-size:23px;word-break:break-word}
.profile-head .sub{margin:0}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;background:rgba(122,168,255,.14);color:#b9d0ff;border:1px solid rgba(122,168,255,.25);vertical-align:1px}
.facts{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:0 0 22px}
.facts>div{padding:12px 14px;border-radius:13px;background:rgba(148,163,184,.06);border:1px solid var(--line);min-width:0}
.facts dt{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:700;margin-bottom:3px}
.facts dd{margin:0;font-size:13.5px;word-break:break-word}
.section-line{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:22px 0 12px}
.section-line h2{margin:0}
.form-row{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.form-row .field{flex:1;min-width:180px;margin-bottom:0}
.form-row .btn{width:auto;flex:none}
.row{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}
.row .btn{width:auto;flex:1;min-width:150px}
.apps{display:flex;flex-direction:column;gap:9px}
.app-item{display:flex;align-items:center;gap:12px;padding:11px 13px;border-radius:13px;background:rgba(148,163,184,.06);border:1px solid var(--line)}
.app-item .app-mono{width:34px;height:34px;flex:none;border-radius:10px;display:grid;place-items:center;font-weight:800;font-size:14px;color:#04101f;background:linear-gradient(135deg,#8ab4ff,#38e1d6)}
.app-item b{display:block;font-size:13.5px}
.app-item small{display:block;font-size:11.5px;color:var(--muted)}
.app-item .btn{margin-left:auto;width:auto;flex:none;padding:7px 11px;font-size:12px}
.empty{padding:14px;text-align:center;color:var(--muted);font-size:13px;border:1px dashed var(--line2);border-radius:13px}
.error-code{font-size:12px;font-weight:800;letter-spacing:.18em;text-transform:uppercase;color:var(--accent);margin-bottom:8px}
@media (max-width:520px){.card{padding:22px 18px}.facts{grid-template-columns:1fr}.decision{flex-direction:column}.decision .btn{width:100%}.profile-head{align-items:flex-start}}
`;

function htmlPage({ title, description = 'Единый аккаунт R.B.O. для проектов rb-o.ru', body, script = '' }) {
  return `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#060913">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(description)}">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<style>${PAGE_CSS}</style>
</head>
<body>
${body}
${script ? `<script>${script}</script>` : ''}
</body>
</html>`;
}

function brandBlock() {
  return '<a class="brand" href="/"><span class="logo">R</span><span><b>R.B.O.</b><small>RainBallOrigins ID</small></span></a>';
}

function footerBlock() {
  return '<p class="foot">R.B.O. — RainBallOrigins · <a href="https://web.rb-o.ru/">web.rb-o.ru</a></p>';
}

function renderErrorPage(title, message, status = 400) {
  const body = `
<main class="wrap">
  ${brandBlock()}
  <section class="card">
    <div class="error-code">Ошибка ${escapeHtml(status)}</div>
    <h1>${escapeHtml(title)}</h1>
    <p class="sub">${escapeHtml(message)}</p>
    <a class="btn ghost" href="/">На главную</a>
  </section>
  ${footerBlock()}
</main>`;
  return html(htmlPage({ title: title + ' — R.B.O.', body }), status);
}

/* ------------------------------------------------------------------ */
/*  Страница входа                                                     */
/* ------------------------------------------------------------------ */

function renderLoginPage({ next, githubEnabled }) {
  const registerHref = '/register' + (next !== '/' ? '?next=' + encodeURIComponent(next) : '');
  const githubHref = '/auth/github/start?next=' + encodeURIComponent(next);
  const body = `
<main class="wrap">
  ${brandBlock()}
  <section class="card">
    <h1>Вход в аккаунт</h1>
    <p class="sub">Единый аккаунт для всех проектов на <b>rb-o.ru</b>.</p>
    <div id="err" class="alert" role="alert" hidden></div>
    <form id="form" data-next="${escapeHtml(next)}" novalidate>
      <div class="field">
        <label for="identifier">Логин или email</label>
        <input id="identifier" name="identifier" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" placeholder="username или mail@example.com" required>
      </div>
      <div class="field">
        <label for="password">Пароль</label>
        <span class="pw">
          <input id="password" name="password" type="password" autocomplete="current-password" placeholder="••••••••" required>
          <button type="button" class="pw-toggle" id="pwToggle" aria-label="Показать пароль">${EYE_ICON}</button>
        </span>
      </div>
      <button class="btn primary" id="submit" type="submit">Войти</button>
    </form>
    ${githubEnabled ? `<div class="divider">или</div><a class="btn github" href="${escapeHtml(githubHref)}">${GH_ICON}<span>Войти через GitHub</span></a>` : ''}
    <p class="alt">Нет аккаунта? <a href="${escapeHtml(registerHref)}">Создать аккаунт</a></p>
  </section>
  ${footerBlock()}
</main>`;
  const script = `
(function () {
  var form = document.getElementById('form');
  var errBox = document.getElementById('err');
  var btn = document.getElementById('submit');
  var next = form.getAttribute('data-next') || '/';
  var MSG = {
    invalid_credentials: 'Неверный логин или пароль',
    rate_limited: 'Слишком много попыток входа. Попробуйте через несколько минут.',
    invalid_request: 'Заполните все поля',
    github_denied: 'Вход через GitHub отменён',
    github_exchange: 'Не удалось получить доступ к GitHub. Попробуйте ещё раз.',
    github_user: 'Не удалось получить профиль GitHub. Попробуйте ещё раз.',
    github_disabled: 'Вход через GitHub не настроен',
    state_mismatch: 'Сессия входа устарела. Попробуйте ещё раз.',
    access_denied: 'Доступ отклонён'
  };
  function showError(msg) { errBox.textContent = msg; errBox.hidden = false; }
  function resetBtn() { btn.disabled = false; btn.textContent = 'Войти'; }
  var initial = new URLSearchParams(location.search).get('error');
  if (initial) showError(MSG[initial] || 'Не удалось войти. Попробуйте ещё раз.');
  form.addEventListener('submit', async function (e) {
    e.preventDefault();
    errBox.hidden = true;
    var identifier = document.getElementById('identifier').value.trim();
    var password = document.getElementById('password').value;
    if (!identifier || !password) { showError('Введите логин и пароль'); return; }
    btn.disabled = true;
    btn.textContent = 'Входим…';
    try {
      var res = await fetch('/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ identifier: identifier, password: password, next: next })
      });
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        showError(MSG[data.error] || data.error_description || 'Не удалось войти');
        resetBtn();
        return;
      }
      location.href = data.redirect || '/';
    } catch (err) {
      showError('Сеть недоступна. Попробуйте ещё раз.');
      resetBtn();
    }
  });
  var pw = document.getElementById('password');
  var toggle = document.getElementById('pwToggle');
  toggle.addEventListener('click', function () {
    var show = pw.type === 'password';
    pw.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-label', show ? 'Скрыть пароль' : 'Показать пароль');
  });
})();`;
  return htmlPage({ title: 'Вход — R.B.O.', body, script });
}

/* ------------------------------------------------------------------ */
/*  Страница регистрации                                               */
/* ------------------------------------------------------------------ */

function renderRegisterPage({ next, githubEnabled }) {
  const loginHref = '/login' + (next !== '/' ? '?next=' + encodeURIComponent(next) : '');
  const githubHref = '/auth/github/start?next=' + encodeURIComponent(next);
  const body = `
<main class="wrap">
  ${brandBlock()}
  <section class="card">
    <h1>Создать аккаунт</h1>
    <p class="sub">Один аккаунт R.B.O. — для всех проектов на <b>rb-o.ru</b>.</p>
    <div id="err" class="alert" role="alert" hidden></div>
    <form id="form" data-next="${escapeHtml(next)}" novalidate>
      <div class="field">
        <label for="username">Логин</label>
        <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="24" placeholder="например, rainball" required>
      </div>
      <div class="field">
        <label for="display_name">Отображаемое имя <span class="muted">(необязательно)</span></label>
        <input id="display_name" name="display_name" type="text" autocomplete="nickname" maxlength="40" placeholder="Как вас показывать">
      </div>
      <div class="field">
        <label for="email">Email <span class="muted">(необязательно)</span></label>
        <input id="email" name="email" type="email" autocomplete="email" maxlength="254" placeholder="mail@example.com">
      </div>
      <div class="field">
        <label for="password">Пароль</label>
        <span class="pw">
          <input id="password" name="password" type="password" autocomplete="new-password" minlength="8" maxlength="128" placeholder="Минимум 8 символов" required>
          <button type="button" class="pw-toggle" id="pwToggle" aria-label="Показать пароль">${EYE_ICON}</button>
        </span>
      </div>
      <div class="field">
        <label for="password2">Повторите пароль</label>
        <input id="password2" name="password2" type="password" autocomplete="new-password" maxlength="128" placeholder="Ещё раз" required>
      </div>
      <button class="btn primary" id="submit" type="submit">Создать аккаунт</button>
    </form>
    ${githubEnabled ? `<div class="divider">или</div><a class="btn github" href="${escapeHtml(githubHref)}">${GH_ICON}<span>Зарегистрироваться через GitHub</span></a>` : ''}
    <p class="alt">Уже есть аккаунт? <a href="${escapeHtml(loginHref)}">Войти</a></p>
  </section>
  ${footerBlock()}
</main>`;
  const script = `
(function () {
  var form = document.getElementById('form');
  var errBox = document.getElementById('err');
  var btn = document.getElementById('submit');
  var next = form.getAttribute('data-next') || '/';
  var MSG = {
    username_taken: 'Этот логин уже занят',
    email_taken: 'Этот email уже привязан к другому аккаунту',
    rate_limited: 'Слишком много попыток. Попробуйте позже.',
    state_mismatch: 'Сессия входа устарела. Попробуйте ещё раз.',
    github_denied: 'Регистрация через GitHub отменена',
    github_exchange: 'Не удалось получить доступ к GitHub. Попробуйте ещё раз.',
    github_user: 'Не удалось получить профиль GitHub. Попробуйте ещё раз.',
    github_disabled: 'Вход через GitHub не настроен'
  };
  function showError(msg) { errBox.textContent = msg; errBox.hidden = false; }
  function resetBtn() { btn.disabled = false; btn.textContent = 'Создать аккаунт'; }
  var initial = new URLSearchParams(location.search).get('error');
  if (initial) showError(MSG[initial] || 'Не удалось завершить регистрацию. Попробуйте ещё раз.');
  form.addEventListener('submit', async function (e) {
    e.preventDefault();
    errBox.hidden = true;
    var username = document.getElementById('username').value.trim().toLowerCase();
    var displayName = document.getElementById('display_name').value.trim();
    var email = document.getElementById('email').value.trim();
    var password = document.getElementById('password').value;
    var password2 = document.getElementById('password2').value;
    if (!/^[a-z0-9_]{3,24}$/.test(username)) { showError('Логин: 3–24 символа, только латинские буквы, цифры и «_»'); return; }
    if (password.length < 8) { showError('Пароль должен быть не короче 8 символов'); return; }
    if (password !== password2) { showError('Пароли не совпадают'); return; }
    btn.disabled = true;
    btn.textContent = 'Создаём аккаунт…';
    try {
      var res = await fetch('/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({ username: username, display_name: displayName, email: email, password: password, next: next })
      });
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        showError(MSG[data.error] || data.error_description || 'Не удалось создать аккаунт');
        resetBtn();
        return;
      }
      location.href = data.redirect || '/';
    } catch (err) {
      showError('Сеть недоступна. Попробуйте ещё раз.');
      resetBtn();
    }
  });
  var pw = document.getElementById('password');
  var toggle = document.getElementById('pwToggle');
  toggle.addEventListener('click', function () {
    var show = pw.type === 'password';
    pw.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-label', show ? 'Скрыть пароль' : 'Показать пароль');
  });
})();`;
  return htmlPage({ title: 'Регистрация — R.B.O.', body, script });
}

/* ------------------------------------------------------------------ */
/*  Страница согласия (OAuth authorize)                                */
/* ------------------------------------------------------------------ */

function renderConsentPage({ client, user, scope, csrf, returnTo, redirectHost }) {
  const scopes = String(scope).split(/\s+/).filter(Boolean);
  const items = scopes.map(s => {
    const info = SCOPE_LABELS[s] || [s, ''];
    return `<li><span class="tick">✓</span><div><b>${escapeHtml(info[0])}</b><span>${escapeHtml(info[1])}</span></div></li>`;
  }).join('');
  const name = user.display_name || user.username;
  const host = redirectHost || 'приложение';
  const body = `
<main class="wrap">
  ${brandBlock()}
  <section class="card">
    <div class="app-head">
      <div class="app-icon">${escapeHtml(initialOf(client.name))}</div>
      <div>
        <h1>${escapeHtml(client.name)}</h1>
        <p class="sub">${escapeHtml(client.description || 'Запрашивает доступ к аккаунту R.B.O.')}</p>
      </div>
    </div>
    <div class="account-pill">
      <span class="avatar" style="background:${avatarColor(user.id)}">${escapeHtml(initialOf(name))}</span>
      <div>
        <small>Вы вошли как</small>
        <b>${escapeHtml(name)}</b>
        <span class="uname">@${escapeHtml(user.username)}</span>
      </div>
      <button type="button" class="linklike" id="switchBtn" data-return="${escapeHtml(returnTo)}">Другой аккаунт</button>
    </div>
    <p class="hint" style="margin-bottom:10px;color:var(--text);font-weight:600">Приложение запрашивает:</p>
    <ul class="scopes">${items}</ul>
    <p class="hint">После подтверждения вы вернётесь на <b>${escapeHtml(host)}</b>. Приложение получит одноразовый код, а доступ к данным можно отозвать в личном кабинете.</p>
    <form method="POST" action="/oauth/authorize" class="decision">
      <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
      <button class="btn primary" name="decision" value="allow" type="submit">Разрешить</button>
      <button class="btn ghost" name="decision" value="deny" type="submit">Отклонить</button>
    </form>
    <p class="alt"><a href="/">Ваш аккаунт R.B.O.</a></p>
  </section>
  ${footerBlock()}
</main>`;
  const script = `
(function () {
  var btn = document.getElementById('switchBtn');
  if (!btn) return;
  btn.addEventListener('click', async function () {
    btn.disabled = true;
    try {
      await fetch('/api/logout', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    } catch (e) {}
    var back = btn.getAttribute('data-return') || '/';
    location.href = '/login?next=' + encodeURIComponent(back);
  });
})();`;
  return htmlPage({ title: 'Доступ к аккаунту — R.B.O.', body, script });
}

/* ------------------------------------------------------------------ */
/*  Личный кабинет                                                     */
/* ------------------------------------------------------------------ */

async function consentsHtml(env, user) {
  const prefix = 'consent:' + user.id + ':';
  const keys = await listAllKeys(env, prefix);
  const items = [];
  for (const key of keys) {
    const rec = await kvGetJson(env, key);
    if (!rec) continue;
    const cid = key.slice(prefix.length);
    const client = await getClient(env, cid);
    items.push({
      cid,
      name: client ? client.name : cid,
      scopes: Array.isArray(rec.scopes) ? rec.scopes : [],
      granted_at: rec.granted_at || 0
    });
  }
  items.sort((a, b) => b.granted_at - a.granted_at);
  if (!items.length) {
    return '<div class="empty">Пока нет подключённых приложений. Когда вы войдёте в проект через R.B.O., он появится здесь.</div>';
  }
  return '<div class="apps">' + items.map(it =>
    '<div class="app-item">' +
      '<div class="app-mono">' + escapeHtml(initialOf(it.name)) + '</div>' +
      '<div><b>' + escapeHtml(it.name) + '</b><small>' +
        escapeHtml(it.scopes.join(' · ') || 'доступ') +
        (it.granted_at ? ' · с ' + escapeHtml(formatDate(it.granted_at)) : '') +
      '</small></div>' +
      '<button type="button" class="btn ghost revoke-btn" data-client="' + escapeHtml(it.cid) + '">Отозвать</button>' +
    '</div>'
  ).join('') + '</div>';
}

async function renderProfilePage({ env, user }) {
  const name = user.display_name || user.username;
  const isLocal = !!(user.password_hash && (user.provider || 'local') === 'local');
  const emailHtml = user.email
    ? escapeHtml(user.email) + (user.email_verified ? ' <span class="badge">подтверждён</span>' : '')
    : '<span class="muted">не указан</span>';
  const providerHtml = user.provider === 'github'
    ? 'GitHub' + (user.github_login ? ' · @' + escapeHtml(user.github_login) : '')
    : 'R.B.O.';
  const appsHtml = await consentsHtml(env, user);
  const body = `
<main class="wrap">
  ${brandBlock()}
  <section class="card wide">
    <div class="profile-head">
      <span class="avatar big" style="background:${avatarColor(user.id)}">${escapeHtml(initialOf(name))}</span>
      <div>
        <h1 id="displayName">${escapeHtml(name)}</h1>
        <p class="sub">@${escapeHtml(user.username)} · <span class="badge">${providerHtml}</span></p>
      </div>
    </div>
    <dl class="facts">
      <div><dt>ID пользователя</dt><dd class="mono">${escapeHtml(user.id)}</dd></div>
      <div><dt>Email</dt><dd>${emailHtml}</dd></div>
      <div><dt>Аккаунт создан</dt><dd>${escapeHtml(formatDate(user.created_at))}</dd></div>
      <div><dt>Вход</dt><dd>${escapeHtml(providerHtml)}</dd></div>
    </dl>

    <div class="section-line"><h2>Профиль</h2></div>
    <form id="nameForm" class="form-row" novalidate>
      <div class="field">
        <label for="nameInput">Отображаемое имя</label>
        <input id="nameInput" type="text" maxlength="40" value="${escapeHtml(name)}" autocomplete="nickname">
      </div>
      <button class="btn ghost small" type="submit" id="nameBtn">Сохранить</button>
    </form>
    <p id="nameStatus" class="hint" role="status" hidden style="margin:10px 0 0"></p>

    ${isLocal ? `
    <div class="section-line"><h2>Смена пароля</h2></div>
    <form id="pwForm" novalidate>
      <div class="form-row" style="margin-bottom:10px">
        <div class="field">
          <label for="currentPw">Текущий пароль</label>
          <input id="currentPw" type="password" autocomplete="current-password" maxlength="128">
        </div>
        <div class="field">
          <label for="newPw">Новый пароль</label>
          <input id="newPw" type="password" autocomplete="new-password" maxlength="128" placeholder="Минимум 8 символов">
        </div>
      </div>
      <button class="btn ghost small" type="submit" id="pwBtn">Сменить пароль</button>
    </form>
    <p id="pwStatus" class="hint" role="status" hidden style="margin:10px 0 0"></p>
    ` : ''}

    <div class="row">
      <button class="btn ghost" id="logoutBtn" type="button">Выйти</button>
      <button class="btn ghost" id="logoutAllBtn" type="button">Выйти на всех устройствах</button>
    </div>
    <p class="hint" style="margin:12px 0 0">«Выйти на всех устройствах» также отзывает токены всех приложений R.B.O.</p>
  </section>

  <section class="card wide">
    <div class="section-line" style="margin-top:0"><h2>Подключённые приложения</h2></div>
    <div id="apps">${appsHtml}</div>
    <p class="hint" style="margin:12px 0 0">Отзыв доступа удаляет сохранённое согласие и отзывает выданные приложению токены.</p>
  </section>

  <p class="foot"><a href="https://web.rb-o.ru/">Портал R.B.O.</a> · <a href="https://web.rb-o.ru/">web.rb-o.ru</a></p>
</main>`;
  const script = `
(function () {
  function setStatus(el, msg, ok) {
    el.textContent = msg;
    el.hidden = false;
    el.className = 'hint ' + (ok ? 'ok' : 'err');
  }
  async function call(method, url, body) {
    var res = await fetch(url, {
      method: method,
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body || {})
    });
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      var e = new Error(data.error_description || 'Что-то пошло не так');
      e.code = data.error;
      throw e;
    }
    return data;
  }

  var logoutBtn = document.getElementById('logoutBtn');
  logoutBtn.addEventListener('click', async function () {
    logoutBtn.disabled = true;
    try { await call('POST', '/api/logout', {}); } catch (e) {}
    location.href = '/login';
  });

  var logoutAllBtn = document.getElementById('logoutAllBtn');
  logoutAllBtn.addEventListener('click', async function () {
    if (!confirm('Выйти на всех устройствах? Все приложения потребуют повторный вход.')) return;
    logoutAllBtn.disabled = true;
    try {
      await call('POST', '/api/logout-all', {});
      location.href = '/login';
    } catch (e) {
      logoutAllBtn.disabled = false;
      alert(e.message);
    }
  });

  var nameForm = document.getElementById('nameForm');
  var nameInput = document.getElementById('nameInput');
  var nameBtn = document.getElementById('nameBtn');
  var nameStatus = document.getElementById('nameStatus');
  nameForm.addEventListener('submit', async function (e) {
    e.preventDefault();
    nameStatus.hidden = true;
    var value = nameInput.value.trim();
    if (!value) { setStatus(nameStatus, 'Имя не может быть пустым', false); return; }
    nameBtn.disabled = true;
    try {
      var data = await call('PATCH', '/api/me', { display_name: value });
      document.getElementById('displayName').textContent = data.user.display_name;
      setStatus(nameStatus, 'Имя сохранено', true);
    } catch (err) {
      setStatus(nameStatus, err.message, false);
    }
    nameBtn.disabled = false;
  });

  var pwForm = document.getElementById('pwForm');
  if (pwForm) {
    var pwBtn = document.getElementById('pwBtn');
    var pwStatus = document.getElementById('pwStatus');
    pwForm.addEventListener('submit', async function (e) {
      e.preventDefault();
      pwStatus.hidden = true;
      var cur = document.getElementById('currentPw').value;
      var nw = document.getElementById('newPw').value;
      if (!cur || !nw) { setStatus(pwStatus, 'Заполните оба поля', false); return; }
      if (nw.length < 8) { setStatus(pwStatus, 'Новый пароль должен быть не короче 8 символов', false); return; }
      pwBtn.disabled = true;
      try {
        await call('POST', '/api/password', { current_password: cur, new_password: nw });
        document.getElementById('currentPw').value = '';
        document.getElementById('newPw').value = '';
        setStatus(pwStatus, 'Пароль изменён', true);
      } catch (err) {
        setStatus(pwStatus, err.message, false);
      }
      pwBtn.disabled = false;
    });
  }

  var appsBox = document.getElementById('apps');
  appsBox.addEventListener('click', async function (e) {
    var btn = e.target.closest('.revoke-btn');
    if (!btn) return;
    var cid = btn.getAttribute('data-client');
    btn.disabled = true;
    try {
      await call('POST', '/api/consents/revoke', { client_id: cid });
      var item = btn.closest('.app-item');
      if (item) item.remove();
      if (!appsBox.querySelector('.app-item')) {
        appsBox.innerHTML = '<div class="empty">Пока нет подключённых приложений. Когда вы войдёте в проект через R.B.O., он появится здесь.</div>';
      }
    } catch (err) {
      btn.disabled = false;
      alert(err.message);
    }
  });
})();`;
  return htmlPage({ title: 'Личный кабинет — R.B.O.', body, script });
}

/* ------------------------------------------------------------------ */
/*  Обработчики: регистрация / вход / выход / профиль                  */
/* ------------------------------------------------------------------ */

function sessionCookieHeaders(token, maxAge, request, env, extra = {}) {
  return { 'Set-Cookie': buildSessionCookie(token, maxAge, request, env), ...extra };
}

async function bumpRate(env, key, ttl) {
  const cur = await kvGetJson(env, key);
  const now = Date.now();
  const count = cur && cur.reset_at > now ? (cur.count || 0) + 1 : 1;
  await kvPutJson(env, key, { count, reset_at: now + ttl * 1000 }, { expirationTtl: ttl });
}

async function handleRegister(request, env, forceJson) {
  const { params, isJson } = await readParams(request);
  const wantsJson = forceJson || isJson;
  const next = safeNext(params.get('next') || '/');
  const fail = (code, message, status = 400) => {
    if (wantsJson) return jsonCors({ error: code, error_description: message, redirect: next }, status, request, env);
    return redirectTo('/register?error=' + encodeURIComponent(code), 303);
  };
  if (!isSameSiteRequest(request, env)) return fail('invalid_request', 'Запрос с недопустимого источника', 403);

  const username = String(params.get('username') || '').trim().toLowerCase();
  const displayNameRaw = String(params.get('display_name') || '').trim().replace(/[\u0000-\u001f\u007f]/g, '');
  const email = String(params.get('email') || '').trim().toLowerCase();
  const password = String(params.get('password') || '');

  if (!USERNAME_RE.test(username)) {
    return fail('invalid_request', 'Логин: 3–24 символа, только латинские буквы, цифры и «_»');
  }
  if (RESERVED_USERNAMES.has(username)) {
    return fail('invalid_request', 'Этот логин зарезервирован');
  }
  if (displayNameRaw.length > 40) {
    return fail('invalid_request', 'Отображаемое имя — не длиннее 40 символов');
  }
  if (email && (email.length > 254 || !EMAIL_RE.test(email))) {
    return fail('invalid_request', 'Некорректный email');
  }
  if (password.length < 8 || password.length > 128) {
    return fail('invalid_request', 'Пароль должен быть от 8 до 128 символов');
  }
  if (await usernameExists(env, username)) {
    return fail('username_taken', 'Этот логин уже занят', 409);
  }
  if (email) {
    const existingEmail = await kv(env).get('email:' + email);
    if (existingEmail) return fail('email_taken', 'Этот email уже привязан к другому аккаунту', 409);
  }

  const passwordHash = await hashPassword(password);
  const now = nowIso();
  const user = {
    id: 'u_' + randomToken(9),
    username,
    display_name: displayNameRaw || username,
    email: email || null,
    email_verified: false,
    provider: 'local',
    password_hash: passwordHash,
    created_at: now,
    updated_at: now
  };

  // На всякий случай перепроверяем гонку до записи.
  if (await usernameExists(env, username)) {
    return fail('username_taken', 'Этот логин уже занят', 409);
  }
  await kv(env).put('user:' + username, JSON.stringify(user));
  await kv(env).put('uid:' + user.id, username);
  if (email) await kv(env).put('email:' + email, username);

  const session = await createSession(env, user.id, request);
  const headers = sessionCookieHeaders(session.token, session.maxAge, request, env);
  if (wantsJson) {
    return jsonCors(
      { ok: true, user: publicUser(user, { includeEmail: true, includeProvider: true }), redirect: next },
      201,
      request,
      env,
      headers
    );
  }
  return redirectTo(next, 303, headers);
}

async function handleLogin(request, env, forceJson) {
  const { params, isJson } = await readParams(request);
  const wantsJson = forceJson || isJson;
  const next = safeNext(params.get('next') || '/');
  const fail = (code, message, status = 400) => {
    if (wantsJson) return jsonCors({ error: code, error_description: message, redirect: next }, status, request, env);
    return redirectTo('/login?error=' + encodeURIComponent(code) + '&next=' + encodeURIComponent(next), 303);
  };
  if (!isSameSiteRequest(request, env)) return fail('invalid_request', 'Запрос с недопустимого источника', 403);

  const identifier = String(params.get('identifier') || params.get('username') || params.get('email') || '')
    .trim().toLowerCase();
  const password = String(params.get('password') || '');
  if (!identifier || !password) return fail('invalid_request', 'Укажите логин и пароль');
  if (password.length > 200) return fail('invalid_credentials', 'Неверный логин или пароль', 401);

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const idHash = await sha256b64url(identifier);
  const ipHash = await sha256b64url(ip);
  const now = Date.now();
  const [rlId, rlIp] = await Promise.all([
    kvGetJson(env, 'rl:lid:' + idHash),
    kvGetJson(env, 'rl:lip:' + ipHash)
  ]);
  if ((rlId && rlId.reset_at > now && rlId.count >= 10) || (rlIp && rlIp.reset_at > now && rlIp.count >= 40)) {
    return fail('rate_limited', 'Слишком много попыток входа. Попробуйте через несколько минут.', 429);
  }

  const user = await findUserByIdentifier(env, identifier);
  let ok = false;
  if (user && user.password_hash) {
    ok = await verifyPassword(password, user.password_hash);
  } else {
    await verifyPassword(password, DUMMY_PASSWORD_HASH);
  }
  if (!ok) {
    await Promise.all([
      bumpRate(env, 'rl:lid:' + idHash, 600),
      bumpRate(env, 'rl:lip:' + ipHash, 600)
    ]);
    return fail('invalid_credentials', 'Неверный логин или пароль', 401);
  }

  await kv(env).delete('rl:lid:' + idHash).catch(() => {});
  const session = await createSession(env, user.id, request);
  const headers = sessionCookieHeaders(session.token, session.maxAge, request, env);
  if (wantsJson) {
    return jsonCors(
      { ok: true, user: publicUser(user, { includeEmail: true, includeProvider: true }), redirect: next },
      200,
      request,
      env,
      headers
    );
  }
  return redirectTo(next, 303, headers);
}

async function handleLogout(request, env, forceJson) {
  const { isJson } = await readParams(request).catch(() => ({ isJson: false }));
  const wantsJson = forceJson || isJson;
  if (!isSameSiteRequest(request, env)) {
    return jsonCors({ error: 'invalid_request', error_description: 'Недопустимый источник запроса' }, 403, request, env);
  }
  const cookies = parseCookies(request);
  const token = cookies[SESSION_COOKIE];
  if (token) {
    const sid = await sha256b64url(token);
    await kv(env).delete('sess:' + sid);
  }
  const headers = { 'Set-Cookie': clearSessionCookie(request, env) };
  if (wantsJson) return jsonCors({ ok: true }, 200, request, env, headers);
  return redirectTo('/login', 303, headers);
}

async function handleLogoutAll(request, env) {
  if (!isSameSiteRequest(request, env)) {
    return jsonCors({ error: 'invalid_request', error_description: 'Недопустимый источник запроса' }, 403, request, env);
  }
  const session = await getAuthSession(request, env);
  if (!session) return jsonCors({ error: 'unauthorized', error_description: 'Требуется вход' }, 401, request, env);
  await deleteAllUserSessions(env, session.user.id);
  await revokeAllUserTokens(env, session.user.id);
  return jsonCors({ ok: true }, 200, request, env, { 'Set-Cookie': clearSessionCookie(request, env) });
}

async function handleMe(request, env) {
  if (request.method === 'PATCH') {
    if (!isSameSiteRequest(request, env)) {
      return jsonCors({ error: 'invalid_request', error_description: 'Недопустимый источник запроса' }, 403, request, env);
    }
    const session = await getAuthSession(request, env);
    if (!session) return jsonCors({ error: 'unauthorized', error_description: 'Требуется вход' }, 401, request, env);
    const { params } = await readParams(request);
    const displayName = String(params.get('display_name') || '').trim().replace(/[\u0000-\u001f\u007f]/g, '');
    if (!displayName) {
      return jsonCors({ error: 'invalid_request', error_description: 'Имя не может быть пустым' }, 400, request, env);
    }
    if (displayName.length > 40) {
      return jsonCors({ error: 'invalid_request', error_description: 'Имя — не длиннее 40 символов' }, 400, request, env);
    }
    const user = { ...session.user, display_name: displayName, updated_at: nowIso() };
    await kv(env).put('user:' + user.username, JSON.stringify(user));
    return jsonCors({ ok: true, user: publicUser(user, { includeEmail: true, includeProvider: true }) }, 200, request, env);
  }

  const session = await getAuthSession(request, env);
  if (session) {
    return jsonCors(
      { authenticated: true, user: publicUser(session.user, { includeEmail: true, includeProvider: true }) },
      200, request, env
    );
  }
  const bearer = await getBearerAuth(request, env);
  if (bearer) {
    return jsonCors({ authenticated: true, user: userInfoForScope(bearer.user, bearer.record.scope) }, 200, request, env);
  }
  return jsonCors({ authenticated: false, user: null, error: 'unauthorized' }, 401, request, env);
}

async function handleSessionApi(request, env) {
  const session = await getAuthSession(request, env);
  if (!session) return jsonCors({ authenticated: false, user: null }, 200, request, env);
  return jsonCors(
    { authenticated: true, user: publicUser(session.user, { includeEmail: true, includeProvider: true }) },
    200, request, env
  );
}

async function handlePasswordChange(request, env) {
  if (!isSameSiteRequest(request, env)) {
    return jsonCors({ error: 'invalid_request', error_description: 'Недопустимый источник запроса' }, 403, request, env);
  }
  const session = await getAuthSession(request, env);
  if (!session) return jsonCors({ error: 'unauthorized', error_description: 'Требуется вход' }, 401, request, env);
  const { params } = await readParams(request);
  const currentPassword = String(params.get('current_password') || '');
  const newPassword = String(params.get('new_password') || '');
  const user = session.user;
  if (!user.password_hash) {
    return jsonCors({ error: 'invalid_request', error_description: 'У аккаунта нет пароля (вход через GitHub)' }, 400, request, env);
  }
  if (newPassword.length < 8 || newPassword.length > 128) {
    return jsonCors({ error: 'invalid_request', error_description: 'Новый пароль должен быть от 8 до 128 символов' }, 400, request, env);
  }
  const ok = await verifyPassword(currentPassword, user.password_hash);
  if (!ok) {
    return jsonCors({ error: 'invalid_credentials', error_description: 'Текущий пароль указан неверно' }, 400, request, env);
  }
  const updated = { ...user, password_hash: await hashPassword(newPassword), updated_at: nowIso() };
  await kv(env).put('user:' + user.username, JSON.stringify(updated));
  return jsonCors({ ok: true }, 200, request, env);
}

async function handleConsentsList(request, env) {
  const session = await getAuthSession(request, env);
  if (!session) return jsonCors({ error: 'unauthorized', error_description: 'Требуется вход' }, 401, request, env);
  const prefix = 'consent:' + session.user.id + ':';
  const keys = await listAllKeys(env, prefix);
  const consents = [];
  for (const key of keys) {
    const rec = await kvGetJson(env, key);
    if (!rec) continue;
    consents.push({ client_id: key.slice(prefix.length), scopes: rec.scopes || [], granted_at: rec.granted_at || null });
  }
  return jsonCors({ consents }, 200, request, env);
}

async function handleConsentRevoke(request, env) {
  if (!isSameSiteRequest(request, env)) {
    return jsonCors({ error: 'invalid_request', error_description: 'Недопустимый источник запроса' }, 403, request, env);
  }
  const session = await getAuthSession(request, env);
  if (!session) return jsonCors({ error: 'unauthorized', error_description: 'Требуется вход' }, 401, request, env);
  const { params } = await readParams(request);
  const clientId = String(params.get('client_id') || '');
  if (!clientId) return jsonCors({ error: 'invalid_request', error_description: 'Не указан client_id' }, 400, request, env);
  await kv(env).delete('consent:' + session.user.id + ':' + clientId);
  await revokeUserClientTokens(env, session.user.id, clientId);
  return jsonCors({ ok: true }, 200, request, env);
}

/* ------------------------------------------------------------------ */
/*  OAuth 2.0: /oauth/authorize                                        */
/* ------------------------------------------------------------------ */

async function issueAuthCodeAndRedirect(env, { client, redirectUri, scope, state, codeChallenge, user }) {
  const code = randomToken(32);
  const now = Date.now();
  await kvPutJson(
    env,
    'code:' + await sha256b64url(code),
    {
      client_id: client.client_id,
      redirect_uri: redirectUri,
      user_id: user.id,
      scope,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      created_at: now,
      expires_at: now + CODE_TTL * 1000
    },
    { expirationTtl: CODE_TTL }
  );
  const back = new URL(redirectUri);
  back.searchParams.set('code', code);
  if (state) back.searchParams.set('state', state);
  return redirectTo(back.toString(), 302);
}

function buildRedirectError(redirectUri, state, error, description) {
  const back = new URL(redirectUri);
  back.searchParams.set('error', error);
  if (description) back.searchParams.set('error_description', description);
  if (state) back.searchParams.set('state', state);
  return redirectTo(back.toString(), 302);
}

async function handleAuthorizeGet(request, env) {
  const url = new URL(request.url);
  const p = url.searchParams;
  const clientId = p.get('client_id') || '';
  const redirectUri = p.get('redirect_uri') || '';
  const responseType = p.get('response_type') || '';
  const state = p.get('state') || '';
  const scopeRaw = p.get('scope') || '';
  const codeChallenge = p.get('code_challenge') || '';
  const codeChallengeMethod = p.get('code_challenge_method') || '';
  const promptRaw = p.get('prompt') || '';
  const prompts = promptRaw.split(/\s+/).filter(Boolean);
  const promptNone = prompts.includes('none');
  const promptLogin = prompts.includes('login');
  const promptConsent = prompts.includes('consent');

  const rawClient = await getClient(env, clientId);
  if (!rawClient) {
    return renderErrorPage('Неизвестное приложение', 'Параметр client_id не соответствует ни одному зарегистрированному приложению R.B.O.', 400);
  }
  const client = rawClient;
  if (!isRedirectUriAllowed(client, redirectUri)) {
    return renderErrorPage('Некорректный redirect_uri', 'Адрес возврата не зарегистрирован для приложения «' + client.name + '».', 400);
  }
  if (responseType !== 'code') {
    return buildRedirectError(redirectUri, state, 'unsupported_response_type', 'Поддерживается только response_type=code');
  }
  const scope = parseScope(scopeRaw, client);
  if (!scope) {
    return buildRedirectError(redirectUri, state, 'invalid_scope', 'Запрошены недоступные разрешения');
  }
  if (!codeChallenge || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
    return buildRedirectError(redirectUri, state, 'invalid_request', 'Требуется PKCE code_challenge (S256)');
  }
  if (codeChallengeMethod !== 'S256') {
    return buildRedirectError(redirectUri, state, 'invalid_request', 'Поддерживается только code_challenge_method=S256');
  }
  if (promptNone && (promptLogin || promptConsent)) {
    return buildRedirectError(redirectUri, state, 'invalid_request', 'prompt=none нельзя комбинировать с login или consent');
  }

  const session = await getAuthSession(request, env);
  if (!session) {
    if (promptNone) return buildRedirectError(redirectUri, state, 'login_required', 'Требуется вход в аккаунт');
    // prompt=login без сессии не нужен: после входа не требуем повторный вход.
    let nextPath = url.pathname + url.search;
    if (promptLogin) {
      const clean = new URL(url.toString());
      clean.searchParams.delete('prompt');
      nextPath = clean.pathname + clean.search;
    }
    return redirectTo('/login?next=' + encodeURIComponent(nextPath), 302);
  }

  // prompt=login — принудительный повторный вход: убираем prompt из next, чтобы не зациклиться.
  if (promptLogin) {
    const nextUrl = new URL(url.toString());
    nextUrl.searchParams.delete('prompt');
    return redirectTo('/login?reauth=1&next=' + encodeURIComponent(nextUrl.pathname + nextUrl.search), 302);
  }

  const existingConsent = await kvGetJson(env, 'consent:' + session.user.id + ':' + client.client_id);
  const needed = scope.split(' ');
  const granted = existingConsent && Array.isArray(existingConsent.scopes) ? existingConsent.scopes : [];
  const autoApprove = !promptConsent && needed.every(s => granted.includes(s));

  if (autoApprove) {
    return issueAuthCodeAndRedirect(env, {
      client, redirectUri, scope, state, codeChallenge, user: session.user
    });
  }
  if (promptNone) {
    return buildRedirectError(redirectUri, state, 'consent_required', 'Требуется подтверждение доступа');
  }

  const csrf = randomToken(24);
  await kvPutJson(
    env,
    'csrf:' + await sha256b64url(csrf),
    {
      sid: session.sid,
      client_id: client.client_id,
      redirect_uri: redirectUri,
      scope,
      state,
      code_challenge: codeChallenge,
      created_at: Date.now()
    },
    { expirationTtl: CSRF_TTL }
  );
  let redirectHost = 'приложение';
  try {
    redirectHost = new URL(redirectUri).host;
  } catch (e) {}
  return html(renderConsentPage({
    client,
    user: session.user,
    scope,
    csrf,
    returnTo: url.pathname + url.search,
    redirectHost
  }));
}

async function handleAuthorizeDecision(request, env) {
  const { params } = await readParams(request);
  const csrf = String(params.get('csrf') || '');
  const decision = String(params.get('decision') || '');
  if (!csrf) return renderErrorPage('Некорректный запрос', 'Не передан токен подтверждения. Вернитесь в приложение и попробуйте снова.', 400);

  const csrfKey = 'csrf:' + await sha256b64url(csrf);
  const rec = await kvGetJson(env, csrfKey);
  await kv(env).delete(csrfKey);
  if (!rec || !rec.created_at || rec.created_at + CSRF_TTL * 1000 < Date.now()) {
    return renderErrorPage('Запрос устарел', 'Срок действия запроса истёк. Вернитесь в приложение и попробуйте снова.', 400);
  }

  const session = await getAuthSession(request, env);
  if (!session || !timingSafeEqualStr(session.sid, rec.sid || '')) {
    return renderErrorPage('Требуется вход', 'Сессия входа не найдена. Войдите заново и повторите попытку.', 401);
  }

  const rawClient = await getClient(env, rec.client_id);
  if (!rawClient || !isRedirectUriAllowed(rawClient, rec.redirect_uri)) {
    return renderErrorPage('Ошибка приложения', 'Приложение больше не зарегистрировано или адрес возврата изменился.', 400);
  }
  const client = rawClient;

  if (decision !== 'allow') {
    const back = new URL(rec.redirect_uri);
    back.searchParams.set('error', 'access_denied');
    back.searchParams.set('error_description', 'Доступ отклонён пользователем');
    if (rec.state) back.searchParams.set('state', rec.state);
    return redirectTo(back.toString(), 302);
  }

  const scope = parseScope(rec.scope, client) || rec.scope;
  await saveConsent(env, session.user.id, client.client_id, scope);
  return issueAuthCodeAndRedirect(env, {
    client,
    redirectUri: rec.redirect_uri,
    scope,
    state: rec.state,
    codeChallenge: rec.code_challenge,
    user: session.user
  });
}

/* ------------------------------------------------------------------ */
/*  OAuth 2.0: /oauth/token, /oauth/revoke, /oauth/introspect, userinfo */
/* ------------------------------------------------------------------ */

async function handleToken(request, env) {
  const cors = corsHeaders(request, env);
  if (request.method !== 'POST') {
    return oauthError('invalid_request', 'Используйте метод POST', 405, { ...cors, Allow: 'POST' });
  }
  const { params } = await readParams(request);
  const authRes = await authenticateClient(request, env, params);
  if (authRes.error) {
    return oauthError(authRes.error, authRes.description, 401, {
      ...cors,
      'WWW-Authenticate': 'Basic realm="rbo", charset="UTF-8"'
    });
  }
  const client = authRes.client;
  const grantType = params.get('grant_type') || '';

  if (grantType === 'authorization_code') {
    const code = params.get('code') || '';
    const redirectUri = params.get('redirect_uri') || '';
    const verifier = params.get('code_verifier') || '';
    if (!code || !redirectUri || !verifier) {
      return oauthError('invalid_request', 'Нужны code, redirect_uri и code_verifier', 400, cors);
    }
    const codeKey = 'code:' + await sha256b64url(code);
    const rec = await kvGetJson(env, codeKey);
    if (!rec) return oauthError('invalid_grant', 'Код недействителен или уже использован', 400, cors);
    await kv(env).delete(codeKey); // одноразовый код — удаляем при любой попытке использования
    if (!rec.expires_at || rec.expires_at < Date.now()) {
      return oauthError('invalid_grant', 'Срок действия кода истёк', 400, cors);
    }
    if (rec.client_id !== client.client_id) {
      return oauthError('invalid_grant', 'Код выдан другому приложению', 400, cors);
    }
    if (rec.redirect_uri !== redirectUri) {
      return oauthError('invalid_grant', 'redirect_uri не совпадает с использованным при получении кода', 400, cors);
    }
    if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) {
      return oauthError('invalid_grant', 'Некорректный code_verifier', 400, cors);
    }
    const computed = await sha256b64url(verifier);
    if (!timingSafeEqualStr(computed, rec.code_challenge || '')) {
      return oauthError('invalid_grant', 'PKCE-проверка не пройдена', 400, cors);
    }
    const user = await getUserById(env, rec.user_id);
    if (!user) return oauthError('invalid_grant', 'Пользователь не найден', 400, cors);
    const tokens = await issueTokens(env, { user, client, scope: rec.scope });
    return json(tokens, 200, { ...cors, Pragma: 'no-cache' });
  }

  if (grantType === 'refresh_token') {
    const refreshToken = params.get('refresh_token') || '';
    if (!refreshToken) return oauthError('invalid_request', 'Не указан refresh_token', 400, cors);
    const refreshHash = await sha256b64url(refreshToken);
    const rec = await kvGetJson(env, 'refresh:' + refreshHash);
    if (!rec || rec.client_id !== client.client_id) {
      return oauthError('invalid_grant', 'refresh_token недействителен', 400, cors);
    }
    if (!rec.expires_at || rec.expires_at < Date.now()) {
      await deleteRefreshToken(env, rec.user_id, refreshHash);
      return oauthError('invalid_grant', 'Срок действия refresh_token истёк', 400, cors);
    }
    await deleteRefreshToken(env, rec.user_id, refreshHash); // ротация refresh-токена
    const user = await getUserById(env, rec.user_id);
    if (!user) return oauthError('invalid_grant', 'Пользователь не найден', 400, cors);

    let scope = rec.scope;
    const requestedScope = params.get('scope');
    if (requestedScope) {
      const narrowed = parseScope(requestedScope, client);
      if (!narrowed) return oauthError('invalid_scope', 'Запрошены недоступные разрешения', 400, cors);
      const orig = new Set(String(rec.scope || '').split(/\s+/).filter(Boolean));
      const req = narrowed.split(/\s+/).filter(Boolean);
      if (!req.every(s => orig.has(s))) {
        return oauthError('invalid_scope', 'Нельзя расширить scope при обновлении токена', 400, cors);
      }
      scope = narrowed;
    }
    const tokens = await issueTokens(env, { user, client, scope });
    return json(tokens, 200, { ...cors, Pragma: 'no-cache' });
  }

  return oauthError('unsupported_grant_type', 'Поддерживаются authorization_code и refresh_token', 400, cors);
}

async function handleRevoke(request, env) {
  const cors = corsHeaders(request, env);
  if (request.method !== 'POST') {
    return oauthError('invalid_request', 'Используйте метод POST', 405, { ...cors, Allow: 'POST' });
  }
  const { params } = await readParams(request);
  const authRes = await authenticateClient(request, env, params);
  if (authRes.error) {
    return oauthError(authRes.error, authRes.description, 401, {
      ...cors,
      'WWW-Authenticate': 'Basic realm="rbo", charset="UTF-8"'
    });
  }
  const client = authRes.client;
  const token = params.get('token') || '';
  if (token) {
    const hash = await sha256b64url(token);
    const access = await kvGetJson(env, 'access:' + hash);
    if (access && access.client_id === client.client_id) {
      await deleteAccessToken(env, access.user_id, hash);
    }
    const refresh = await kvGetJson(env, 'refresh:' + hash);
    if (refresh && refresh.client_id === client.client_id) {
      await deleteRefreshToken(env, refresh.user_id, hash);
    }
  }
  return json({}, 200, cors);
}

async function handleIntrospect(request, env) {
  const cors = corsHeaders(request, env);
  if (request.method !== 'POST') {
    return oauthError('invalid_request', 'Используйте метод POST', 405, { ...cors, Allow: 'POST' });
  }
  const { params } = await readParams(request);
  const authRes = await authenticateClient(request, env, params);
  if (authRes.error) {
    return oauthError(authRes.error, authRes.description, 401, {
      ...cors,
      'WWW-Authenticate': 'Basic realm="rbo", charset="UTF-8"'
    });
  }
  const client = authRes.client;
  const token = params.get('token') || '';
  if (!token) return json({ active: false }, 200, cors);
  const rec = await kvGetJson(env, 'access:' + await sha256b64url(token));
  if (!rec || rec.client_id !== client.client_id || (rec.expires_at && rec.expires_at < Date.now())) {
    return json({ active: false }, 200, cors);
  }
  const user = await getUserById(env, rec.user_id);
  const out = {
    active: true,
    scope: rec.scope,
    client_id: rec.client_id,
    sub: rec.user_id,
    token_type: 'Bearer',
    exp: Math.floor(rec.expires_at / 1000),
    iat: Math.floor(rec.created_at / 1000),
    iss: originOf(request, env)
  };
  if (user) out.username = user.username;
  return json(out, 200, cors);
}

async function handleUserinfo(request, env) {
  if (request.method !== 'GET' && request.method !== 'POST') {
    return jsonCors({ error: 'invalid_request', error_description: 'Используйте GET или POST' }, 405, request, env, { Allow: 'GET, POST' });
  }
  const bearer = await getBearerAuth(request, env);
  if (!bearer) {
    return jsonCors(
      { error: 'invalid_token', error_description: 'Требуется действующий Bearer-токен' },
      401, request, env,
      { 'WWW-Authenticate': 'Bearer error="invalid_token"' }
    );
  }
  return jsonCors(userInfoForScope(bearer.user, bearer.record.scope), 200, request, env);
}

function oauthMetadata(request, env) {
  const issuer = originOf(request, env);
  return {
    issuer,
    authorization_endpoint: issuer + '/oauth/authorize',
    token_endpoint: issuer + '/oauth/token',
    userinfo_endpoint: issuer + '/oauth/userinfo',
    revocation_endpoint: issuer + '/oauth/revoke',
    introspection_endpoint: issuer + '/oauth/introspect',
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: SUPPORTED_SCOPES,
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
    subject_types_supported: ['public'],
    claims_supported: ['sub', 'id', 'username', 'preferred_username', 'name', 'display_name', 'avatar_color', 'email', 'email_verified']
  };
}

/* ------------------------------------------------------------------ */
/*  GitHub OAuth (опционально)                                         */
/* ------------------------------------------------------------------ */

function githubEnabled(env) {
  return !!(env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET);
}

async function pickUsername(env, base) {
  let clean = String(base || '').toLowerCase().replace(/[^a-z0-9_]/g, '_').replace(/_+/g, '_').replace(/^_+|_+$/g, '');
  if (clean.length < 3) clean = 'gh_' + (clean || 'user');
  clean = clean.slice(0, 20);
  if (RESERVED_USERNAMES.has(clean)) clean = 'gh_' + clean.slice(0, 17);
  const candidates = [clean];
  for (let i = 0; i < 8; i++) {
    const suffix = String(Math.floor(Math.random() * 900) + 100);
    candidates.push((clean + '_' + suffix).slice(0, 24));
  }
  for (const c of candidates) {
    if (USERNAME_RE.test(c) && !(await usernameExists(env, c))) return c;
  }
  return 'gh_' + randomToken(8).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 12);
}

async function handleGithubStart(request, env) {
  if (!githubEnabled(env)) {
    return renderErrorPage('GitHub-вход не настроен', 'Задайте переменные GITHUB_CLIENT_ID и GITHUB_CLIENT_SECRET в настройках Worker.', 404);
  }
  const url = new URL(request.url);
  const next = safeNext(url.searchParams.get('next') || '/');
  const state = randomToken(24);
  await kvPutJson(env, 'ghstate:' + state, { next, created_at: Date.now() }, { expirationTtl: 600 });
  const origin = originOf(request, env);
  const gh = new URL('https://github.com/login/oauth/authorize');
  gh.searchParams.set('client_id', env.GITHUB_CLIENT_ID);
  gh.searchParams.set('redirect_uri', origin + '/auth/github/callback');
  gh.searchParams.set('scope', 'read:user user:email');
  gh.searchParams.set('state', state);
  gh.searchParams.set('allow_signup', 'true');
  return redirectTo(gh.toString(), 302);
}

async function handleGithubCallback(request, env) {
  if (!githubEnabled(env)) {
    return redirectTo('/login?error=github_disabled', 302);
  }
  const url = new URL(request.url);
  const code = url.searchParams.get('code');
  const state = url.searchParams.get('state');
  const ghError = url.searchParams.get('error');
  if (ghError) {
    const mapped = ghError === 'access_denied' ? 'github_denied' : 'github_exchange';
    return redirectTo('/login?error=' + mapped, 302);
  }
  if (!code || !state) return redirectTo('/login?error=invalid_request', 302);

  const stateKey = 'ghstate:' + state;
  const saved = await kvGetJson(env, stateKey);
  if (saved) await kv(env).delete(stateKey);
  if (!saved || !saved.created_at || saved.created_at + 600000 < Date.now()) {
    return redirectTo('/login?error=state_mismatch', 302);
  }

  const origin = originOf(request, env);
  let tokenData = {};
  try {
    const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': 'rbo-auth'
      },
      body: JSON.stringify({
        client_id: env.GITHUB_CLIENT_ID,
        client_secret: env.GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: origin + '/auth/github/callback'
      })
    });
    tokenData = await tokenRes.json().catch(() => ({}));
  } catch (e) {
    return redirectTo('/login?error=github_exchange', 302);
  }
  if (!tokenData || !tokenData.access_token) return redirectTo('/login?error=github_exchange', 302);

  const ghHeaders = {
    Authorization: 'Bearer ' + tokenData.access_token,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'rbo-auth'
  };
  let ghUser;
  try {
    const ghRes = await fetch('https://api.github.com/user', { headers: ghHeaders });
    if (!ghRes.ok) return redirectTo('/login?error=github_user', 302);
    ghUser = await ghRes.json();
  } catch (e) {
    return redirectTo('/login?error=github_user', 302);
  }
  if (!ghUser || !ghUser.id) return redirectTo('/login?error=github_user', 302);

  let email = null;
  let emailVerified = false;
  try {
    const emRes = await fetch('https://api.github.com/user/emails', { headers: ghHeaders });
    if (emRes.ok) {
      const list = await emRes.json();
      if (Array.isArray(list)) {
        const primary = list.find(e => e && e.primary && e.verified) || list.find(e => e && e.verified);
        if (primary && primary.email) {
          email = String(primary.email).toLowerCase();
          emailVerified = true;
        }
      }
    }
  } catch (e) {
    // необязательный шаг
  }

  const ghId = String(ghUser.id);
  let username = await kv(env).get('gh:' + ghId);
  let user = username ? await kvGetJson(env, 'user:' + username) : null;

  if (!user) {
    // Привязываем GitHub только к аккаунту с уже подтверждённым тем же email
    // (неподтверждённый локальный email может быть занят кем угодно — так делать нельзя).
    if (email && emailVerified) {
      const linkedName = await kv(env).get('email:' + email);
      if (linkedName) {
        const candidate = await kvGetJson(env, 'user:' + linkedName);
        if (candidate && candidate.email_verified && !candidate.github_id) {
          user = {
            ...candidate,
            github_id: ghId,
            github_login: ghUser.login || null,
            updated_at: nowIso()
          };
          await kv(env).put('user:' + user.username, JSON.stringify(user));
          username = user.username;
        }
      }
    }
    if (!user) {
      const newUsername = await pickUsername(env, ghUser.login || ('gh_' + ghId));
      const now = nowIso();
      const displayName = String(ghUser.name || ghUser.login || newUsername).trim().slice(0, 40) || newUsername;
      user = {
        id: 'u_' + randomToken(9),
        username: newUsername,
        display_name: displayName,
        email: email || null,
        email_verified: !!(email && emailVerified),
        provider: 'github',
        password_hash: null,
        github_id: ghId,
        github_login: ghUser.login || null,
        created_at: now,
        updated_at: now
      };
      await kv(env).put('user:' + user.username, JSON.stringify(user));
      await kv(env).put('uid:' + user.id, user.username);
      // email-указатель не перезаписываем: он может принадлежать другому (неподтверждённому) аккаунту.
      if (user.email && !(await kv(env).get('email:' + user.email))) {
        await kv(env).put('email:' + user.email, user.username);
      }
      username = user.username;
    }
    await kv(env).put('gh:' + ghId, username);
  }

  const session = await createSession(env, user.id, request);
  return redirectTo(safeNext(saved.next || '/'), 302, {
    'Set-Cookie': buildSessionCookie(session.token, session.maxAge, request, env)
  });
}

/* ------------------------------------------------------------------ */
/*  Администрирование OAuth-клиентов (ADMIN_TOKEN)                     */
/* ------------------------------------------------------------------ */

function checkAdmin(request, env) {
  if (!env.ADMIN_TOKEN) {
    return json({ error: 'admin_disabled', error_description: 'Переменная ADMIN_TOKEN не задана в настройках Worker' }, 404);
  }
  const header = request.headers.get('Authorization') || '';
  const m = /^Bearer\s+(.+)$/i.exec(header);
  if (!m || !timingSafeEqualStr(m[1].trim(), String(env.ADMIN_TOKEN))) {
    return json({ error: 'unauthorized', error_description: 'Неверный или отсутствующий ADMIN_TOKEN' }, 401);
  }
  return null;
}

function publicClientInfo(c) {
  return {
    client_id: c.client_id,
    name: c.name,
    description: c.description,
    homepage: c.homepage,
    redirect_uris: c.redirect_uris,
    public: c.public,
    scopes: c.scopes
  };
}

async function handleAdminListClients(request, env) {
  const denied = checkAdmin(request, env);
  if (denied) return denied;
  const clients = [];
  for (const id of Object.keys(DEFAULT_CLIENTS)) {
    const c = await getClient(env, id);
    if (c) clients.push({ ...publicClientInfo(c), builtin: true });
  }
  const keys = await listAllKeys(env, 'client:');
  for (const key of keys) {
    const raw = await kvGetJson(env, key);
    if (!raw) continue;
    const c = await withSecretHash(raw);
    if (DEFAULT_CLIENTS[c.client_id]) continue;
    clients.push({ ...publicClientInfo(c), builtin: false });
  }
  return json({ clients }, 200);
}

async function handleAdminCreateClient(request, env) {
  const denied = checkAdmin(request, env);
  if (denied) return denied;
  const body = await request.json().catch(() => null);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return json({ error: 'invalid_request', error_description: 'Ожидается JSON-объект' }, 400);
  }
  const clientId = String(body.client_id || '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9_-]{1,39}$/.test(clientId)) {
    return json({ error: 'invalid_request', error_description: 'client_id: 2–40 символов, a-z, 0-9, «_», «-»' }, 400);
  }
  if (DEFAULT_CLIENTS[clientId] || (await kvGetJson(env, 'client:' + clientId))) {
    return json({ error: 'client_exists', error_description: 'Клиент с таким client_id уже существует' }, 409);
  }
  const name = String(body.name || '').trim().slice(0, 80);
  if (!name) return json({ error: 'invalid_request', error_description: 'Укажите name приложения' }, 400);
  const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
  if (!redirectUris.length || !redirectUris.every(isValidRedirectUriForRegistration)) {
    return json({
      error: 'invalid_request',
      error_description: 'redirect_uris: непустой массив https-адресов (или http://localhost) без #, логина и пароля'
    }, 400);
  }
  const isPublic = body.public !== false;
  let secret = null;
  let secretHash = null;
  if (!isPublic) {
    if (body.secret !== undefined && body.secret !== null && String(body.secret).length > 0) {
      secret = String(body.secret);
      if (secret.length < 16) {
        return json({ error: 'invalid_request', error_description: 'client_secret должен быть не короче 16 символов' }, 400);
      }
    } else {
      secret = randomToken(32);
    }
    secretHash = await hashSecret(secret);
  }
  const scopes = (Array.isArray(body.scopes) ? body.scopes : SUPPORTED_SCOPES)
    .map(String)
    .filter(s => SUPPORTED_SCOPES.includes(s));
  const record = {
    client_id: clientId,
    name,
    description: String(body.description || '').slice(0, 240),
    homepage: String(body.homepage || '').slice(0, 300),
    redirect_uris: [...new Set(redirectUris.map(String))],
    public: isPublic,
    secret_hash: secretHash,
    scopes: scopes.length ? scopes : SUPPORTED_SCOPES.slice()
  };
  await kvPutJson(env, 'client:' + clientId, record);
  const normalized = normalizeClient(record);
  const out = { client: { ...publicClientInfo(normalized), builtin: false } };
  if (secret) {
    out.client_secret = secret;
    out.warning = 'client_secret показывается один раз — сохраните его сейчас';
  }
  return json(out, 201);
}

async function handleAdminDeleteClient(request, env, clientId) {
  const denied = checkAdmin(request, env);
  if (denied) return denied;
  if (DEFAULT_CLIENTS[clientId]) {
    return json({ error: 'invalid_request', error_description: 'Встроенных клиентов удалить нельзя' }, 400);
  }
  const existing = await kvGetJson(env, 'client:' + clientId);
  if (!existing) return json({ error: 'not_found', error_description: 'Клиент не найден' }, 404);
  await kv(env).delete('client:' + clientId);
  return json({ ok: true }, 200);
}

/* ------------------------------------------------------------------ */
/*  Роутер                                                             */
/* ------------------------------------------------------------------ */

async function dispatch(request, env) {
  if (!env || !env.AUTH_KV) {
    return json(
      { error: 'server_error', error_description: 'KV namespace AUTH_KV не привязан к Worker' },
      500
    );
  }

  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  let method = request.method.toUpperCase();
  if (method === 'HEAD') method = 'GET';
  const host = url.hostname.toLowerCase();
  const cors = corsHeaders(request, env);

  // Всё работает только по HTTPS: Secure-cookie и crypto.subtle в браузере
  // доступны лишь в защищённом контексте. 308 сохраняет метод и тело запроса.
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (!isLocal) {
    const xfp = (request.headers.get('X-Forwarded-Proto') || '').toLowerCase();
    const cfVisitor = request.headers.get('CF-Visitor') || '';
    const looksHttp =
      url.protocol === 'http:' ||
      xfp === 'http' ||
      /"scheme"\s*:\s*"http"/i.test(cfVisitor);
    if (looksHttp) {
      return redirectTo('https://' + url.host + url.pathname + url.search, 308);
    }
  }

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: cors });
  }

  // Опционально: если воркер повесить ещё и на rb-o.ru / www.rb-o.ru — редирект на портал.
  if (
    method === 'GET' &&
    (host === 'rb-o.ru' || host === 'www.rb-o.ru') &&
    !path.startsWith('/api/') &&
    !path.startsWith('/oauth/')
  ) {
    return redirectTo('https://web.rb-o.ru' + url.pathname + url.search, 301);
  }

  if (path === '/favicon.svg' && method === 'GET') {
    return new Response(FAVICON_SVG, {
      headers: {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'Cache-Control': 'public, max-age=86400',
        'X-Content-Type-Options': 'nosniff'
      }
    });
  }
  if (path === '/favicon.ico' && method === 'GET') {
    return new Response(null, { status: 204 });
  }
  if (path === '/health' && method === 'GET') {
    return json({ ok: true, service: 'rbo-auth', time: nowIso() });
  }

  /* ---------- HTML-страницы ---------- */

  if (method === 'GET' && (path === '/' || path === '/account')) {
    const session = await getAuthSession(request, env);
    if (!session) return redirectTo('/login', 302);
    return html(await renderProfilePage({ env, user: session.user }));
  }

  if (method === 'GET' && path === '/login') {
    const next = safeNext(url.searchParams.get('next') || '/');
    const reauth = url.searchParams.get('reauth') === '1';
    const session = await getAuthSession(request, env);
    if (session && !reauth) return redirectTo(next, 302);
    return html(renderLoginPage({ next, githubEnabled: githubEnabled(env) }));
  }

  if (method === 'GET' && path === '/register') {
    const next = safeNext(url.searchParams.get('next') || '/');
    const session = await getAuthSession(request, env);
    if (session) return redirectTo(next, 302);
    return html(renderRegisterPage({ next, githubEnabled: githubEnabled(env) }));
  }

  /* ---------- Аутентификация ---------- */

  if (method === 'POST' && (path === '/login' || path === '/api/login')) {
    return handleLogin(request, env, path === '/api/login');
  }
  if (method === 'POST' && (path === '/register' || path === '/api/register')) {
    return handleRegister(request, env, path === '/api/register');
  }
  if (method === 'POST' && (path === '/logout' || path === '/api/logout')) {
    return handleLogout(request, env, path === '/api/logout');
  }
  if (method === 'POST' && path === '/api/logout-all') return handleLogoutAll(request, env);
  if (method === 'POST' && path === '/api/password') return handlePasswordChange(request, env);
  if (method === 'GET' && path === '/api/session') return handleSessionApi(request, env);
  if ((method === 'GET' || method === 'PATCH') && path === '/api/me') return handleMe(request, env);
  if (method === 'GET' && path === '/api/consents') return handleConsentsList(request, env);
  if (method === 'POST' && path === '/api/consents/revoke') return handleConsentRevoke(request, env);

  if (method === 'GET' && path === '/api/config') {
    const issuer = originOf(request, env);
    return jsonCors({
      issuer,
      github_enabled: githubEnabled(env),
      registration_enabled: true,
      authorization_endpoint: issuer + '/oauth/authorize',
      token_endpoint: issuer + '/oauth/token',
      userinfo_endpoint: issuer + '/oauth/userinfo'
    }, 200, request, env);
  }

  /* ---------- OAuth 2.0 ---------- */

  if (method === 'GET' && path === '/oauth/authorize') return handleAuthorizeGet(request, env);
  if (method === 'POST' && path === '/oauth/authorize') return handleAuthorizeDecision(request, env);
  if (path === '/oauth/token') return handleToken(request, env);
  if (path === '/oauth/revoke') return handleRevoke(request, env);
  if (path === '/oauth/introspect') return handleIntrospect(request, env);
  if (path === '/oauth/userinfo') return handleUserinfo(request, env);
  if (method === 'GET' && (path === '/.well-known/oauth-authorization-server' || path === '/.well-known/openid-configuration')) {
    return jsonCors(oauthMetadata(request, env), 200, request, env);
  }

  /* ---------- GitHub OAuth ---------- */

  if (method === 'GET' && (path === '/auth/github/start' || path === '/oauth/github/start')) {
    return handleGithubStart(request, env);
  }
  if (method === 'GET' && (path === '/auth/github/callback' || path === '/oauth/github/callback')) {
    return handleGithubCallback(request, env);
  }

  /* ---------- Администрирование клиентов ---------- */

  if (path === '/api/admin/clients' && method === 'GET') return handleAdminListClients(request, env);
  if (path === '/api/admin/clients' && method === 'POST') return handleAdminCreateClient(request, env);
  const adminDelete = /^\/api\/admin\/clients\/([a-z0-9][a-z0-9_-]{0,39})$/.exec(path);
  if (adminDelete && method === 'DELETE') return handleAdminDeleteClient(request, env, adminDelete[1]);

  /* ---------- 404 ---------- */

  if (method === 'GET') {
    return renderErrorPage('Страница не найдена', 'Такой страницы на сервере R.B.O. нет.', 404);
  }
  return jsonCors({ error: 'not_found', error_description: 'Маршрут не найден' }, 404, request, env);
}

export default {
  async fetch(request, env, ctx) {
    try {
      const response = await dispatch(request, env || {});
      if (request.method.toUpperCase() === 'HEAD' && response.body) {
        return new Response(null, { status: response.status, headers: response.headers });
      }
      return response;
    } catch (err) {
      console.error('RBO auth worker error:', err);
      return json(
        { error: 'server_error', error_description: 'Внутренняя ошибка сервера' },
        500
      );
    }
  }
};

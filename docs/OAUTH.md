# R.B.O. OAuth 2.0 — документация

`login.rb-o.ru` — одновременно **OAuth 2.0 Authorization Server** для приложений экосистемы `*.rb-o.ru` и **единый аккаунт (SSO)** с формой входа. Один воркер `workers/worker.js` + KV `AUTH_KV`, без wrangler.

- Issuer: `https://login.rb-o.ru`
- Discovery: `https://login.rb-o.ru/.well-known/oauth-authorization-server`
- Поток: **Authorization Code + PKCE (S256)**, для публичных SPA-клиентов без `client_secret`.
- Токены непрозрачные (не JWT), профиль — через `/oauth/userinfo`.

```
Браузер              Приложение (bord.rb-o.ru)         login.rb-o.ru (Worker)            KV
   │                          │                                │                          │
   │ клик «Войти»             │                                │                          │
   │─────────────────────────>│ auth.login(): PKCE + state     │                          │
   │ 302 /oauth/authorize     │                                │                          │
   │──────────────────────────────────────────────────────────>│ проверка client/redirect │
   │                                                          │ нет сессии → /login      │
   │                          │                                │─────────────────────────>│
   │ 302 redirect_uri?code=…&state=…                          │ code (SHA-256), TTL 5 мин│
   │<──────────────────────────────────────────────────────────│─────────────────────────>│
   │ fetch POST /oauth/token (code + code_verifier)           │                          │
   │──────────────────────────────────────────────────────────>│ проверка PKCE, выдача    │
   │                          │                                │ access + refresh (30 дн) │
   │<──────────────────────────────────────────────────────────│─────────────────────────>│
   │ fetch GET /oauth/userinfo (Bearer)                       │                          │
   │──────────────────────────────────────────────────────────>│ sub, username, name, …   │
```

## 1. Быстрый старт: SDK `RBOAuth`

Подключите `rbo-auth.js` (лежит в `web/rbo-auth.js`, без зависимостей и сборки):

```html
<script src="rbo-auth.js"></script>
<script>
  const auth = RBOAuth.create({
    clientId: 'bord',                      // client_id приложения
    redirectUri: 'https://bord.rb-o.ru/',  // точно как в настройках клиента
    scope: 'openid profile email',         // необязательно, это значение по умолчанию
    issuer: 'https://login.rb-o.ru'        // необязательно
  });

  // Разбирает ?code=…&state=… после возврата с login.rb-o.ru,
  // обновляет истёкший access-токен, подтягивает профиль.
  const { user, error } = await auth.init();

  auth.onChange((user) => {
    // user: { sub, id, username, preferred_username, display_name, name, avatar_color, email, email_verified } | null
  });

  // Войти (редирект на login.rb-o.ru):
  auth.login();

  // Выйти локально + отозвать refresh-токен + завершить SSO-сессию:
  await auth.logout();            // auth.logout({ sso: false }) — не трогать SSO-сессию
</script>
```

### API SDK

| Метод | Описание |
| --- | --- |
| `RBOAuth.create(options)` | Создаёт экземпляр. `clientId` обязателен; `redirectUri` по умолчанию `location.origin + '/'`; `scope` по умолчанию `openid profile email`; `issuer` по умолчанию `https://login.rb-o.ru`. |
| `await auth.init()` | Вызывать один раз при загрузке страницы. Возвращает `{ user, error }`. Обрабатывает callback, чистит URL, обновляет токены, загружает профиль. |
| `auth.login(opts?)` | Генерирует PKCE (`code_verifier`, `S256`), сохраняет `state` в `sessionStorage` и уводит на `/oauth/authorize`. `opts.prompt` — `login` / `consent` / `none`. |
| `await auth.logout(opts?)` | Удаляет токены из `localStorage`, отзывает refresh-токен (`/oauth/revoke`), по умолчанию завершает SSO-сессию (`POST /api/logout` с cookie). `opts.sso = false` — оставить SSO-сессию. |
| `await auth.refresh()` | Принудительно обновить токены по refresh-токену. |
| `auth.getUser()` / `auth.isAuthenticated()` | Текущий профиль / статус. |
| `auth.onChange(fn)` | Подписка на изменения (возвращает функцию отписки). |

Где хранятся данные: токены и профиль — в `localStorage` под ключом `rbo_auth_v1:<clientId>`, промежуточный `state`/`code_verifier` — в `sessionStorage` (`rbo_auth_v1:pending:<clientId>`). Для статического SPA это стандартный компромисс; не выводите пользовательский ввод через `innerHTML`, чтобы исключить XSS-кражу токенов.

## 2. Ручной поток (без SDK)

### 2.1. PKCE

```js
const b64url = (bytes) => btoa(String.fromCharCode(...bytes))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

const verifier = b64url(crypto.getRandomValues(new Uint8Array(48))); // 43–128 символов
const challenge = b64url(new Uint8Array(
  await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
));
const state = b64url(crypto.getRandomValues(new Uint8Array(24)));
```

### 2.2. Авторизация

```
GET https://login.rb-o.ru/oauth/authorize
  ?response_type=code
  &client_id=bord
  &redirect_uri=https%3A%2F%2Fbord.rb-o.ru%2F
  &scope=openid%20profile%20email
  &state=<state>
  &code_challenge=<challenge>
  &code_challenge_method=S256
```

- Если пользователь не вошёл — редирект на `/login?next=...` (после входа вернётся обратно).
- Если согласие на этот набор scope уже выдано — код выдаётся сразу (редирект на `redirect_uri?code=...&state=...`).
- Иначе показывается страница согласия; после «Разрешить» — редирект с `code` и `state`.

Параметры:

| Параметр | Обязателен | Примечание |
| --- | --- | --- |
| `response_type` | да | только `code` |
| `client_id` | да | один из зарегистрированных клиентов |
| `redirect_uri` | да | должен точно совпадать с зарегистрированным (для loopback-клиентов допускается любой порт) |
| `scope` | нет | по умолчанию `openid profile`; допустимые: `openid`, `profile`, `email` |
| `state` | рекомендуется | возвращается без изменений |
| `code_challenge` | да | base64url(SHA-256(verifier)), 43–128 символов `[A-Za-z0-9_-]` |
| `code_challenge_method` | да | только `S256` |
| `prompt` | нет | `login` (перелогин), `consent` (всегда показывать согласие), `none` (без UI: ошибки `login_required` / `consent_required`) |

Ошибки, возникшие **после** проверки `client_id` и `redirect_uri`, возвращаются на `redirect_uri`: `error`, `error_description`, `state`. Ошибки с неизвестным клиентом или незарегистрированным `redirect_uri` показываются страницей 400 (редиректить нельзя).

### 2.3. Обмен кода на токены

```http
POST https://login.rb-o.ru/oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=<code>
&redirect_uri=https%3A%2F%2Fbord.rb-o.ru%2F
&client_id=bord
&code_verifier=<verifier>
```

Ответ `200`:

```json
{
  "access_token": "…",
  "token_type": "Bearer",
  "expires_in": 3600,
  "refresh_token": "…",
  "scope": "openid profile email"
}
```

Особенности: код одноразовый (удаляется при первой попытке использования), живёт 5 минут; при неверном `code_verifier` код всё равно сгорает. `redirect_uri` обязателен и должен совпадать с использованным в `/oauth/authorize`.

Обновление токенов (refresh-токен **ротируется** — старый становится недействителен):

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token
&refresh_token=<refresh_token>
&client_id=bord
&scope=openid%20profile
```

`scope` можно только сузить. Новый ответ содержит новую пару `access_token` + `refresh_token`.

### 2.4. Профиль

```http
GET https://login.rb-o.ru/oauth/userinfo
Authorization: Bearer <access_token>
```

| Scope | Поля ответа |
| --- | --- |
| всегда | `sub` (= id пользователя) |
| `profile` | `id`, `username`, `preferred_username`, `display_name`, `name`, `avatar_color` |
| `email` | `email`, `email_verified` |

`avatar_color` — CSS-цвет вида `hsl(210 72% 62%)`, удобно для аватарки с первой буквой имени.

### 2.5. Отзыв и интроспекция

```http
POST /oauth/revoke
Content-Type: application/x-www-form-urlencoded

token=<access или refresh>
&token_type_hint=refresh_token
&client_id=bord
```

Всегда `200 {}` (даже если токен уже недействителен). Токен удаляется, только если он принадлежит этому `client_id`.

```http
POST /oauth/introspect
Content-Type: application/x-www-form-urlencoded

token=<access_token>
&client_id=bord
```

Ответ: `{ "active": true, "scope": "...", "client_id": "bord", "sub": "u_...", "username": "...", "token_type": "Bearer", "exp": 176..., "iat": 176..., "iss": "https://login.rb-o.ru" }` либо `{ "active": false }`.

### 2.6. Аутентификация конфиденциальных клиентов

Публичные клиенты (`public: true`, все встроенные) передают только `client_id`. Конфиденциальный клиент (созданный через админ-API с `"public": false`) обязан передать `client_secret`:

- `Authorization: Basic base64(client_id:client_secret)` или
- поля `client_id` + `client_secret` в теле запроса.

Неверный/отсутствующий секрет → `401 {"error":"invalid_client"}` (проверка происходит до обращения к коду/токену).

## 3. Аккаунт-API (SSO)

Все ответы JSON, если не указано иное. `POST /login`, `/register`, `/logout` понимают и JSON, и `application/x-www-form-urlencoded`; варианты `/api/login`, `/api/register`, `/api/logout` всегда отвечают JSON.

| Метод и путь | Назначение |
| --- | --- |
| `POST /login` | Вход по `identifier` (логин или email) + `password`, опционально `next`. Устанавливает cookie `rbo_session`. JSON-ответ: `{ ok, user, redirect }`. |
| `POST /register` | `username` (3–24, `a-z0-9_`), `password` (8–128), опционально `display_name`, `email`, `next`. `201` + cookie. |
| `POST /logout` | Удаляет текущую сессию и очищает cookie. |
| `GET /api/session` | `{ authenticated, user }` по cookie (удобно для тихой проверки входа с `credentials: 'include'`). |
| `GET /api/me` | Профиль по cookie (полный) или по `Authorization: Bearer` (с учётом scope). |
| `PATCH /api/me` | `{ display_name }` — изменить отображаемое имя (нужна cookie-сессия). |
| `POST /api/password` | `{ current_password, new_password }` — смена пароля (cookie-сессия, локальный аккаунт). |
| `POST /api/logout-all` | Завершить все сессии пользователя **и отозвать все выданные токены** приложений. |
| `GET /api/consents` | Список выданных согласий: `{ consents: [{ client_id, scopes, granted_at }] }`. |
| `POST /api/consents/revoke` | `{ client_id }` — удалить согласие и отозвать токены этого приложения. |
| `GET /api/config` | `{ issuer, github_enabled, registration_enabled, authorization_endpoint, token_endpoint, userinfo_endpoint }`. |

Cookie: `rbo_session=<token>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000; Domain=.rb-o.ru` (домен настраивается через `COOKIE_DOMAIN`).

CORS: разрешены `Origin` вида `https://*.rb-o.ru` и `http://localhost:<port>` / `http://127.0.0.1:<port>`, плюс список `EXTRA_ORIGINS`. Для разрешённых Origin возвращаются `Access-Control-Allow-Origin: <origin>` и `Access-Control-Allow-Credentials: true`.

## 4. Админ-API клиентов

Требуется заголовок `Authorization: Bearer <ADMIN_TOKEN>`. Если `ADMIN_TOKEN` не задан — маршруты отвечают `404 admin_disabled`.

### Список клиентов

```bash
curl https://login.rb-o.ru/api/admin/clients \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

### Создать клиента

```bash
# Публичный SPA-клиент (PKCE, без секрета)
curl -X POST https://login.rb-o.ru/api/admin/clients \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "client_id": "forum",
    "name": "Форум",
    "description": "Форум экосистемы rb-o.ru",
    "homepage": "https://forum.rb-o.ru/",
    "redirect_uris": ["https://forum.rb-o.ru/"],
    "scopes": ["openid", "profile", "email"]
  }'

# Конфиденциальный клиент (с secret; secret показывается один раз)
curl -X POST https://login.rb-o.ru/api/admin/clients \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "client_id": "bot-backend",
    "name": "Бот-бэкенд",
    "public": false,
    "redirect_uris": ["https://bot.rb-o.ru/callback"]
  }'
```

`redirect_uris`: `https://…` без `#`, логина и пароля; либо `http://localhost`, `http://127.0.0.1` (loopback). Если у клиента есть хотя бы один loopback-адрес, в `/oauth/authorize` для него принимается любой порт loopback.

`client_id`: 2–40 символов, `a-z0-9_-`, начинается с буквы/цифры. Встроенные клиенты (`web`, `bord`, `mafia`, `nephro`, `polsking`) заняты.

### Удалить клиента

```bash
curl -X DELETE https://login.rb-o.ru/api/admin/clients/forum \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

Встроенных клиентов удалить нельзя. Уже выданные токены удалённого клиента перестают работать при следующем обращении к `/oauth/token`/`/oauth/revoke`, но access-токены живут до истечения TTL; при необходимости отзовите их через `/oauth/revoke` заранее.

### Альтернатива: переменная `OAUTH_CLIENTS`

```json
{
  "forum": {
    "name": "Форум",
    "homepage": "https://forum.rb-o.ru/",
    "redirect_uris": ["https://forum.rb-o.ru/"],
    "scopes": ["openid", "profile", "email"]
  },
  "bot-backend": {
    "name": "Бот-бэкенд",
    "public": false,
    "secret": "длинный-секрет-не-короче-16-символов",
    "redirect_uris": ["https://bot.rb-o.ru/callback"]
  }
}
```

Клиенты из KV (`/api/admin/clients`) имеют приоритет над `OAUTH_CLIENTS`, которые в свою очередь перекрывают встроенных.

## 5. Вход через GitHub (опционально)

1. Создайте GitHub OAuth App: **Settings → Developer settings → OAuth Apps → New OAuth App**.
   - Homepage URL: `https://login.rb-o.ru/`
   - Authorization callback URL: `https://login.rb-o.ru/auth/github/callback`
2. В настройках воркера задайте `GITHUB_CLIENT_ID` и `GITHUB_CLIENT_SECRET`.
3. На страницах входа/регистрации появится кнопка «Войти через GitHub» (`/auth/github/start?next=…`).

Логика аккаунтов: GitHub-пользователь ищется по `gh:<github_id>`. При первом входе создаётся аккаунт R.B.O. с `provider: "github"` и уникальным `username` (из GitHub-логина). Привязка к существующему локальному аккаунту по email выполняется **только если** у аккаунта уже подтверждён email и GitHub вернул verified-email; неподтверждённые локальные email не используются для связывания (защита от захвата аккаунта).

## 6. Хранилище KV (`AUTH_KV`)

| Ключ | Значение | TTL |
| --- | --- | --- |
| `user:<username>` | запись пользователя | — |
| `uid:<id>` | username | — |
| `email:<email>` | username | — |
| `gh:<github_id>` | username | — |
| `sess:<sha256(cookie)>` | `{ user_id, created_at, expires_at, ua }` | 30 дней |
| `code:<sha256(code)>` | `{ client_id, redirect_uri, user_id, scope, code_challenge, expires_at }` | 5 минут |
| `access:<sha256(token)>` | `{ user_id, client_id, scope, created_at, expires_at }` | 1 час |
| `refresh:<sha256(token)>` | `{ user_id, client_id, scope, created_at, expires_at }` | 30 дней |
| `uaccess:<uid>:<sha256>` / `urefresh:<uid>:<sha256>` | индексы токенов пользователя | = TTL токена |
| `consent:<uid>:<client_id>` | `{ scopes, granted_at }` | 180 дней |
| `csrf:<sha256(token)>` | параметры запроса согласия | 10 минут |
| `ghstate:<state>` | `{ next, created_at }` | 10 минут |
| `client:<client_id>` | запись OAuth-клиента (с `secret_hash`) | — |
| `rl:lid:<sha256(identifier)>` / `rl:lip:<sha256(ip)>` | счётчики неудачных входов | 10 минут |

## 7. Коды ошибок

OAuth-эндпоинты (`/oauth/token`, `/oauth/revoke`, `/oauth/introspect`):

| `error` | HTTP | Когда |
| --- | --- | --- |
| `invalid_request` | 400 | не хватает параметров / неверный метод |
| `invalid_client` | 401 | неизвестный `client_id` или неверный `client_secret` |
| `invalid_grant` | 400 | код/refresh недействителен, истёк, использован, неверный `code_verifier`/`redirect_uri` |
| `invalid_scope` | 400 | недоступный scope или попытка расширить scope при refresh |
| `unsupported_grant_type` | 400 | не `authorization_code` и не `refresh_token` |
| `server_error` | 500 | внутренняя ошибка |

Ошибки на `redirect_uri` из `/oauth/authorize`: `unsupported_response_type`, `invalid_scope`, `invalid_request`, `login_required`, `consent_required`, `access_denied`.

Аккаунт-API: `invalid_request` (400), `invalid_credentials` (401/400), `unauthorized` (401), `username_taken` / `email_taken` (409), `rate_limited` (429), `invalid_request` (403 — недопустимый `Origin`).

## 8. Переменные окружения воркера

| Переменная | Обязательна | Описание |
| --- | --- | --- |
| `AUTH_KV` | да | KV binding (создать в Workers → Settings → Bindings). |
| `PUBLIC_ORIGIN` | нет | Внешний origin воркера (`https://login.rb-o.ru`). Если не задана — берётся из запроса. Нужна, если воркер открывают по другому адресу (например, `*.workers.dev`), а ссылки должны вести на `login.rb-o.ru`. |
| `COOKIE_DOMAIN` | нет | Домен cookie; по умолчанию `.rb-o.ru` для хостов `*.rb-o.ru`, иначе host-only. |
| `ADMIN_TOKEN` | нет | Включает `/api/admin/clients*`. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | нет | Включают вход через GitHub. |
| `OAUTH_CLIENTS` | нет | JSON с дополнительными клиентами. |
| `EXTRA_ORIGINS` | нет | Дополнительные Origin для CORS (через запятую). |

## 9. Рекомендации по безопасности

- Не регистрируйте в качестве `redirect_uri` чужие/неконтролируемые адреса.
- Не отключайте проверку `state` в своём клиенте (SDK делает это сам).
- Для конфиденциальных клиентов храните `client_secret` только на сервере; в браузерных SPA используйте публичных клиентов с PKCE.
- Проверяйте `expires_in` и обновляйте токен заранее (SDK обновляет за 60 секунд до истечения).
- Для серверной проверки токена используйте `/oauth/introspect` или `/oauth/userinfo`; не доверяйте данным из `localStorage` как источнику истины для прав доступа.
- Регулярно отзывайте доступ ненужным приложениям в личном кабинете (`https://login.rb-o.ru/`).

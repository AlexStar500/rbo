# R.B.O. — RainBallOrigins

Единая экосистема проектов на домене **rb-o.ru**: поисковик по сайтам rb-o.ru и интернету, общий аккаунт и OAuth 2.0-авторизация для всех поддоменов.

```
web.rb-o.ru  (GitHub Pages: статический портал-поиск + RBOAuth SDK)
     │  «Войти через R.B.O.» → redirect на /oauth/authorize (PKCE S256)
     ▼
login.rb-o.ru  (Cloudflare Worker: OAuth 2.0 провайдер + SSO-сессии + страницы входа)
     │
     ▼
Workers KV (AUTH_KV: пользователи, сессии, коды, токены, согласия, клиенты)
```

## Что лежит в репозитории

| Путь | Назначение |
| --- | --- |
| `workers/worker.js` | **Единый** Cloudflare Worker без wrangler: OAuth 2.0 (Authorization Code + PKCE), регистрация/вход, сессии, личный кабинет, опциональный вход через GitHub, админ-API клиентов. |
| `web/` | Портал-поисковик `web.rb-o.ru` (статика для GitHub Pages): каталог проектов rb-o.ru, веб-поиск через DuckDuckGo / Яндекс / Google / Bing / Википедию, быстрые ответы DuckDuckGo и статьи Википедии прямо на странице, вход через R.B.O. |
| `web/rbo-auth.js` | SDK `RBOAuth` для подключения входа на любой статический сайт экосистемы (`bord`, `mafia`, `nephro`, `polsking` и др.). |
| `.github/workflows/pages.yml` | Автодеплой `web/` на GitHub Pages. |
| `docs/OAUTH.md` | Подробная документация: эндпоинты, примеры запросов, интеграция SDK, админ-API. |

## Проверка доменов (23.12.2026)

| Домен | Что там сейчас | Куда планируется |
| --- | --- | --- |
| `rb-o.ru` | Cloudflare, **HTTP 522** (origin не отвечает) | По желанию: редирект на `web.rb-o.ru` (воркер уже умеет) |
| `www.rb-o.ru` | Cloudflare, **HTTP 522** | То же |
| `web.rb-o.ru` | DNS-записи нет (`ENOTFOUND`) | Портал R.B.O. (GitHub Pages) |
| `login.rb-o.ru` | DNS-записи нет (`ENOTFOUND`) | Cloudflare Worker — OAuth/SSO |
| `bord.rb-o.ru` | GitHub Pages, **200** — «Bord — online text editor» | OAuth-клиент `bord` |
| `mafia.rb-o.ru` | GitHub Pages, **200** — «МАФИЯ · Ночной город» | OAuth-клиент `mafia` |
| `nephro.rb-o.ru` | GitHub Pages, **200** — «NEPHRO HUB» | OAuth-клиент `nephro` |
| `polsking.rb-o.ru` | GitHub Pages, **200** — «Polsking» (тренажёр польского) | OAuth-клиент `polsking` |

Других поддоменов в DNS/сертификатах не найдено. Репозитории проектов: `AlexStar500/Bord`, `AlexStar500/mafia-rb-o`, `AlexStar500/nephro`, `AlexStar500/polsking`.

## Запуск: 3 шага

### 1. Cloudflare Worker (`login.rb-o.ru`)

1. В Cloudflare Dashboard: **Storage & Databases → KV** → создать namespace, например `rbo-auth`.
2. **Compute (Workers) → Create Worker** → назвать `rbo-auth` → **Edit code** → вставить содержимое `workers/worker.js` → Deploy. Wrangler и сборка не нужны.
3. В настройках воркера (**Settings → Bindings**): добавить **KV namespace binding**: имя переменной `AUTH_KV`, namespace `rbo-auth`.
4. **Settings → Domains & Routes → Add → Custom domain**: `login.rb-o.ru` (зона `rb-o.ru` должна быть в Cloudflare). DNS-запись создастся автоматически, HTTPS — тоже.
5. (Опционально) **Settings → Variables and Secrets**:

| Переменная | Назначение |
| --- | --- |
| `PUBLIC_ORIGIN` | Внешний адрес воркера, например `https://login.rb-o.ru` (по умолчанию берётся из запроса). |
| `COOKIE_DOMAIN` | Домен cookie сессии. По умолчанию `.rb-o.ru` для хостов `*.rb-o.ru`. |
| `ADMIN_TOKEN` | Секретный Bearer-токен для `/api/admin/clients*` (управление OAuth-клиентами). |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | Включают кнопку «Войти через GitHub». Callback URL: `https://login.rb-o.ru/auth/github/callback`. |
| `OAUTH_CLIENTS` | JSON-объект дополнительных OAuth-клиентов (если не хочется использовать админ-API). |
| `EXTRA_ORIGINS` | Дополнительные Origin для CORS через запятую. |

Проверка: `https://login.rb-o.ru/health` должен вернуть `{"ok":true,...}`.

> Воркер можно дополнительно повесить маршрутами на `rb-o.ru/*` и `www.rb-o.ru/*` — тогда он будет редиректить их на `https://web.rb-o.ru/` (сейчас там 522).

### 2. GitHub Pages (`web.rb-o.ru`)

1. В настройках репозитория: **Settings → Pages → Build and deployment → Source: GitHub Actions**.
2. Запушить изменения в `main` — workflow `.github/workflows/pages.yml` опубликует папку `web/`.
3. **Settings → Pages → Custom domain**: ввести `web.rb-o.ru` → Save.
4. В DNS (Cloudflare): `CNAME`, name `web`, target `alexstar500.github.io`, **Proxy status: DNS only** (серая тучка — так рекомендует GitHub Pages).
5. Дождаться проверки DNS и включить **Enforce HTTPS**.

### 3. Проверка

1. Открыть `https://web.rb-o.ru/`.
2. Проверить поиск: ввести запрос в строку поиска — локальный каталог фильтруется сразу, ниже появляются ответы DuckDuckGo и статьи Википедии, а под строкой — кнопки «Искать в интернете» (DuckDuckGo, Яндекс, Google, Bing, Википедия).
3. Переключить движок над строкой (например, DuckDuckGo) и нажать Enter — откроется выдача выбранного поисковика. Для локального движка при единственном совпадении открывается найденный сайт.
4. Нажать «Войти через R.B.O.» → регистрация → возврат на портал уже с профилем.
5. Открыть `https://login.rb-o.ru/` — личный кабинет: профиль, смена пароля, подключённые приложения, выход.

Параметры URL поиска: `?q=запрос&engine=duckduckgo` (`engine`: `local`, `duckduckgo`, `yandex`, `google`, `bing`, `wikipedia`) — можно делиться ссылкой на поиск.

> Для локальной разработки портала: `cd web && python -m http.server 8080` и открыть `http://localhost:8080/`. `web`-клиент уже разрешает `http://localhost:8080/` и любой loopback-порт (`http://localhost:<порт>/`).

## OAuth-клиенты (уже настроены в воркере)

Все клиенты публичные (SPA на статике) — используют **Authorization Code + PKCE (S256)** без `client_secret`.

| `client_id` | Приложение | `redirect_uri` |
| --- | --- | --- |
| `web` | R.B.O. — портал | `https://web.rb-o.ru/`, `http://localhost:8080/` (+ любой `http://localhost:<порт>/`) |
| `bord` | Bord | `https://bord.rb-o.ru/` |
| `mafia` | МАФИЯ · Ночной город | `https://mafia.rb-o.ru/` |
| `nephro` | NEPHRO HUB | `https://nephro.rb-o.ru/` |
| `polsking` | Polsking | `https://polsking.rb-o.ru/` |

Добавить новый клиент (например, `forum`) можно через админ-API (`ADMIN_TOKEN`):

```bash
curl -X POST https://login.rb-o.ru/api/admin/clients \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"client_id":"forum","name":"Форум","redirect_uris":["https://forum.rb-o.ru/"]}'
```

Подробнее — в [docs/OAUTH.md](docs/OAUTH.md).

## Как подключить «Войти через R.B.O.» к своему сайту

1. Скопируйте `web/rbo-auth.js` в проект сайта (например, в `Bord/`).
2. Подключите скрипт и создайте клиент:

```html
<script src="rbo-auth.js"></script>
<script>
  const auth = RBOAuth.create({
    clientId: 'bord',
    redirectUri: 'https://bord.rb-o.ru/',   // корень сайта — уже зарегистрирован
    scope: 'openid profile email'
  });

  auth.init().then(({ user, error }) => {
    if (error) console.warn('R.B.O.:', error.message);
    renderUser(user); // user = { sub, username, display_name, email, avatar_color } или null
  });

  auth.onChange(renderUser);

  // Кнопка «Войти через R.B.O.»:  auth.login();
  // Кнопка «Выйти»:                auth.logout();
</script>
```

`redirect_uri` должен **точно** совпадать с зарегистрированным (для этих сайтов — корневой URL вида `https://<поддомен>.rb-o.ru/`), поэтому возврат с `?code=...&state=...` прилетает на главную страницу — SDK сам уберёт параметры из адресной строки и обменяет код на токены.

## Безопасность

- Пароли: PBKDF2-SHA256, 100 000 итераций, случайная соль; пароли не хранятся и не логируются.
- Сессии: случайный 256-битный токен в `HttpOnly; Secure; SameSite=Lax` cookie `rbo_session` на `.rb-o.ru`; в KV хранится только SHA-256 токена.
- OAuth: Authorization Code + обязательный PKCE S256, одноразовые коды (5 мин), точное совпадение `redirect_uri`, проверка `state` на клиенте.
- Токены: непрозрачные случайные, в KV хранятся только их SHA-256; access — 1 час, refresh — 30 дней с ротацией при обновлении.
- Защита от CSRF: `SameSite=Lax` + одноразовый токен согласия + проверка `Origin` на изменяющих запросах.
- CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, экранирование пользовательских данных.
- Ограничение попыток входа (10 на логин / 40 на IP за 10 минут), базовая защита от перебора.
- `logout-all` и отзыв согласия в кабинете удаляют сессии и отзывают токены приложений.

## Ограничения текущей версии

- KV — eventually consistent хранилище: возможны редкие гонки (например, одновременная регистрация одного логина), для личной экосистемы это приемлемо.
- Нет подтверждения email и восстановления пароля (для этого нужен почтовый провайдер).
- Нет 2FA/Passkeys и отзыва отдельного access-токена из UI (только всех токенов приложения через отзыв согласия или «Выйти на всех устройствах»).
- `id_token` (JWT) не выдаётся — профиль отдаётся через `/oauth/userinfo`; `/oauth/userinfo` и `/api/me` работают как для OAuth, так и для SSO.

## Полезные ссылки

- Портал: `https://web.rb-o.ru/`
- Вход/кабинет: `https://login.rb-o.ru/`
- OAuth discovery: `https://login.rb-o.ru/.well-known/oauth-authorization-server`
- Документация OAuth и API: [docs/OAUTH.md](docs/OAUTH.md)

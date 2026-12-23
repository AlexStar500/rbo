/*!
 * R.B.O. Auth SDK v1.0.0 — OAuth 2.0 Authorization Code + PKCE для статических сайтов.
 * ------------------------------------------------------------------------------
 * Рассчитан на сайты на поддоменах *.rb-o.ru (Bord, МАФИЯ, NEPHRO HUB, Polsking, web).
 * Не требует сборки и зависимостей — просто подключите <script src="rbo-auth.js"></script>.
 *
 * Пример использования:
 *
 *   const auth = RBOAuth.create({
 *     clientId: 'bord',                       // client_id из списка приложений R.B.O.
 *     redirectUri: location.origin + '/',     // должен совпадать с зарегистрированным
 *     scope: 'openid profile email'
 *   });
 *
 *   const { user, error } = await auth.init();  // разберёт ?code=... после возврата с login.rb-o.ru
 *   auth.onChange((user) => renderUser(user));
 *   // войти: auth.login();  выйти: await auth.logout();
 *
 * Документация: docs/OAUTH.md
 */
(function (global) {
  'use strict';


  var DEFAULT_ISSUER = 'https://login.rb-o.ru';
  var STORAGE_PREFIX = 'rbo_auth_v1:';

  function b64url(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function randomString(bytes) {
    var arr = new Uint8Array(bytes || 32);
    var cryptoObj = global.crypto || global.msCrypto;
    if (!cryptoObj || !cryptoObj.getRandomValues) {
      throw makeError('insecure_context', 'Браузер не поддерживает криптографию. Откройте сайт по HTTPS.');
    }
    cryptoObj.getRandomValues(arr);
    return b64url(arr);
  }

  function sha256b64url(text) {
    if (!global.crypto || !global.crypto.subtle || typeof global.crypto.subtle.digest !== 'function') {
      return Promise.reject(makeError('insecure_context', 'Для входа откройте сайт по HTTPS.'));
    }
    var data = new TextEncoder().encode(text);
    return global.crypto.subtle.digest('SHA-256', data).then(function (digest) {
      return b64url(new Uint8Array(digest));
    });
  }

  function makeError(code, message) {
    var err = new Error(message || code);
    err.code = code;
    return err;
  }

  function encodeForm(obj) {
    var params = new URLSearchParams();
    Object.keys(obj).forEach(function (key) {
      if (obj[key] !== undefined && obj[key] !== null) params.set(key, obj[key]);
    });
    return params.toString();
  }

  function create(options) {
    options = options || {};
    var clientId = options.clientId;
    if (!clientId) throw new Error('RBOAuth: укажите clientId');
    var issuer = String(options.issuer || DEFAULT_ISSUER).replace(/\/+$/, '');
    var redirectUri = options.redirectUri || (global.location.origin + '/');
    var defaultScope = options.scope || 'openid profile email';
    var storageKey = STORAGE_PREFIX + clientId;
    var pendingKey = STORAGE_PREFIX + 'pending:' + clientId;
    var listeners = [];
    var state = loadState();

    function loadState() {
      try {
        var raw = global.localStorage.getItem(storageKey);
        if (!raw) return { tokens: null, user: null };
        var parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object') return { tokens: null, user: null };
        return { tokens: parsed.tokens || null, user: parsed.user || null };
      } catch (e) {
        return { tokens: null, user: null };
      }
    }

    function saveState() {
      try {
        global.localStorage.setItem(storageKey, JSON.stringify(state));
      } catch (e) {
        /* localStorage может быть недоступен — работаем в памяти */
      }
    }

    function clearLocal() {
      state = { tokens: null, user: null };
      try {
        global.localStorage.removeItem(storageKey);
      } catch (e) {}
    }

    function snapshotUser() {
      return state.user ? Object.assign({}, state.user) : null;
    }

    function notify() {
      var user = snapshotUser();
      listeners.slice().forEach(function (fn) {
        try {
          fn(user);
        } catch (e) {}
      });
    }

    function cleanUrl() {
      try {
        var url = new URL(global.location.href);
        ['code', 'state', 'error', 'error_description', 'iss', 'scope'].forEach(function (key) {
          url.searchParams.delete(key);
        });
        global.history.replaceState(null, '', url.pathname + url.search + url.hash);
      } catch (e) {}
    }

    function applyTokenResponse(data) {
      state.tokens = {
        access_token: data.access_token,
        refresh_token: data.refresh_token || (state.tokens && state.tokens.refresh_token) || null,
        expires_at: Date.now() + (Number(data.expires_in) || 3600) * 1000,
        scope: data.scope || defaultScope
      };
      saveState();
    }

    function requestToken(payload) {
      return fetch(issuer + '/oauth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: encodeForm(payload)
      }).catch(function () {
        throw makeError('network_error', 'Нет связи с сервером авторизации R.B.O.');
      }).then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (!res.ok) {
            throw makeError(data.error || 'token_error', data.error_description || 'Не удалось получить токен');
          }
          return data;
        });
      });
    }

    function refresh() {
      if (!state.tokens || !state.tokens.refresh_token) {
        return Promise.reject(makeError('no_refresh_token', 'Нет refresh-токена'));
      }
      return requestToken({
        grant_type: 'refresh_token',
        refresh_token: state.tokens.refresh_token,
        client_id: clientId
      }).then(function (data) {
        applyTokenResponse(data);
        return state.tokens;
      }, function (err) {
        if (err && err.code === 'invalid_grant') clearLocal();
        throw err;
      });
    }

    function fetchUser() {
      if (!state.tokens || !state.tokens.access_token) return Promise.resolve(null);

      var pre;
      if (state.tokens.expires_at && state.tokens.expires_at - 60000 < Date.now() && state.tokens.refresh_token) {
        pre = refresh().catch(function () { clearLocal(); return null; });
      } else {
        pre = Promise.resolve();
      }

      return pre.then(function () {
        if (!state.tokens || !state.tokens.access_token) return null;
        return fetch(issuer + '/oauth/userinfo', {
          headers: { Authorization: 'Bearer ' + state.tokens.access_token }
        }).catch(function () {
          throw makeError('network_error', 'Нет связи с сервером R.B.O.');
        });
      }).then(function (res) {
        if (!res) return null;
        if (res.status === 401 && state.tokens && state.tokens.refresh_token) {
          return refresh().then(function () {
            return fetch(issuer + '/oauth/userinfo', {
              headers: { Authorization: 'Bearer ' + state.tokens.access_token }
            });
          }, function () {
            clearLocal();
            return null;
          });
        }
        return res;
      }).then(function (res) {
        if (!res) return null;
        if (!res.ok) {
          if (res.status === 401) {
            clearLocal();
            return null;
          }
          return res.json().catch(function () { return {}; }).then(function (data) {
            throw makeError('userinfo_failed', data.error_description || 'Не удалось загрузить профиль');
          });
        }
        return res.json().then(function (user) {
          state.user = user;
          saveState();
          return user;
        });
      });
    }

    function handleCallback() {
      var params = new URLSearchParams(global.location.search);
      var code = params.get('code');
      var oauthError = params.get('error');
      if (!code && !oauthError) return Promise.resolve(null);

      var pending = null;
      try {
        pending = JSON.parse(global.sessionStorage.getItem(pendingKey) || 'null');
      } catch (e) {
        pending = null;
      }
      try {
        global.sessionStorage.removeItem(pendingKey);
      } catch (e) {}

      var description = params.get('error_description');
      var returnedState = params.get('state');
      cleanUrl();

      if (oauthError) {
        return Promise.reject(makeError(oauthError, description || 'Авторизация отклонена'));
      }
      if (!pending || !code) {
        return Promise.reject(makeError('invalid_state', 'Не найден контекст входа. Начните вход заново.'));
      }
      if (returnedState !== pending.state) {
        return Promise.reject(makeError('state_mismatch', 'Проверка state не пройдена. Начните вход заново.'));
      }
      if (pending.created_at && Date.now() - pending.created_at > 15 * 60 * 1000) {
        return Promise.reject(makeError('expired', 'Срок попытки входа истёк. Попробуйте ещё раз.'));
      }

      return requestToken({
        grant_type: 'authorization_code',
        code: code,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: pending.verifier
      }).then(function (data) {
        applyTokenResponse(data);
        return fetchUser();
      }).then(function (user) {
        if (!user) throw makeError('userinfo_failed', 'Не удалось загрузить профиль R.B.O.');
        notify();
        return user;
      });
    }

    function login(opts) {
      opts = opts || {};
      var verifier, oauthState;
      try {
        verifier = randomString(48);
        oauthState = randomString(24);
      } catch (e) {
        return Promise.reject(e);
      }
      return sha256b64url(verifier).then(function (challenge) {
        try {
          global.sessionStorage.setItem(pendingKey, JSON.stringify({
            state: oauthState,
            verifier: verifier,
            created_at: Date.now()
          }));
        } catch (e) {}
        var params = new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: redirectUri,
          scope: opts.scope || defaultScope,
          state: oauthState,
          code_challenge: challenge,
          code_challenge_method: 'S256'
        });
        if (opts.prompt) params.set('prompt', opts.prompt);
        global.location.assign(issuer + '/oauth/authorize?' + params.toString());
      });
    }

    function logout(opts) {
      opts = opts || {};
      var tokens = state.tokens;
      clearLocal();
      var chain = Promise.resolve();
      if (tokens && tokens.refresh_token) {
        chain = fetch(issuer + '/oauth/revoke', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          keepalive: true,
          body: encodeForm({
            token: tokens.refresh_token,
            token_type_hint: 'refresh_token',
            client_id: clientId
          })
        }).catch(function () {});
      }
      return chain.then(function () {
        if (opts.sso === false) return;
        return fetch(issuer + '/api/logout', {
          method: 'POST',
          credentials: 'include',
          keepalive: true
        }).catch(function () {});
      }).then(function () {
        notify();
      });
    }

    function init() {
      state = loadState();
      var error = null;
      return handleCallback().catch(function (err) {
        error = { code: err.code || 'auth_error', message: err.message || 'Ошибка входа' };
        return null;
      }).then(function (cbUser) {
        if (cbUser) return null;
        if (!state.tokens) return null;
        return fetchUser().catch(function (err) {
          if (!error) error = { code: err.code || 'auth_error', message: err.message || 'Не удалось обновить сессию' };
          return null;
        });
      }).then(function () {
        notify();
        return { user: snapshotUser(), error: error };
      });
    }

    return {
      init: init,
      login: login,
      logout: logout,
      refresh: refresh,
      getUser: snapshotUser,
      getTokens: function () {
        return state.tokens ? Object.assign({}, state.tokens) : null;
      },
      isAuthenticated: function () {
        return !!(state.tokens && state.user);
      },
      onChange: function (fn) {
        if (typeof fn !== 'function') return function () {};
        listeners.push(fn);
        return function () {
          var idx = listeners.indexOf(fn);
          if (idx >= 0) listeners.splice(idx, 1);
        };
      }
    };
  }

  global.RBOAuth = {
    version: '1.0.0',
    create: create
  };
})(typeof window !== 'undefined' ? window : this);

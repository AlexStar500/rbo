/* R.B.O. — портал-поиск по сайтам rb-o.ru. Работает без сборки и зависимостей. */
(function () {
  'use strict';

  // Портал всегда работает по HTTPS: на HTTP браузер отключает crypto.subtle,
  // без которого нельзя сгенерировать PKCE и войти через R.B.O.
  if (
    window.location.protocol === 'http:' &&
    window.location.hostname !== 'localhost' &&
    window.location.hostname !== '127.0.0.1'
  ) {
    window.location.replace(
      'https://' + window.location.host +
      window.location.pathname +
      window.location.search +
      window.location.hash
    );
    return;
  }

  /* ------------------------------------------------------------------ */
  /*  Каталог проектов rb-o.ru                                           */
  /* ------------------------------------------------------------------ */

  var SITES = [
    {
      id: 'bord',
      title: 'Bord',
      host: 'bord.rb-o.ru',
      url: 'https://bord.rb-o.ru/',
      monogram: 'B',
      gradient: 'linear-gradient(135deg,#ffb347,#ff7a45)',
      category: 'Инструменты',
      description: 'Лёгкий онлайн-текстовый редактор: пишите заметки и документы прямо в браузере и экспортируйте готовый файл в PDF.',
      tags: ['редактор', 'текст', 'pdf', 'документы']
    },
    {
      id: 'mafia',
      title: 'МАФИЯ · Ночной город',
      host: 'mafia.rb-o.ru',
      url: 'https://mafia.rb-o.ru/',
      monogram: 'М',
      gradient: 'linear-gradient(135deg,#a855f7,#6d28d9)',
      category: 'Игры',
      description: 'Атмосферная браузерная мафия с живыми игроками, умными ботами, ролями и наблюдением за ночным ИИ-городом.',
      tags: ['игра', 'игры', 'мафия', 'онлайн', 'боты']
    },
    {
      id: 'nephro',
      title: 'NEPHRO HUB',
      host: 'nephro.rb-o.ru',
      url: 'https://nephro.rb-o.ru/',
      monogram: 'N',
      gradient: 'linear-gradient(135deg,#2dd4bf,#0ea5e9)',
      category: 'Инструменты',
      description: 'Набор браузерных инструментов в одном хабе: ASCL, текст, изображения, 3D, пароли, градиенты, перевод и утилиты.',
      tags: ['инструменты', 'утилиты', '3d', 'текст', 'градиенты', 'перевод', 'изображения', 'пароли']
    },
    {
      id: 'polsking',
      title: 'Polsking',
      host: 'polsking.rb-o.ru',
      url: 'https://polsking.rb-o.ru/',
      monogram: 'P',
      gradient: 'linear-gradient(135deg,#f472b6,#e11d48)',
      category: 'Обучение',
      description: 'Игровой тренажёр польского языка: слова и фразы по темам, мини-игры и задания на закрепление материала.',
      tags: ['польский', 'польского', 'языки', 'обучение', 'игра', 'игры']
    }
  ];

  /* ------------------------------------------------------------------ */
  /*  Утилиты                                                            */
  /* ------------------------------------------------------------------ */

  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function initial(value) {
    var chars = Array.from(String(value || '?').trim());
    return (chars[0] || '?').toUpperCase();
  }

  function normalize(value) {
    return String(value || '').toLowerCase().replace(/ё/g, 'е');
  }

  function plural(n, forms) {
    var n10 = n % 10;
    var n100 = n % 100;
    if (n10 === 1 && n100 !== 11) return forms[0];
    if (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) return forms[1];
    return forms[2];
  }

  var toastTimer = null;
  function showToast(message) {
    var el = $('toast');
    if (!el) return;
    el.textContent = message;
    el.classList.add('show');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      el.classList.remove('show');
    }, 4000);
  }

  /* ------------------------------------------------------------------ */
  /*  Поиск по каталогу                                                  */
  /* ------------------------------------------------------------------ */

  var searchInput = $('search');
  var cardsEl = $('cards');
  var emptyEl = $('empty');
  var countEl = $('count');
  var titleEl = $('catalogTitle');
  var clearBtn = $('searchClear');
  var currentQuery = '';

  function highlight(text, rawTokens) {
    var out = escapeHtml(text);
    rawTokens.forEach(function (token) {
      if (!token || token.length < 2) return;
      var safe = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      try {
        out = out.replace(new RegExp('(' + safe + ')', 'gi'), '<mark>$1</mark>');
      } catch (e) {}
    });
    return out;
  }

  function cardHtml(site, rawTokens) {
    var tags = site.tags.slice(0, 5).map(function (tag) {
      return '<span class="tag">#' + highlight(tag, rawTokens) + '</span>';
    }).join('');
    return (
      '<a class="card" href="' + escapeHtml(site.url) + '" target="_blank" rel="noopener" aria-label="' + escapeHtml(site.title + ' — ' + site.host) + '">' +
        '<div class="card-top">' +
          '<span class="site-icon" style="background:' + escapeHtml(site.gradient) + '">' + escapeHtml(site.monogram) + '</span>' +
          '<span class="site-head">' +
            '<span class="site-title">' + highlight(site.title, rawTokens) + '</span>' +
            '<span class="site-host">' + highlight(site.host, rawTokens) + '</span>' +
          '</span>' +
          '<span class="cat">' + escapeHtml(site.category) + '</span>' +
        '</div>' +
        '<p class="card-desc">' + highlight(site.description, rawTokens) + '</p>' +
        '<div class="card-bottom">' +
          '<span class="tags">' + tags + '</span>' +
          '<span class="open">Открыть <span class="arrow" aria-hidden="true">→</span></span>' +
        '</div>' +
      '</a>'
    );
  }

  function renderCatalog() {
    var normQuery = normalize(currentQuery);
    var tokens = normQuery.split(/\s+/).filter(Boolean);
    var rawTokens = currentQuery.toLowerCase().split(/\s+/).filter(function (t) {
      return /^[a-zа-яё0-9_-]+$/i.test(t);
    });

    var matched = SITES.filter(function (site) {
      var haystack = normalize([
        site.title, site.host, site.description, site.category, site.tags.join(' ')
      ].join(' '));
      return tokens.every(function (token) {
        return haystack.indexOf(token) !== -1;
      });
    });

    cardsEl.innerHTML = matched.map(function (site) {
      return cardHtml(site, rawTokens);
    }).join('');
    emptyEl.hidden = matched.length !== 0;

    if (tokens.length) {
      titleEl.textContent = 'Результаты поиска';
      countEl.textContent = 'Найдено: ' + matched.length;
    } else {
      titleEl.textContent = 'Все проекты';
      countEl.textContent = SITES.length + ' ' + plural(SITES.length, ['проект', 'проекта', 'проектов']);
    }
  }

  function setQuery(value, options) {
    options = options || {};
    var raw = String(value || '').trim();
    currentQuery = raw;
    if (searchInput.value !== raw) searchInput.value = raw;
    if (clearBtn) clearBtn.hidden = !raw;
    renderCatalog();
    if (options.syncUrl !== false) {
      try {
        var url = new URL(window.location.href);
        if (raw) url.searchParams.set('q', raw);
        else url.searchParams.delete('q');
        window.history.replaceState(null, '', url.pathname + url.search + url.hash);
      } catch (e) {}
    }
  }

  if (searchInput) {
    searchInput.addEventListener('input', function () {
      setQuery(searchInput.value);
    });
    searchInput.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        if (searchInput.value) {
          setQuery('');
        } else {
          searchInput.blur();
        }
      }
    });
    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        setQuery('');
        searchInput.focus();
      });
    }
    var resetBtn = $('resetSearch');
    if (resetBtn) {
      resetBtn.addEventListener('click', function () {
        setQuery('');
        searchInput.focus();
      });
    }
    Array.prototype.forEach.call(document.querySelectorAll('.chip[data-q]'), function (chip) {
      chip.addEventListener('click', function () {
        setQuery(chip.getAttribute('data-q') || '');
        searchInput.focus();
        var catalog = $('catalog');
        if (catalog) catalog.scrollIntoView({ behavior: 'smooth', block: 'start' });
      });
    });
    document.addEventListener('keydown', function (e) {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      var target = e.target;
      var tag = target && target.tagName ? target.tagName.toLowerCase() : '';
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable)) return;
      e.preventDefault();
      searchInput.focus();
      searchInput.select();
    });
  }

  var statSites = $('statSites');
  if (statSites) statSites.textContent = String(SITES.length);
  var initialQuery = '';
  try {
    initialQuery = new URLSearchParams(window.location.search).get('q') || '';
  } catch (e) {}
  setQuery(initialQuery, { syncUrl: false });

  /* ------------------------------------------------------------------ */
  /*  Единый вход через R.B.O. (OAuth 2.0 + PKCE)                        */
  /* ------------------------------------------------------------------ */

  var auth = null;
  try {
    if (window.RBOAuth) {
      auth = window.RBOAuth.create({
        clientId: 'web',
        redirectUri: window.location.origin + '/',
        scope: 'openid profile email',
        issuer: 'https://login.rb-o.ru'
      });
    }
  } catch (e) {
    auth = null;
  }

  function handleLogin() {
    if (!auth) {
      window.location.href = 'https://login.rb-o.ru/login';
      return;
    }
    var flow;
    try {
      flow = auth.login();
    } catch (e) {
      showToast('Не удалось начать вход. Попробуйте ещё раз.');
      return;
    }
    if (flow && typeof flow.catch === 'function') {
      flow.catch(function (err) {
        showToast((err && err.message) || 'Не удалось начать вход. Попробуйте ещё раз.');
      });
    }
  }

  function handleLogout() {
    if (!auth) return;
    auth.logout().then(function () {
      showToast('Вы вышли из аккаунта');
    }).catch(function () {
      showToast('Не удалось выйти. Попробуйте ещё раз.');
    });
  }

  function renderAuth(user) {
    var slot = $('authSlot');
    var ssoAvatar = $('ssoAvatar');
    var ssoHint = $('ssoHint');
    var ssoName = $('ssoName');
    var ssoBtn = $('ssoBtn');
    var ssoSecond = $('ssoSecond');
    if (!slot) return;

    if (user) {
      var displayName = user.display_name || user.name || user.username || 'Пользователь';
      var username = user.username || user.preferred_username || '';
      var color = user.avatar_color || 'linear-gradient(135deg,#8ab4ff,#38e1d6)';

      slot.innerHTML =
        '<div class="user-chip">' +
          '<span class="avatar" style="background:' + escapeHtml(color) + '">' + escapeHtml(initial(displayName)) + '</span>' +
          '<span class="user-meta"><b>' + escapeHtml(displayName) + '</b><small>@' + escapeHtml(username) + '</small></span>' +
          '<button type="button" class="btn btn-ghost btn-sm" id="headerLogout">Выйти</button>' +
        '</div>';
      var headerLogout = $('headerLogout');
      if (headerLogout) headerLogout.addEventListener('click', handleLogout);

      if (ssoAvatar) {
        ssoAvatar.textContent = initial(displayName);
        ssoAvatar.style.background = color;
        ssoAvatar.classList.add('is-user');
      }
      if (ssoHint) ssoHint.textContent = 'Вы вошли как @' + username;
      if (ssoName) ssoName.textContent = displayName;
      if (ssoBtn) {
        ssoBtn.textContent = 'Личный кабинет R.B.O.';
        ssoBtn.onclick = function () {
          window.location.href = 'https://login.rb-o.ru/';
        };
      }
      if (ssoSecond) {
        ssoSecond.textContent = 'Выйти из аккаунта';
        ssoSecond.setAttribute('href', '#');
        ssoSecond.onclick = function (e) {
          e.preventDefault();
          handleLogout();
        };
      }
    } else {
      slot.innerHTML = '<button type="button" class="btn btn-primary btn-sm" id="headerLogin">Войти через R.B.O.</button>';
      var headerLogin = $('headerLogin');
      if (headerLogin) headerLogin.addEventListener('click', handleLogin);

      if (ssoAvatar) {
        ssoAvatar.textContent = '?';
        ssoAvatar.style.background = '';
        ssoAvatar.classList.remove('is-user');
      }
      if (ssoHint) ssoHint.textContent = 'Вы ещё не вошли';
      if (ssoName) ssoName.textContent = 'Гость';
      if (ssoBtn) {
        ssoBtn.textContent = 'Войти через R.B.O.';
        ssoBtn.onclick = handleLogin;
      }
      if (ssoSecond) {
        ssoSecond.textContent = 'Создать аккаунт';
        ssoSecond.setAttribute('href', 'https://login.rb-o.ru/register');
        ssoSecond.onclick = null;
      }
    }
  }

  if (auth) {
    auth.onChange(function (user) {
      renderAuth(user);
    });
    auth.init().then(function (result) {
      renderAuth(result && result.user ? result.user : null);
      if (result && result.error) {
        if (result.error.code === 'access_denied') {
          showToast('Вход отменён');
        } else {
          showToast('Не удалось войти: ' + result.error.message);
        }
      }
    }).catch(function () {
      renderAuth(null);
      showToast('Сервис входа временно недоступен');
    });
  } else {
    renderAuth(null);
  }
})();

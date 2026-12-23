/* R.B.O. — поисковик по сайтам rb-o.ru и интернету. Работает без сборки и зависимостей. */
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
  /*  Поисковые движки                                                   */
  /* ------------------------------------------------------------------ */

  var ENGINES = {
    local: {
      id: 'local',
      name: 'Сайты rb-o.ru',
      placeholder: 'Поиск по сайтам rb-o.ru: редактор, мафия, инструменты…'
    },
    duckduckgo: {
      id: 'duckduckgo',
      name: 'DuckDuckGo',
      color: '#de5833',
      placeholder: 'Запрос в DuckDuckGo…',
      url: 'https://duckduckgo.com/?q={q}&kl=ru-ru'
    },
    yandex: {
      id: 'yandex',
      name: 'Яндекс',
      color: '#fc3f1d',
      placeholder: 'Запрос в Яндексе…',
      url: 'https://yandex.ru/search/?text={q}'
    },
    google: {
      id: 'google',
      name: 'Google',
      color: '#4285f4',
      placeholder: 'Запрос в Google…',
      url: 'https://www.google.com/search?q={q}&hl=ru'
    },
    bing: {
      id: 'bing',
      name: 'Bing',
      color: '#149e9e',
      placeholder: 'Запрос в Bing…',
      url: 'https://www.bing.com/search?q={q}'
    },
    wikipedia: {
      id: 'wikipedia',
      name: 'Википедия',
      color: '#cbd5e1',
      placeholder: 'Поиск в Википедии…',
      url: 'https://ru.wikipedia.org/w/index.php?search={q}'
    }
  };

  var WEB_ENGINE_IDS = ['duckduckgo', 'yandex', 'google', 'bing', 'wikipedia'];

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

  // Превращает HTML/сущности из внешнего API в безопасный текст.
  function cleanText(raw) {
    var value = String(raw == null ? '' : raw);
    if (!value) return '';
    try {
      if (typeof DOMParser === 'function') {
        var doc = new DOMParser().parseFromString(value, 'text/html');
        return (doc && doc.body && doc.body.textContent) || '';
      }
    } catch (e) {}
    return value.replace(/<[^>]+>/g, ' ');
  }

  function safeHttpUrl(raw) {
    try {
      var url = new URL(String(raw || ''));
      if (url.protocol === 'https:' || url.protocol === 'http:') return url.href;
    } catch (e) {}
    return '';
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
  /*  Поиск: состояние и элементы                                        */
  /* ------------------------------------------------------------------ */

  var searchInput = $('search');
  var searchForm = $('searchForm');
  var searchGo = $('searchGo');
  var enginesEl = $('engines');
  var cardsEl = $('cards');
  var emptyEl = $('empty');
  var countEl = $('count');
  var titleEl = $('catalogTitle');
  var clearBtn = $('searchClear');
  var webStrip = $('webStrip');
  var webStripLinks = $('webStripLinks');
  var emptyEngines = $('emptyEngines');
  var webResults = $('webResults');
  var webPanel = $('webPanel');

  var currentQuery = '';
  var currentEngine = 'local';

  /* ------------------------------------------------------------------ */
  /*  Открытие ссылок и движков                                          */
  /* ------------------------------------------------------------------ */

  function openUrlNewTab(url) {
    try {
      var link = document.createElement('a');
      link.href = url;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      document.body.appendChild(link);
      link.click();
      link.remove();
    } catch (e) {
      window.open(url, '_blank', 'noopener,noreferrer');
    }
  }

  function openEngine(engineId, query) {
    var engine = ENGINES[engineId];
    if (!engine || !engine.url) return;
    var q = String(query || '').trim();
    if (!q) {
      if (searchInput) searchInput.focus();
      return;
    }
    openUrlNewTab(engine.url.replace('{q}', encodeURIComponent(q)));
  }

  /* ------------------------------------------------------------------ */
  /*  Каталог rb-o.ru                                                    */
  /* ------------------------------------------------------------------ */

  function filterSites(query) {
    var tokens = normalize(query).split(/\s+/).filter(Boolean);
    if (!tokens.length) return SITES.slice();
    return SITES.filter(function (site) {
      var haystack = normalize([
        site.title, site.host, site.description, site.category, site.tags.join(' ')
      ].join(' '));
      return tokens.every(function (token) {
        return haystack.indexOf(token) !== -1;
      });
    });
  }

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

  function engineButtonsHtml() {
    return WEB_ENGINE_IDS.map(function (id) {
      var engine = ENGINES[id];
      return (
        '<button type="button" class="web-link' + (id === currentEngine ? ' is-active' : '') + '" data-engine="' + engine.id + '" title="Найти в ' + escapeHtml(engine.name) + '">' +
          '<span class="engine-dot" style="background:' + engine.color + '"></span>' +
          '<span>' + escapeHtml(engine.name) + '</span>' +
          '<span class="ext" aria-hidden="true">↗</span>' +
        '</button>'
      );
    }).join('');
  }

  function renderEmptyEngines() {
    if (!emptyEngines) return;
    var q = currentQuery.trim();
    if (!q) {
      emptyEngines.innerHTML = '';
      return;
    }
    emptyEngines.innerHTML =
      '<span class="empty-engines-label">Искать «' + escapeHtml(q) + '» в интернете:</span>' +
      engineButtonsHtml();
  }

  function renderCatalog() {
    if (!cardsEl) return;
    var normQuery = normalize(currentQuery);
    var tokens = normQuery.split(/\s+/).filter(Boolean);
    var rawTokens = currentQuery.toLowerCase().split(/\s+/).filter(function (t) {
      return /^[a-zа-яё0-9_-]+$/i.test(t);
    });

    var matched = filterSites(currentQuery);

    cardsEl.innerHTML = matched.map(function (site) {
      return cardHtml(site, rawTokens);
    }).join('');
    if (emptyEl) emptyEl.hidden = matched.length !== 0;

    if (tokens.length) {
      if (titleEl) titleEl.textContent = 'Совпадения на rb-o.ru';
      if (countEl) countEl.textContent = 'Найдено: ' + matched.length;
    } else {
      if (titleEl) titleEl.textContent = 'Проекты rb-o.ru';
      if (countEl) countEl.textContent = SITES.length + ' ' + plural(SITES.length, ['проект', 'проекта', 'проектов']);
    }
    renderEmptyEngines();
  }

  /* ------------------------------------------------------------------ */
  /*  Веб-поиск: DuckDuckGo Instant Answer + Википедия                   */
  /* ------------------------------------------------------------------ */

  var webSearchTimer = null;
  var webSearchSeq = 0;
  var webAbort = null;

  function cancelWebSearch() {
    if (webAbort) {
      try { webAbort.abort(); } catch (e) {}
      webAbort = null;
    }
  }

  function hideWebResults() {
    if (webPanel) webPanel.innerHTML = '';
    if (webResults) webResults.hidden = true;
  }

  function extractRelated(ddg) {
    var out = [];
    var items = Array.isArray(ddg.RelatedTopics) ? ddg.RelatedTopics : [];
    function add(item) {
      if (!item || typeof item !== 'object') return;
      if (Array.isArray(item.Topics)) {
        item.Topics.forEach(add);
        return;
      }
      var text = cleanText(item.Text || '').trim();
      var url = safeHttpUrl(item.FirstURL || '');
      if (!text || !url) return;
      var title = text;
      var snippet = '';
      var idx = text.indexOf(' - ');
      if (idx > 0) {
        title = text.slice(0, idx);
        snippet = text.slice(idx + 3);
      } else if (text.length > 90) {
        title = text.slice(0, 90) + '…';
      }
      out.push({ title: title, snippet: snippet, url: url });
    }
    items.forEach(add);
    return out.slice(0, 4);
  }

  function buildInstantAnswer(ddg) {
    if (!ddg || typeof ddg !== 'object') return '';
    var heading = cleanText(ddg.Heading || '').trim();
    var text = cleanText(ddg.AbstractText || '').trim();
    var answer = cleanText(ddg.Answer || '').trim();
    var definition = cleanText(ddg.Definition || '').trim();
    var bodyText = text || answer || definition;
    var source = cleanText(ddg.AbstractSource || ddg.DefinitionSource || ddg.AnswerType || '').trim();
    var link = safeHttpUrl(ddg.AbstractURL || ddg.DefinitionURL || '');
    var related = extractRelated(ddg);
    if (!bodyText && !related.length) return '';

    var relatedHtml = '';
    if (related.length) {
      relatedHtml = '<ul class="ia-related">' + related.map(function (item) {
        return (
          '<li><a href="' + escapeHtml(item.url) + '" target="_blank" rel="noopener noreferrer">' +
            '<b>' + escapeHtml(item.title) + '</b>' +
            (item.snippet ? '<span>' + escapeHtml(item.snippet) + '</span>' : '') +
          '</a></li>'
        );
      }).join('') + '</ul>';
    }

    var sourceHtml = '';
    if (source) {
      sourceHtml = link
        ? '<a href="' + escapeHtml(link) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(source) + ' ↗</a>'
        : '<span class="ia-source">' + escapeHtml(source) + '</span>';
    }

    return (
      '<article class="web-card ia-card">' +
        '<div class="web-card-head"><span class="engine-dot" style="background:#de5833"></span><span>DuckDuckGo · быстрый ответ</span></div>' +
        (heading ? '<h3>' + escapeHtml(heading) + '</h3>' : '') +
        (bodyText ? '<p class="ia-text">' + escapeHtml(bodyText) + '</p>' : '') +
        relatedHtml +
        '<div class="web-card-foot">' +
          sourceHtml +
          '<button type="button" class="web-link-inline" data-engine="duckduckgo">Открыть в DuckDuckGo →</button>' +
        '</div>' +
      '</article>'
    );
  }

  function buildWikiResults(wiki) {
    var items = wiki && wiki.query && Array.isArray(wiki.query.search) ? wiki.query.search : [];
    var rows = [];
    items.slice(0, 4).forEach(function (item) {
      if (!item) return;
      var title = cleanText(item.title || '').trim();
      if (!title) return;
      var snippet = cleanText(item.snippet || '').trim();
      var url = 'https://ru.wikipedia.org/wiki/' + encodeURIComponent(title.replace(/ /g, '_'));
      rows.push(
        '<a class="wiki-item" href="' + escapeHtml(url) + '" target="_blank" rel="noopener noreferrer">' +
          '<b>' + escapeHtml(title) + '</b>' +
          (snippet ? '<span>' + escapeHtml(snippet) + '</span>' : '') +
          '<small>ru.wikipedia.org ↗</small>' +
        '</a>'
      );
    });
    if (!rows.length) return '';
    return (
      '<div class="web-card wiki-card">' +
        '<div class="web-card-head"><span class="engine-dot" style="background:#cbd5e1"></span><span>Википедия</span></div>' +
        '<div class="wiki-list">' + rows.join('') + '</div>' +
      '</div>'
    );
  }

  function renderWebResults(query, ddg, wiki) {
    if (!webResults || !webPanel) return;
    var iaHtml = buildInstantAnswer(ddg);
    var wikiHtml = buildWikiResults(wiki);
    if (!iaHtml && !wikiHtml) {
      webPanel.innerHTML = '';
      webResults.hidden = true;
      return;
    }
    webPanel.innerHTML = iaHtml + wikiHtml;
    webResults.hidden = false;
  }

  function fetchWebResults(query) {
    if (!webResults || !webPanel) return;
    var seq = ++webSearchSeq;
    cancelWebSearch();

    var controller = null;
    try {
      if (typeof AbortController === 'function') controller = new AbortController();
    } catch (e) {
      controller = null;
    }
    webAbort = controller;
    var opts = controller ? { signal: controller.signal } : {};

    var ddgUrl = 'https://api.duckduckgo.com/?' + new URLSearchParams({
      q: query,
      format: 'json',
      no_html: '1',
      skip_disambig: '1',
      t: 'rbo-portal'
    }).toString();

    var wikiUrl = 'https://ru.wikipedia.org/w/api.php?' + new URLSearchParams({
      action: 'query',
      list: 'search',
      srsearch: query,
      srlimit: '4',
      format: 'json',
      utf8: '1'
    }).toString() + '&origin=*';

    function fetchJson(url) {
      return fetch(url, opts).then(function (res) {
        if (!res.ok) return null;
        return res.json().catch(function () { return null; });
      }).catch(function () { return null; });
    }

    Promise.all([fetchJson(ddgUrl), fetchJson(wikiUrl)]).then(function (results) {
      if (seq !== webSearchSeq) return;
      webAbort = null;
      renderWebResults(query, results[0], results[1]);
    });
  }

  function scheduleWebSearch(immediate) {
    if (webSearchTimer) {
      clearTimeout(webSearchTimer);
      webSearchTimer = null;
    }
    var query = currentQuery.trim();
    if (query.length < 2) {
      webSearchSeq++;
      cancelWebSearch();
      hideWebResults();
      return;
    }
    if (immediate) {
      fetchWebResults(query);
      return;
    }
    webSearchTimer = setTimeout(function () {
      webSearchTimer = null;
      fetchWebResults(query);
    }, 420);
  }

  /* ------------------------------------------------------------------ */
  /*  Состояние: запрос, движок, URL                                     */
  /* ------------------------------------------------------------------ */

  function syncUrl() {
    try {
      var url = new URL(window.location.href);
      if (currentQuery) url.searchParams.set('q', currentQuery);
      else url.searchParams.delete('q');
      if (currentEngine !== 'local') url.searchParams.set('engine', currentEngine);
      else url.searchParams.delete('engine');
      window.history.replaceState(null, '', url.pathname + url.search + url.hash);
    } catch (e) {}
  }

  function renderWebStrip() {
    if (!webStrip || !webStripLinks) return;
    if (!currentQuery.trim()) {
      webStrip.hidden = true;
      webStripLinks.innerHTML = '';
      return;
    }
    webStripLinks.innerHTML = engineButtonsHtml();
    webStrip.hidden = false;
  }

  function setQuery(value, options) {
    options = options || {};
    var raw = String(value || '').trim();
    currentQuery = raw;
    if (searchInput && searchInput.value !== raw) searchInput.value = raw;
    if (clearBtn) clearBtn.hidden = !raw;
    renderCatalog();
    renderWebStrip();
    scheduleWebSearch(!!options.immediate);
    if (options.syncUrl !== false) syncUrl();
  }

  function setEngine(value, options) {
    options = options || {};
    var engineId = ENGINES[value] ? value : 'local';
    currentEngine = engineId;
    var engine = ENGINES[engineId];

    if (enginesEl) {
      Array.prototype.forEach.call(enginesEl.querySelectorAll('.engine'), function (btn) {
        var active = btn.getAttribute('data-engine') === engineId;
        btn.classList.toggle('is-active', active);
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
      });
    }
    if (searchInput) {
      searchInput.setAttribute('placeholder', engine.placeholder);
      searchInput.setAttribute('aria-label', engineId === 'local' ? 'Поиск по сайтам rb-o.ru' : 'Запрос в ' + engine.name);
    }
    if (searchGo) {
      var goLabel = engineId === 'local' ? 'Найти на rb-o.ru' : 'Найти в ' + engine.name;
      searchGo.setAttribute('aria-label', goLabel);
      searchGo.setAttribute('title', goLabel);
    }
    renderWebStrip();
    renderEmptyEngines();
    if (options.syncUrl !== false) syncUrl();
  }

  function submitSearch() {
    var q = currentQuery.trim();
    if (!q) {
      if (searchInput) searchInput.focus();
      return;
    }
    if (currentEngine !== 'local') {
      openEngine(currentEngine, q);
      return;
    }
    var matched = filterSites(q);
    if (matched.length === 1) {
      openUrlNewTab(matched[0].url);
      return;
    }
    var catalog = $('catalog');
    if (catalog) catalog.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  /* ------------------------------------------------------------------ */
  /*  События поиска                                                     */
  /* ------------------------------------------------------------------ */

  if (enginesEl) {
    enginesEl.addEventListener('click', function (e) {
      var btn = e.target && e.target.closest ? e.target.closest('.engine') : null;
      if (!btn) return;
      setEngine(btn.getAttribute('data-engine'));
    });
  }

  if (searchForm) {
    searchForm.addEventListener('submit', function (e) {
      e.preventDefault();
      submitSearch();
    });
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
  }

  if (clearBtn) {
    clearBtn.addEventListener('click', function () {
      setQuery('');
      if (searchInput) searchInput.focus();
    });
  }

  var resetBtn = $('resetSearch');
  if (resetBtn) {
    resetBtn.addEventListener('click', function () {
      setQuery('');
      if (searchInput) searchInput.focus();
    });
  }

  Array.prototype.forEach.call(document.querySelectorAll('.chip[data-q]'), function (chip) {
    chip.addEventListener('click', function () {
      setQuery(chip.getAttribute('data-q') || '');
      if (searchInput) searchInput.focus();
      var catalog = $('catalog');
      if (catalog) catalog.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  });

  function handleWebLinkClick(e) {
    var btn = e.target && e.target.closest ? e.target.closest('.web-link, .web-link-inline') : null;
    if (!btn) return;
    openEngine(btn.getAttribute('data-engine'), currentQuery);
  }
  if (webStripLinks) webStripLinks.addEventListener('click', handleWebLinkClick);
  if (emptyEngines) emptyEngines.addEventListener('click', handleWebLinkClick);
  if (webPanel) webPanel.addEventListener('click', handleWebLinkClick);

  document.addEventListener('keydown', function (e) {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    var target = e.target;
    var tag = target && target.tagName ? target.tagName.toLowerCase() : '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || (target && target.isContentEditable)) return;
    if (!searchInput) return;
    e.preventDefault();
    searchInput.focus();
    searchInput.select();
  });

  /* ------------------------------------------------------------------ */
  /*  Инициализация поиска                                               */
  /* ------------------------------------------------------------------ */

  var statSites = $('statSites');
  if (statSites) statSites.textContent = String(SITES.length);

  var initialQuery = '';
  var initialEngine = 'local';
  try {
    var initialParams = new URLSearchParams(window.location.search);
    initialQuery = initialParams.get('q') || '';
    initialEngine = initialParams.get('engine') || 'local';
  } catch (e) {}

  setEngine(initialEngine, { syncUrl: false });
  setQuery(initialQuery, { syncUrl: false, immediate: true });
  syncUrl();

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

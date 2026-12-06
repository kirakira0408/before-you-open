/* Before You Open — UI */
(function () {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const store = { get: (k) => { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } } };

  let lang = store.get('boo-lang') || ((navigator.language || '').startsWith('zh') ? 'zh' : (navigator.language || '').startsWith('ms') ? 'ms' : 'zh');
  if (!I18N.ui[lang]) lang = 'zh';
  let results = [];
  let isDemo = false;

  // t(): translation strings are trusted HTML; inserted values are escaped.
  const fill = (s, v) => String(s).replace(/\{(\w+)\}/g, (_, k) => (v && v[k] != null ? esc(v[k]) : ''));
  const t = (k, v) => fill(I18N.ui[lang][k] || I18N.ui.en[k] || k, v);
  const typeName = (id) => I18N.types[lang][id] || id;

  function applyUi() {
    document.documentElement.lang = lang === 'zh' ? 'zh' : lang;
    document.title = I18N.ui[lang].title;
    document.querySelectorAll('[data-i18n]').forEach((el) => { el.innerHTML = t(el.dataset.i18n); });
    const ni = $('#nameInput'); if (ni) ni.placeholder = I18N.ui[lang].namePlaceholder;
    document.querySelectorAll('[data-lang]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
  }

  const fmtSize = (n) => (n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB');
  const RANK = { red: 0, yellow: 1, green: 2, error: 3 };
  const BIDI = /[‪-‮⁦-⁩‎‏]/g;

  function findingHtml(f) {
    const tr = I18N.findings[lang][f.id] || I18N.findings.en[f.id] || { title: f.id, why: '' };
    const v = Object.assign({}, f.values);
    if (v.claimed) v.claimed = typeName(v.claimed);
    if (v.real && f.id !== 'bidi' && f.id !== 'doubleExt') v.real = typeName(v.real);
    return `<li class="f ${f.severity}"><span class="dot" aria-hidden="true"></span><div><b>${fill(tr.title, v)}</b><p>${fill(tr.why, v)}</p></div></li>`;
  }

  function nameCardHtml(r, i) {
    const shown = r.name.replace(BIDI, '');
    const verdict = r.level === 'green' ? t('nameGreen') : t(r.level);
    const body = (r.findings.length ? `<ul class="findings">${r.findings.map(findingHtml).join('')}</ul>` : '') +
      `<p class="note">${r.level === 'red' ? t('nameRedNote') : t('nameGreenNote')}</p>`;
    return `<article class="card ${r.level}" id="r${i}"><header><span class="badge" aria-hidden="true">${r.level === 'red' ? '✕' : r.level === 'yellow' ? '!' : '✓'}</span>` +
      `<div><h3 class="fname" dir="ltr">${esc(shown)}</h3><span class="verdict">${verdict}</span> <span class="tag">${t('nameOnly')}</span></div></header>${body}</article>`;
  }

  function cardHtml(r, i) {
    if (r.nameOnly) return nameCardHtml(r, i);
    if (r.level === 'error') return `<article class="card error"><header><span class="badge">!</span><h3 class="fname">${esc(r.name)}</h3></header><p>${t('readError')}</p></article>`;
    const shownName = r.name.replace(BIDI, '');
    const dbl = r.findings.find((f) => f.id === 'doubleExt');
    const fakeType = dbl ? '.' + dbl.values.fake : r.claimed !== 'none' && r.claimed !== 'other' ? typeName(r.claimed) : null;
    const tricked = dbl || r.findings.some((f) => f.id === 'disguised' || f.id === 'mismatch' || f.id === 'bidi');
    const typeRow = `<dl class="types"><div><dt>${t('realType')}</dt><dd class="${tricked ? 'warn' : ''}">${esc(typeName(r.realType))}</dd></div>` +
      (fakeType && tricked ? `<div><dt>${t('claimedType')}</dt><dd>${esc(fakeType)}</dd></div>` : '') +
      `<div><dt>${t('size')}</dt><dd>${fmtSize(r.size)}</dd></div></dl>`;
    let body = r.findings.length ? `<ul class="findings">${r.findings.map(findingHtml).join('')}</ul>` : `<p class="note">${t('greenNote')}</p>`;
    if (r.apk && r.apk.groups.length) {
      body += `<div class="block"><h4>${t('permsTitle')}${r.apk.package ? ` <small>${t('pkg')}: <code>${esc(r.apk.package)}</code></small>` : ''}</h4><ul class="perms">` +
        r.apk.groups.map((g) => `<li class="${g.severity}"><span>${esc(I18N.perms[lang][g.group] || g.group)}</span><code>${g.perms.map(esc).join(', ')}</code></li>`).join('') + '</ul></div>';
    }
    if (r.entries && r.entries.length) {
      body += `<div class="block"><h4>${t('entriesTitle')}</h4><ul class="entries">` +
        r.entries.map((e) => `<li><code>${esc(e.name)}</code>${e.encrypted ? ` <span class="tag">${t('locked')}</span>` : ''}</li>`).join('') + '</ul></div>';
    }
    if (r.links && r.links.length) {
      body += `<div class="block"><h4>${t('linksTitle')}</h4><ul class="links">` +
        r.links.map((l) => `<li><code>${esc(l.url)}</code>${l.reasons.map((x) => ` <span class="tag bad">${esc(I18N.reasons[lang][x] || x)}</span>`).join('')}</li>`).join('') + '</ul></div>';
    }
    if (r.sha256) {
      body += `<div class="block hash"><h4>${t('fingerprint')}</h4><code class="sha">${esc(r.sha256)}</code>` +
        `<p><a href="https://www.virustotal.com/gui/file/${esc(r.sha256)}" target="_blank" rel="noopener noreferrer">${t('vtLink')}</a> <small>${t('vtNote')}</small></p></div>`;
    }
    const head = `<header><span class="badge" aria-hidden="true">${r.level === 'red' ? '✕' : r.level === 'yellow' ? '!' : '✓'}</span><div><h3 class="fname" dir="ltr">${esc(shownName)}</h3><span class="verdict">${t(r.level)}</span></div></header>`;
    if (r.level === 'green') return `<article class="card green" id="r${i}"><details><summary>${head}</summary>${typeRow}${body}</details></article>`;
    return `<article class="card ${r.level}" id="r${i}">${head}${typeRow}${body}</article>`;
  }

  function render() {
    const box = $('#results');
    if (!results.length) { box.innerHTML = ''; $('#respond').hidden = true; return; }
    const c = { red: 0, yellow: 0, green: 0 };
    results.forEach((r) => { if (c[r.level] != null) c[r.level]++; });
    const sorted = results.map((r, i) => [r, i]).sort((a, b) => RANK[a[0].level] - RANK[b[0].level]);
    const label = { red: t('statRed'), yellow: t('statYellow'), green: t('statGreen') };
    box.innerHTML = `<div class="summary"><div class="summary-head"><p>${t('summary', { n: results.length, red: c.red, yellow: c.yellow, green: c.green })}</p>` +
      `<button type="button" class="btn ghost small" id="clear">${t('clear')}</button></div>` +
      `<div class="stats">${['red', 'yellow', 'green'].map((k) => `<div class="stat ${k}"><b>${c[k]}</b><span>${label[k]}</span></div>`).join('')}</div>` +
      `<div class="bar">${['red', 'yellow', 'green'].map((k) => (c[k] ? `<span class="${k}" style="flex:${c[k]}"></span>` : '')).join('')}</div>` +
      (isDemo ? `<p class="demo-note">${t('demoNote')}</p>` : '') + '</div>' +
      sorted.map(([r, i]) => cardHtml(r, i)).join('');
    $('#clear').onclick = () => { results = []; isDemo = false; render(); setStatus(''); };
    $('#respond').hidden = !(c.red || c.yellow);
  }

  function setStatus(html) { const s = $('#status'); s.hidden = !html; s.innerHTML = html; }

  async function scanItems(items, demo) {
    isDemo = !!demo;
    if (!items.length) { setStatus(t('emptyFolder')); return; }
    setStatus('<span class="spinner" aria-hidden="true"></span>' + t('scanning'));
    results = [];
    for (const it of items.slice(0, 500)) {
      try {
        const bytes = it.bytes || new Uint8Array(await it.file.arrayBuffer());
        results.push(await Scan.analyze(it.name, bytes));
      } catch (e) {
        results.push({ name: it.name, level: 'error', findings: [] });
      }
    }
    setStatus('');
    render();
    $('#results').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  const fromFileList = (list) => [...list].filter((f) => !/(^|\/)\.[^/]*$/.test(f.webkitRelativePath || f.name)).map((f) => ({ name: f.name, file: f }));

  // ---------- wiring ----------
  document.querySelectorAll('[data-lang]').forEach((b) => b.addEventListener('click', () => { lang = b.dataset.lang; store.set('boo-lang', lang); applyUi(); render(); }));
  $('#files').addEventListener('change', (e) => { scanItems(fromFileList(e.target.files)); e.target.value = ''; });
  $('#folder').addEventListener('change', (e) => { scanItems(fromFileList(e.target.files)); e.target.value = ''; });
  $('#demo').addEventListener('click', async () => scanItems(await Samples.all(), true));
  $('#nameForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const v = $('#nameInput').value.trim();
    if (!v) { $('#nameInput').focus(); return; }
    isDemo = false; setStatus('');
    results = [Scan.analyzeName(v)];
    render();
    $('#results').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  if (!('webkitdirectory' in document.createElement('input')) || /Android|iPhone|iPad/i.test(navigator.userAgent)) $('#folderBtn').hidden = true;

  const drop = $('#drop');
  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', (e) => { if (e.dataTransfer && e.dataTransfer.files.length) scanItems(fromFileList(e.dataTransfer.files)); });

  // ---------- files shared from WhatsApp (PWA share target) ----------
  async function loadShared() {
    const params = new URLSearchParams(location.search);
    if (!params.has('shared') || !('caches' in window)) return;
    try {
      const cache = await caches.open('boo-shared');
      const keys = await cache.keys();
      const items = [];
      for (const req of keys) {
        const res = await cache.match(req);
        const name = decodeURIComponent(res.headers.get('x-file-name') || 'file');
        items.push({ name, bytes: new Uint8Array(await res.arrayBuffer()) });
        await cache.delete(req);
      }
      history.replaceState(null, '', location.pathname);
      if (items.length) { await scanItems(items); setStatus(t('shared', { n: items.length })); }
    } catch (e) { /* nothing shared */ }
  }

  applyUi();
  if ('serviceWorker' in navigator && location.protocol !== 'file:') navigator.serviceWorker.register('sw.js').catch(() => {});
  loadShared();
  window.__boo = { scanItems, get results() { return results; } };
})();

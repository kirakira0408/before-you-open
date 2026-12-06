/* Before You Open — service worker: offline cache + receive files shared from WhatsApp. */
const VERSION = 'boo-v6';
const V = '?v=6';
const ASSETS = ['./', 'index.html', 'css/style.css' + V, 'js/zip.js' + V, 'js/axml.js' + V, 'js/scan.js' + V, 'js/samples.js' + V, 'js/i18n.js' + V, 'js/app.js' + V, 'manifest.webmanifest', 'icons/icon-192.png', 'icons/icon-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(VERSION).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== VERSION && k !== 'boo-shared').map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method === 'POST' && url.pathname.endsWith('/share')) {
    e.respondWith((async () => {
      let n = 0;
      try {
        const form = await e.request.formData();
        const cache = await caches.open('boo-shared');
        for (const f of form.getAll('files')) {
          if (!f || typeof f === 'string') continue;
          await cache.put(new Request('./shared/' + Date.now() + '-' + n), new Response(f, { headers: { 'x-file-name': encodeURIComponent(f.name || 'file') } }));
          n++;
        }
      } catch (err) { /* ignore */ }
      return Response.redirect(new URL('./?shared=' + n, self.registration.scope).href, 303);
    })());
    return;
  }
  if (e.request.method !== 'GET' || url.origin !== location.origin) return;
  // network first (fresh code after deploys), cache fallback (offline)
  e.respondWith(fetch(e.request).then((res) => {
    if (res.ok) { const copy = res.clone(); caches.open(VERSION).then((c) => c.put(e.request, copy)); }
    return res;
  }).catch(() => caches.match(e.request, { ignoreSearch: true })));
});

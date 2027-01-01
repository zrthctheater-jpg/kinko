const C = 'vault-v6', F = ['./', 'index.html', 'app.js', 'manifest.webmanifest', 'icon.png'];
self.addEventListener('install', e => e.waitUntil(caches.open(C)
  .then(c => c.addAll(F.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys()
  .then(k => Promise.all(k.filter(n => n !== C).map(n => caches.delete(n)))).then(() => self.clients.claim())));
// 通信できれば最新を取り、できなければ保存分を使う
self.addEventListener('fetch', e => e.respondWith(fetch(e.request, { cache: 'no-cache' })
  .then(r => { if (r.ok) { const copy = r.clone(); caches.open(C).then(c => c.put(e.request, copy)); } return r; })
  .catch(() => caches.match(e.request))));

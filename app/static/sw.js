const CACHE = 'askaria-v6';
const ASSETS = [
  '/',
  '/static/index.html',
  '/static/manifest.json',
  '/static/favicon.ico',
  '/static/favicon.svg',
  '/static/favicon-96x96.png',
  '/static/icon-192.png',
  '/static/icon-512.png',
  '/static/apple-touch-icon.png',
  '/static/logo.webp',
];

// Chemins qui ne doivent jamais être servis depuis le cache : données
// personnelles, flux audio, API et médias.
const NO_CACHE = [
  '/admin', '/invite', '/auth/', '/getall/', '/stream/', '/file/', '/img/', '/lyrics', '/playlists',
  '/search', '/scan', '/users/', '/stats/', '/favourite', '/favourites',
  '/track/', '/radio', '/album/', '/artist/', '/genres', '/decades',
  '/downloader/', '/health',
];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;

  let url;
  try { url = new URL(req.url); } catch (_) { return; }
  if (url.origin !== self.location.origin) return;
  if (NO_CACHE.some(p => url.pathname.startsWith(p))) return;

  const isDoc =
    req.mode === 'navigate' ||
    url.pathname === '/' ||
    url.pathname === '/static/index.html';

  if (isDoc) {
    // Network-first pour le document : une nouvelle version du lecteur est
    // servie dès qu'elle est disponible, le cache ne sert qu'au mode hors-ligne.
    e.respondWith(
      fetch(req)
        .then(res => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then(c => c.put(req, copy)).catch(() => {});
          }
          return res;
        })
        .catch(() =>
          caches.match(req).then(hit => hit || caches.match('/static/index.html'))
        )
    );
    return;
  }

  // Cache-first pour les assets statiques (icônes, manifeste, polices…).
  e.respondWith(
    caches.match(req).then(hit => {
      if (hit) return hit;
      return fetch(req).then(res => {
        if (res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then(c => c.put(req, copy)).catch(() => {});
        }
        return res;
      });
    })
  );
});

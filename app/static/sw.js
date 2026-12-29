// Service worker Askaria — coque PWA hors-ligne (PWA-01 → PWA-09).
// Servi à la racine `/sw.js` avec scope `/` (Service-Worker-Allowed: /).
const CACHE = 'askaria-v8';
// Assets strictement nécessaires à la coque hors-ligne : polices et QR
// auto-hébergés, aucune ressource tierce (≈ 360 Ko < 500 Ko, PWA-02).
const ASSETS = [
  '/',
  '/static/manifest.json',
  '/static/favicon.ico',
  '/static/fonts.css',
  '/static/fonts/dmsans-latin.woff2',
  '/static/fonts/dmsans-latin-ext.woff2',
  '/static/fonts/syne-latin.woff2',
  '/static/fonts/syne-latin-ext.woff2',
  '/static/qrcode.min.js',
  '/static/favicon-96x96.png',
  '/static/icon-192.png',
  '/static/icon-512.png',
  '/static/icon-maskable-192.png',
  '/static/icon-maskable-512.png',
  '/static/apple-touch-icon.png',
];

// Liste noire explicite (SEC-05 / PWA-09) : jamais en cache, ni par préfixe
// ni par type de contenu. Le SW contrôle toute l'origine : les routes racine
// /download, /waveform, /ping et /lastfm sont donc exclues ici.
const NO_CACHE = [
  '/admin', '/invite', '/auth/', '/getall/', '/stream/', '/file/', '/img/',
  '/lyrics', '/playlists', '/search', '/scan', '/users/', '/stats/',
  '/favourite', '/favourites', '/track/', '/radio', '/album/', '/artist/',
  '/genres', '/decades', '/downloader/', '/health', '/download', '/waveform',
  '/ping', '/lastfm', '/sw.js',
];

function isCacheablePath(pathname) {
  if (NO_CACHE.some(p => pathname === p || pathname.startsWith(p))) return false;
  if (pathname === '/static/invite.html' || pathname === '/static/admin.html') return false;
  // Seuls les documents et assets statiques connus sont mis en cache.
  if (pathname === '/' || pathname === '/index.html') return true;
  if (!pathname.startsWith('/static/')) return false;
  if (pathname.endsWith('/sw.js')) return false;
  return /\.(?:css|js|mjs|json|webmanifest|png|jpe?g|webp|svg|ico|woff2?)$/i
    .test(pathname);
}

function responseIsCacheable(res) {
  if (!res || !res.ok) return false;
  if (res.type === 'opaque') return false;
  const cc = (res.headers.get('cache-control') || '').toLowerCase();
  if (cc.includes('no-store') || cc.includes('private')) return false;
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  if (ct.startsWith('audio/') || ct.startsWith('video/') || ct.includes('text/html')) {
    return false;
  }
  const cd = (res.headers.get('content-disposition') || '').toLowerCase();
  if (cd.startsWith('attachment')) return false;
  return true;
}

self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(CACHE)
      .then(c => Promise.allSettled(ASSETS.map(a => c.add(a))))
  );
});

// Le nouveau worker reste en attente jusqu'au clic « Recharger » du bandeau :
// le client envoie alors {type: 'SKIP_WAITING'}.
self.addEventListener('message', e => {
  if (e.data && e.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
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
  if (!isCacheablePath(url.pathname)) return;

  const isDoc =
    req.mode === 'navigate' ||
    url.pathname === '/' ||
    url.pathname === '/index.html';

  if (isDoc) {
    // Network-first pour le document : le cache ne sert qu'au hors-ligne.
    e.respondWith(
      fetch(req)
        .then(res => {
          const cc = (res.headers.get('cache-control') || '').toLowerCase();
          if (res.ok && !cc.includes('no-store')) {
            const copy = res.clone();
            caches.open(CACHE).then(c => c.put('/', copy)).catch(() => {});
          }
          return res;
        })
        .catch(() => caches.match('/'))
    );
    return;
  }

  // Cache-first borné aux assets statiques autorisés uniquement.
  e.respondWith(
    caches.match(req).then(hit => {
      if (hit) return hit;
      return fetch(req).then(res => {
        if (responseIsCacheable(res)) {
          const copy = res.clone();
          caches.open(CACHE).then(c => c.put(req, copy)).catch(() => {});
        }
        return res;
      });
    })
  );
});

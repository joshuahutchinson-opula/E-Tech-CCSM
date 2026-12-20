// Shared by the dashboard (index.html) and the field app (/mobile, and "/" on
// the app's own mobile. address, which serves nothing else).
// Network-first for same-origin pages and assets, so a deploy shows up on
// the next load; the cached copy is only used when the network fails.
// /api/ calls and cross-origin requests are never intercepted.
const CACHE_NAME = 'cams-v4';
const MOBILE_HOST = self.location.hostname.indexOf('mobile.') === 0;
const SHARED = [
  '/',
  '/index.html',
  '/mobile',
  '/field-app.html',
  '/field-manifest.json',
  '/logo.png',
  '/logo-light.png',
  '/favicon.png',
  '/192.png',
  '/512.png',
  '/vendor/tabler-icons-2.47.0/tabler-icons.min.css',
  '/vendor/tabler-icons-2.47.0/fonts/tabler-icons.woff2',
  '/vendor/tabler-icons-2.47.0/fonts/tabler-icons.woff',
  '/vendor/dompurify-3.0.6/purify.min.js'
];
const ASSETS = MOBILE_HOST
  ? SHARED.filter((a) => a !== '/index.html' && a !== '/mobile')
  : SHARED.concat('/particles.js');

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;

  event.respondWith(
    fetch(request)
      .then((response) => {
        if (response.ok && response.type === 'basic') {
          const copy = response.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
        }
        return response;
      })
      .catch(() => caches.match(request, { ignoreSearch: url.pathname.startsWith('/vendor/') })
        .then((cached) => cached || (request.mode === 'navigate'
          ? caches.match(!MOBILE_HOST && url.pathname.startsWith('/mobile') ? '/mobile' : '/')
          : undefined))
        .then((cached) => cached || Response.error()))
  );
});

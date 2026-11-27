/* ============================================================
   SENTINEL — Service Worker (PWA support)
   Strategi: cache-first untuk aset statis, network-first untuk
   navigasi HTML. Permintaan ke Supabase/API tidak di-cache.
   ============================================================ */
'use strict';

const CACHE = 'sentinel-v5';
const CORE = [
  'index.html', 'login.html', 'register.html', 'dashboard.html',
  'message-analyzer.html', 'link-scanner.html', 'anti-surveillance.html',
  'application-audit.html', 'network-monitor.html', 'account-security.html',
  'file-analyzer.html', 'incident-report.html', 'alert-center.html',
  'knowledge-center.html', 'ai-assistant.html', 'admin.html', 'settings.html',
  'manifest.json',
  'assets/css/style.css', 'assets/css/dashboard.css', 'assets/css/settings.css', 'assets/css/responsive.css',
  'assets/js/config.js', 'assets/js/supabase.js', 'assets/js/app.js', 'assets/js/auth.js', 'assets/js/settings.js',
  'assets/images/logo.svg'
];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(CORE)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET') return;
  // Jangan cache API/auth/layanan eksternal
  if (url.pathname.includes('/functions/v1') || url.pathname.includes('/api/') ||
      /supabase\.co|ipapi\.co|ipwho\.is|pwnedpasswords|cloudflare-dns/.test(url.hostname)) return;

  if (e.request.mode === 'navigate' || (url.pathname.endsWith('.html') || url.pathname === '/' || url.pathname.endsWith('/'))) {
    // Network-first untuk halaman
    e.respondWith(
      fetch(e.request).then(res => {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(e.request, copy)).catch(() => {});
        return res;
      }).catch(() => caches.match(e.request).then(r => r || caches.match('index.html')))
    );
    return;
  }
  // JS/CSS: network-first agar pembaruan kode selalu terpakai (fallback cache saat offline)
  if (/\.(js|css)(\?|$)/.test(url.pathname)) {
    e.respondWith(
      fetch(e.request).then(res => {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(e.request, copy)).catch(() => {});
        return res;
      }).catch(() => caches.match(e.request))
    );
    return;
  }
  // Cache-first untuk gambar & font
  e.respondWith(
    caches.match(e.request).then(hit => hit || fetch(e.request).then(res => {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(e.request, copy)).catch(() => {});
      return res;
    }))
  );
});

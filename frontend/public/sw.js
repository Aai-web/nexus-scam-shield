const CACHE_NAME = "nexus-scam-shield-v3";
const APP_SHELL = [
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/icon.svg",
  "/icon-192.png",
  "/icon-512.png",
  "/offline-recovery.json",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(APP_SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") {
    return;
  }

  const url = new URL(request.url);

  // Strictly network-first (never serve cached stale scan results or security posture for /api/*)
  if (url.pathname.startsWith("/api/")) {
    event.respondWith(
      fetch(request).catch(
        () =>
          new Response(
            JSON.stringify({
              detail: "Offline: Live AI scan API requires connectivity. Open Offline Recovery Vault for emergency steps.",
            }),
            {
              status: 503,
              headers: { "Content-Type": "application/json" },
            }
          )
      )
    );
    return;
  }

  // Only handle same-origin app shell & static assets
  if (url.origin !== self.location.origin) {
    return;
  }

  // Navigation & emergency recovery vault: network-first with instant cached fallback
  if (request.mode === "navigate" || url.pathname === "/offline-recovery.json") {
    event.respondWith(
      fetch(request)
        .then((resp) => {
          if (resp && resp.status === 200) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
          }
          return resp;
        })
        .catch(() => caches.match(request).then((cached) => cached || caches.match("/index.html")))
    );
    return;
  }

  // Static build assets (JS/CSS/SVG/PNG/JPG): stale-while-revalidate for instant native mobile launch
  event.respondWith(
    caches.match(request).then((cached) => {
      const networkFetch = fetch(request)
        .then((resp) => {
          if (resp && resp.status === 200) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
          }
          return resp;
        })
        .catch(() => cached);
      return cached || networkFetch;
    })
  );
});

self.addEventListener("push", (event) => {
  const data = event.data
    ? event.data.json()
    : { title: "Nexus Scam Shield Alert", body: "A family member flagged a scam." };
  event.waitUntil(
    self.registration.showNotification(data.title || "Nexus Scam Shield Alert", {
      body: data.body || "Stay alert and check the app.",
      icon: "/icon-192.png",
      badge: "/icon-192.png",
    })
  );
});

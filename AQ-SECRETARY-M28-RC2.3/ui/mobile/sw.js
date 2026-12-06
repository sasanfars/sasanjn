/* AQ-PET Mobile service worker: offline shell + system notifications.
   API responses are never cached (they are signed, per-request and private). */
const SHELL = "aqpet-shell-v1";
const FILES = ["/ui/mobile/index.html", "/ui/mobile/app.js", "/ui/mobile/mobile.css", "/ui/mobile/manifest.webmanifest",
  "/ui/mobile/icon-192.png", "/ui/mobile/icon-512.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(SHELL).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== SHELL).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin || url.pathname.startsWith("/api/") || e.request.method !== "GET") return;
  e.respondWith(fetch(e.request).then((r) => {
    if (r.ok && FILES.includes(url.pathname)) caches.open(SHELL).then((c) => c.put(e.request, r.clone()));
    return r;
  }).catch(() => caches.match(e.request)));
});

// The page asks the worker to raise a system notification (works while the PWA runs in the background).
self.addEventListener("message", (e) => {
  const m = e.data || {};
  if (m.type === "notify") {
    self.registration.showNotification(m.title, {
      body: m.body || "", tag: m.tag, renotify: m.priority === "critical", requireInteraction: m.priority === "critical",
      icon: "/ui/mobile/icon-192.png", badge: "/ui/mobile/icon-192.png", data: {tab: m.tab || "alerts"},
      silent: !!m.silent,
    });
  }
});

// Web Push (background delivery while the app is closed) needs an external push service (FCM/APNs/Mozilla
// autopush) and VAPID keys. That is a third-party provider and is NOT enabled in RC2 (status: PLANNED).
self.addEventListener("push", (e) => {
  const d = e.data ? e.data.json() : {title: "AQ-Secretary", body: ""};
  e.waitUntil(self.registration.showNotification(d.title, {body: d.body, icon: "/ui/mobile/icon-192.png"}));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({type: "window"}).then((cs) => {
    for (const c of cs) { if ("focus" in c) { c.postMessage({type: "open-tab", tab: e.notification.data.tab}); return c.focus(); } }
    return self.clients.openWindow("/ui/mobile/index.html#" + (e.notification.data.tab || "alerts"));
  }));
});

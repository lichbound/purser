// The portal's service worker (D33-C2): it shows a Purser notice and opens the portal.
// It holds no session and never decides anything; the notice's text is fixed by the gateway.
"use strict";

const FALLBACK = { title: "Purser", body: "Something is waiting for you.", kind: "waiting" };

self.addEventListener("push", (event) => {
  let notice = FALLBACK;
  try { notice = { ...FALLBACK, ...event.data.json() }; } catch {}
  event.waitUntil((async () => {
    await self.registration.showNotification(String(notice.title).slice(0, 60), {
      body: String(notice.body).slice(0, 160), tag: String(notice.kind).slice(0, 20), icon: "/icon.svg",
    });
    // Tell any open portal page to refresh; the page then asks the gateway itself.
    const open = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const c of open) c.postMessage({ purser: "notice" });
  })());
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const c of open) { if ("focus" in c) return c.focus(); }
    return self.clients.openWindow("/");
  })());
});

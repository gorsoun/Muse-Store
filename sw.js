// App shell cache; network-first for pages so updates arrive automatically.
// Never cache Todoist API.
var CACHE = "pokupki-v8";
var SHELL = ["/", "/index.html", "/manifest.json", "/icon-rounded.svg", "/icon-192.png", "/icon-512.png"];
self.addEventListener("install", function (e) {
  e.waitUntil(caches.open(CACHE).then(function (c) { return c.addAll(SHELL); }).then(function(){ return self.skipWaiting(); }));
});
self.addEventListener("activate", function (e) {
  e.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function(k){return k!==CACHE;}).map(function(k){return caches.delete(k);}));
  }).then(function(){ return self.clients.claim(); }));
});
self.addEventListener("fetch", function (e) {
  var url = new URL(e.request.url);
  if (url.hostname === "api.todoist.com" || url.hostname === "app.todoist.com") return; // network only
  if (e.request.method !== "GET") return;
  if (url.pathname === "/dashboard" || url.pathname === "/dashboard.html") return; // network only, never stale dashboard
  if (url.pathname.indexOf("/i/") === 0) return; // invite pages carry a token: never cache
  e.respondWith(
    fetch(e.request).then(function (res) {
      var copy = res.clone();
      caches.open(CACHE).then(function (c) { c.put(e.request, copy); });
      return res;
    }).catch(function () { return caches.match(e.request); })
  );
});

// Web Push: another family member added an item from Balabos.
// Payload is encrypted by the worker; here it arrives decrypted.
self.addEventListener("push", function (e) {
  var data = {};
  try { data = e.data ? e.data.json() : {}; } catch (err) {
    try { data = { body: e.data ? e.data.text() : "" }; } catch (err2) { data = {}; }
  }
  var title = data.title || "Balabos";
  // Unique tag per addition: a fixed tag makes Android replace the
  // previous notification, and the replacement can arrive silently
  // even with renotify. A fresh tag is a fresh notification, so the
  // phone sounds and vibrates for every added item.
  var eventId = data.eventId ||
    (Date.now() + "-" + Math.random().toString(36).slice(2));
  var options = {
    body: data.body || "",
    icon: "icon-192.png",
    badge: "icon-192.png",
    tag: "balabos-new-item-" + eventId,
    renotify: true,
    silent: false,
    requireInteraction: true,
    timestamp: data.timestamp || Date.now(),
    vibrate: [200, 80, 200, 80, 200],
    data: { url: "/", eventId: eventId }
  };
  // Relay to an open, focused page: Android does not sound the
  // notification while the app is in front, so the page itself plays
  // the in-app tone, vibrates and refreshes (deduplicated with its
  // polling detection). The notification is still shown, as Web Push
  // requires a user-visible notification for every push.
  var relay = self.clients.matchAll({ type: "window", includeUncontrolled: true })
    .then(function (clients) {
      clients.forEach(function (client) {
        if (client.focused && client.visibilityState === "visible") {
          client.postMessage({
            type: "balabos-push",
            kind: data.kind === "changed" ? "changed" : "added",
            itemName: data.itemName || "",
            eventId: eventId
          });
        }
      });
    }).catch(function () {});
  e.waitUntil(Promise.all([relay, self.registration.showNotification(title, options)]));
});
self.addEventListener("notificationclick", function (e) {
  e.notification.close();
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(function (clients) {
      for (var i = 0; i < clients.length; i++) {
        var client = clients[i];
        if ("focus" in client) {
          if ("navigate" in client) {
            try { client.navigate("/"); } catch (err) {}
          }
          return client.focus();
        }
      }
      return self.clients.openWindow("/");
    })
  );
});
// Browser rotated the subscription: re-subscribe with the same key.
// The app re-registers the new endpoint with the worker on next open
// (it syncs the subscription whenever notifications are enabled).
self.addEventListener("pushsubscriptionchange", function (e) {
  var key = e.oldSubscription && e.oldSubscription.options &&
    e.oldSubscription.options.applicationServerKey;
  if (!key) return;
  e.waitUntil(self.registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: key
  }).catch(function () {}));
});

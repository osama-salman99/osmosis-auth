// Admin's notifications (a new sign-up). The server encrypts each one for this phone; the phone's push service
// wakes this worker, which draws it. iOS cancels the subscription of an app that receives a push without showing
// one, so every push shows a notification. Silent: no sound or vibration, only the notification.
self.addEventListener('install', function () { self.skipWaiting(); });
self.addEventListener('activate', function (event) { event.waitUntil(self.clients.claim()); });

self.addEventListener('push', function (event) {
  var m = {};
  try { m = event.data ? event.data.json() : {}; } catch (e) { m = { body: event.data ? event.data.text() : '' }; }
  event.waitUntil(self.registration.showNotification(m.title || 'Admin', {
    body: m.body || '',
    tag: m.tag || undefined,
    icon: '/icon-192.png',
    silent: true,
    data: { url: m.url || '/' }
  }));
});

// A tap opens Admin; one already open is brought forward (coming back refreshes its list).
self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var url = new URL((event.notification.data && event.notification.data.url) || '/', self.location.origin).href;
  event.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(function (open) {
    for (var i = 0; i < open.length; i++) {
      if ('focus' in open[i]) return open[i].focus().catch(function () {});
    }
    return self.clients.openWindow(url);
  }));
});

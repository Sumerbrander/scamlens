// Minimal service worker so Android can install ScamLens and use the share target.
// Network-first; checks always need the network, so nothing sensitive is cached.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", () => {});

const CACHE="pattern-scanner-v1";
self.addEventListener("install",e=>{self.skipWaiting();});
self.addEventListener("activate",e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE).map(k=>caches.delete(k)))));});
self.addEventListener("fetch",e=>{
  const u=new URL(e.request.url);
  if(u.origin!==location.origin) return;               // GitHub API: network only
  if(u.pathname.endsWith("results.json")) return;      // always fresh results
  e.respondWith(fetch(e.request).then(r=>{
    const c=r.clone(); caches.open(CACHE).then(x=>x.put(e.request,c)); return r;
  }).catch(()=>caches.match(e.request)));
});

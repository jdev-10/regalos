/* Guarda la página para abrirla sin internet. Nunca guarda datos: esos llegan cifrados desde GitHub. */
const V='regalos-c2f538de4d',F=["./", "index.html", "app.js", "manifest.webmanifest", "fonts/iconos.woff2", "fonts/nunito-sans.woff2", "fonts/unbounded-500.woff2", "fonts/unbounded-700.woff2", "icono-180.png", "icono-192.png", "icono-512.png"];
self.addEventListener('install',e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(F)).then(()=>self.skipWaiting()));});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==V).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin)return;
 if(u.pathname.endsWith('/config.json')){e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));return;}
 e.respondWith(fetch(e.request).then(r=>{if(r.ok){const c=r.clone();caches.open(V).then(x=>x.put(e.request,c));}return r;}).catch(()=>caches.match(e.request,{ignoreSearch:true})));});

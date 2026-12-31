/* Regalos entre amigos · versión 84f6d340b9 */
/* Regalos entre amigos · datos cifrados en GitHub.
   Todo se cifra y descifra dentro del dispositivo (AES-GCM 256). GitHub solo guarda datos ilegibles.
   - config.json (repositorio público): datos de acceso cifrados con la contraseña del grupo.
   - datos.bin (repositorio privado): perfiles, secciones, paleta y marcas de "apartado".
   - img/<id>.bin: cada foto, cifrada.
   - grupos/<id>.bin: cada grupo con su carrito, cifrado con la contraseña propia del grupo. */
(()=>{
'use strict';
const ITER=600000,ITER_G=300000,MAIN='datos.bin',API='https://api.github.com';
const te=new TextEncoder(),td=new TextDecoder();
const clone=o=>o==null?o:JSON.parse(JSON.stringify(o));
const stable=o=>JSON.stringify(o,(k,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.keys(v).sort().reduce((a,x)=>(a[x]=v[x],a),{}):v);
const b64e=u8=>{let s='';for(let i=0;i<u8.length;i+=0x8000)s+=String.fromCharCode.apply(null,u8.subarray(i,i+0x8000));return btoa(s);};
const b64d=s=>{const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const rid=(n=20)=>{const a='abcdefghijklmnopqrstuvwxyz0123456789',r=rnd(n);let s='';for(const x of r)s+=a[x%36];return s;};
const cat=(...a)=>{const o=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){o.set(x,i);i+=x.length;}return o;};
const E=(code,msg)=>Object.assign(new Error(msg||code),{code});

/* ---------- cifrado ---------- */
async function kdf(pw,salt,iter,ext=false){const base=await crypto.subtle.importKey('raw',te.encode(String(pw).normalize('NFC')),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},ext,['encrypt','decrypt']);}
async function seal(key,bytes,aad){const iv=rnd(12),ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:te.encode(aad)},key,bytes));return cat(Uint8Array.of(1),iv,ct);}
async function unseal(key,bytes,aad){if(!bytes||bytes[0]!==1)throw E('formato');
 try{return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.subarray(1,13),additionalData:te.encode(aad)},key,bytes.subarray(13)));}catch(e){throw E('clave');}}
const canZ=typeof CompressionStream==='function'&&typeof DecompressionStream==='function';
async function pack(obj){const raw=te.encode(JSON.stringify(obj));if(!canZ)return cat(Uint8Array.of(0),raw);
 const g=new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer());return cat(Uint8Array.of(1),g);}
async function unpack(u8){let b=u8.subarray(1);if(u8[0]===1){if(typeof DecompressionStream!=='function')throw E('viejo','Actualiza tu navegador para abrir los datos.');
  b=new Uint8Array(await new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());}return JSON.parse(td.decode(b));}
const sealJ=async(key,obj,aad)=>seal(key,await pack(obj),aad);
const openJ=async(key,bytes,aad)=>unpack(await unseal(key,bytes,aad));
async function gitSha(u8){const d=new Uint8Array(await crypto.subtle.digest('SHA-1',cat(te.encode(`blob ${u8.length}\0`),u8)));return [...d].map(x=>x.toString(16).padStart(2,'0')).join('');}

/* ---------- almacenamiento del dispositivo ---------- */
const idb=(()=>{let dbp=null,mem=new Map(),broken=false;
 const open=()=>dbp||(dbp=new Promise((res,rej)=>{let r;try{r=indexedDB.open('regalos-gh',1);}catch(e){rej(e);return;}r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error);}));
 const run=async(mode,fn)=>{const db=await open();return new Promise((res,rej)=>{const t=db.transaction('kv',mode),q=fn(t.objectStore('kv'));t.oncomplete=()=>res(q&&q.result);t.onerror=()=>rej(t.error);t.onabort=()=>rej(t.error);});};
 const safe=async(f,fb)=>{if(broken)return fb();try{return await f();}catch(e){if(e&&e.name==='DataCloneError')throw e;broken=true;return fb();}};
 return {get:k=>safe(()=>run('readonly',s=>s.get(k)),()=>mem.get(k)),set:(k,v)=>safe(()=>run('readwrite',s=>s.put(v,k)),()=>{mem.set(k,v);}),
  del:k=>safe(()=>run('readwrite',s=>s.delete(k)),()=>{mem.delete(k);}),clear:()=>safe(()=>run('readwrite',s=>s.clear()),()=>{mem.clear();}),
  keys:()=>safe(()=>run('readonly',s=>s.getAllKeys()),()=>[...mem.keys()])};})();
/* Guarda una llave sin poder extraerla; si el navegador no lo permite, guarda sus bytes. */
async function keepKey(name,pw,salt,iter){let k=await kdf(pw,salt,iter,false);
 try{await idb.set(name,k);}catch(e){const kx=await kdf(pw,salt,iter,true);await idb.set(name,{raw:b64e(new Uint8Array(await crypto.subtle.exportKey('raw',kx)))});k=kx;}return k;}
async function loadKey(name){const v=await idb.get(name);if(!v)return null;if(v.raw)return crypto.subtle.importKey('raw',b64d(v.raw),'AES-GCM',false,['encrypt','decrypt']);return v;}
const ls={get:k=>{try{return localStorage.getItem(k);}catch(e){return null;}},set:(k,v)=>{try{v==null?localStorage.removeItem(k):localStorage.setItem(k,v);}catch(e){}}};

/* ---------- GitHub ---------- */
let CF=null,DEK=null,GSALT=null;
const enc=p=>p.split('/').map(encodeURIComponent).join('/');
async function gh(path,{method='GET',body,raw=false,etag=null,repoInfo=false,sub=null,cf=CF}={}){
 const base=`${API}/repos/${enc(cf.owner)}/${enc(cf.repo)}`,url=repoInfo?base:sub?`${base}/${sub}`:`${base}/contents/${enc(path)}`+(method==='GET'?`?ref=${encodeURIComponent(cf.branch||'main')}`:'');
 const h={'Authorization':'Bearer '+cf.token,'Accept':raw?'application/vnd.github.raw+json':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'};
 if(etag)h['If-None-Match']=etag;if(body)h['Content-Type']='application/json';
 let r;try{r=await fetch(url,{method,headers:h,body:body?JSON.stringify(body):undefined,cache:'no-store',referrerPolicy:'no-referrer'});}catch(e){throw E('offline','Sin conexión');}
 if(r.status===401)throw E('token','El permiso de GitHub ya no funciona.');
 if(r.status===403||r.status===429){const lim=r.status===429||r.headers.get('x-ratelimit-remaining')==='0'||!!r.headers.get('retry-after')||/rate limit/i.test(await r.clone().text().catch(()=>''));
  throw E(lim?'limite':'permiso',lim?'GitHub pidió esperar un momento. Se volverá a intentar solo.':'El permiso de GitHub no deja hacer esto.');}
 if(r.status>=500)throw E('servidor','GitHub no respondió.');
 return r;}
/* Lee un archivo de GitHub. Primero la respuesta normal (JSON con base64); si lo que llega no es un
   archivo de la página (todos empiezan con el byte 1), prueba "tal cual" y como "blob". Guarda qué llegó
   en cada intento para el diagnóstico, sin datos ni contraseñas. */
const okB=b=>!!b&&b.length>13&&b[0]===1;
const hex=b=>b?[...b.subarray(0,6)].map(x=>x.toString(16).padStart(2,'0')).join(' '):'—';
async function gunzipIf(b){if(b&&b.length>2&&b[0]===0x1f&&b[1]===0x8b&&typeof DecompressionStream==='function'){try{return new Uint8Array(await new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());}catch(e){}}return b;}
const DIAG=[];
const bodyText=async r=>td.decode(await gunzipIf(new Uint8Array(await r.arrayBuffer())));
const bodyJSON=async r=>{try{return JSON.parse(await bodyText(r));}catch(e){return null;}};
function diag(x){DIAG.push({t:new Date().toISOString().slice(11,19),...x});if(DIAG.length>30)DIAG.shift();}
async function viaBlob(sha,cf,path){const rb=await gh('',{sub:'git/blobs/'+encodeURIComponent(sha),cf});const info={archivo:path,modo:'blob',http:rb.status,tipo:rb.headers.get('content-type')};
 if(!rb.ok){diag(info);return null;}const txt=await bodyText(rb);let jb=null;try{jb=JSON.parse(txt);}catch(e){}
 const b=jb&&typeof jb.content==='string'&&jb.encoding==='base64'?b64d(jb.content.replace(/\s+/g,'')):null;
 diag({...info,largo:txt.length,json:!!jb,bytes:b?b.length:0,inicio:hex(b)});return b;}
/* GitHub a veces "convierte" un archivo que cree que es texto (pasó con UTF-16), y cambia los bytes.
   Por eso se comprueba la huella (sha) de lo que llega contra la que GitHub dice tener; si no coincide,
   se pide el archivo como "blob", que siempre llega intacto. */
async function getFile(path,etag,cf){const r=await gh(path,{etag,cf});
 if(r.status===304)return {same:true};if(r.status===404)return null;if(!r.ok)throw E('http'+r.status);
 const et=r.headers.get('ETag'),txt=await bodyText(r);let j=null;try{j=JSON.parse(txt);}catch(e){}
 if(!j||Array.isArray(j)||typeof j.sha!=='string')throw E('formato',`GitHub mandó algo que no se reconoce (${path}).`);
 const sha=j.sha,good=async b=>!!b&&(typeof j.size!=='number'||b.length===j.size)&&await gitSha(b)===sha;
 let bytes=typeof j.content==='string'&&j.content?b64d(j.content.replace(/\s+/g,'')):null;
 const ok1=await good(bytes);
 diag({archivo:path,modo:'normal',http:r.status,tipo:r.headers.get('content-type'),json:true,type:j.type,encoding:j.encoding,size:j.size,bytes:bytes?bytes.length:0,inicio:hex(bytes),intacto:ok1?'sí':'no'});
 if(!ok1){bytes=await viaBlob(sha,cf,path);
  if(!(await good(bytes))){bytes=null;try{const r2=await gh(path,{raw:true,cf});if(r2.ok){const b2=await gunzipIf(new Uint8Array(await r2.arrayBuffer()));const g2=await good(b2);diag({archivo:path,modo:'tal cual',http:r2.status,bytes:b2.length,inicio:hex(b2),intacto:g2?'sí':'no'});if(g2)bytes=b2;}}catch(e){diag({archivo:path,modo:'tal cual',error:e.code||e.message});}}}
 if(!bytes)throw E('formato',`GitHub no entregó ${path} intacto.`);
 return {bytes,etag:et,sha};}
async function putFile(path,bytes,sha,message,cf){const r=await gh(path,{method:'PUT',cf,body:{message,content:b64e(bytes),branch:(cf||CF).branch||'main',...(sha?{sha}:{})}});
 if(r.status===409||r.status===422)throw E('choque');if(r.status===404)throw E('repo','No se encontró el repositorio de datos.');if(!r.ok)throw E('http'+r.status);
 const j=await bodyJSON(r);if(!j||!j.content)throw E('formato','GitHub no confirmó el guardado.');return j.content.sha;}
async function delFile(path,sha,message){const r=await gh(path,{method:'DELETE',body:{message,sha,branch:CF.branch||'main'}});
 if(r.status===404)return;if(r.status===409||r.status===422)throw E('choque');if(!r.ok)throw E('http'+r.status);}
async function listDir(path){const r=await gh(path);if(r.status===404)return [];if(!r.ok)throw E('http'+r.status);const j=await bodyJSON(r);return Array.isArray(j)?j:[];}

/* ---------- datos: cada documento lleva la hora de su último cambio ---------- */
const merge=(a,b)=>{const o={...a};for(const [p,e] of Object.entries(b||{}))if(!o[p]||e.t>=o[p].t)o[p]=e;return o;};
const M={remote:{},sha:null,etag:null,pend:{},fresh:false};          // datos.bin
const G=new Map();                                                     // grupos abiertos en este dispositivo
const newKeys=new Map();                                               // grupos nuevos que aún no se guardan
const view=s=>merge(s.remote,s.pend);
function nextT(s,p){const c=s.pend[p]||s.remote[p];return Math.max(Date.now(),c?c.t+1:0);}
function docsView(){const v={};for(const [p,e] of Object.entries(view(M)))if(e.d!=null)v[p]=e.d;
 G.forEach(g=>{for(const [p,e] of Object.entries(view(g)))if(e.d!=null)v[p]=e.d;});return v;}
let VIEW={};const L=new Set();let emitT=0;
function emit(){clearTimeout(emitT);emitT=setTimeout(()=>{VIEW=docsView();L.forEach(deliver);},0);}
const snapDoc=(p,d)=>({id:p.split('/').pop(),exists:d!==undefined,data:()=>clone(d),metadata:{fromCache:!M.fresh,hasPendingWrites:false}});
const colDocs=path=>{const n=path.split('/').length;return Object.entries(VIEW).filter(([p])=>p.startsWith(path+'/')&&p.split('/').length===n+1).map(([p,d])=>snapDoc(p,d));};
function deliver(l){try{if(l.t==='c'){const docs=colDocs(l.p);l.fn({docs,size:docs.length,empty:!docs.length,metadata:{fromCache:!M.fresh,hasPendingWrites:false},docChanges:()=>[]});}else l.fn(snapDoc(l.p,VIEW[l.p]));}catch(e){console.error(e);}}

/* marcas de "apartado": sin decir qué grupo ni qué contiene el carrito */
function marca(g){const v=view(g),gd=Object.entries(v).find(([p,e])=>p.startsWith('grupos/')&&e.d);if(!gd)return null;const items={},imgs=new Set();
 for(const [p,e] of Object.entries(v)){if(!p.startsWith('carrito/')||!e.d)continue;const c=e.d;
  if(c.item){const it=items[c.item]||(items[c.item]={n:0,c:0,r:0});it.n++;if(c.estado==='comprado')it.c++;if(c.revelado)it.r++;}
  if(typeof c.img==='string'&&c.img.startsWith('a:'))imgs.add(c.img.slice(2));}
 return {festejado:gd[1].d.festejado||'',items,imgs:[...imgs].sort()};}
function updMarca(g){if(!g.mid)return;const p='marcas/'+g.mid,m=marca(g),cur=view(M)[p];
 if(m===null){if(cur&&cur.d!=null){M.pend[p]={d:null,t:nextT(M,p)};savePend('main');schedule('main');}return;}
 if(cur&&cur.d&&stable(cur.d)===stable(m))return;M.pend[p]={d:m,t:nextT(M,p)};savePend('main');schedule('main');}

function write(path,data){const top=path.split('/')[0],d=data==null?null:clone(data);
 if(top==='grupos'||top==='carrito')return writeG(path,d);
 M.pend[path]={d,t:nextT(M,path)};savePend('main');emit();schedule('main');}
function groupOfCart(path){for(const [gid,g] of G)if(view(g)[path])return gid;return null;}
function writeG(path,d){const [top,id]=path.split('/');let gid=top==='grupos'?id:(d&&d.grupo)||groupOfCart(path);
 if(top==='grupos'&&d===null){return borrarGrupo(gid);}
 let g=G.get(gid);
 if(!g){const k=newKeys.get(gid);if(!k){if(d===null)return;throw E('sinclave','Para guardar este grupo hace falta su contraseña.');}
  g={gid,key:k,remote:{},sha:null,etag:null,pend:{},mid:rid(16)};G.set(gid,g);newKeys.delete(gid);rememberG();}
 if(top==='grupos'){const old=view(g)[path];d.mid=(old&&old.d&&old.d.mid)||g.mid;g.mid=d.mid;}
 g.pend[path]={d,t:nextT(g,path)};savePend(gid);updMarca(g);emit();schedule(gid);}
async function borrarGrupo(gid){const g=G.get(gid);if(!g)return;
 if(g.mid){const p='marcas/'+g.mid;M.pend[p]={d:null,t:nextT(M,p)};savePend('main');schedule('main');}
 G.delete(gid);rememberG();emit();
 try{if(!g.sha){const f=await getFile('grupos/'+gid+'.bin');if(f)g.sha=f.sha;}if(g.sha)await delFile('grupos/'+gid+'.bin',g.sha,'Quitar grupo');}catch(e){status.err=e;setStatus();}
 forgetG(gid);}
async function forgetG(gid){G.delete(gid);await Promise.all(['gk:','gc:','gp:'].map(x=>idb.del(x+gid).catch(()=>{})));rememberG();emit();}
function rememberG(){ls.set('regalos.gh.grupos',JSON.stringify([...G.keys()]));}

/* ---------- sincronizar ---------- */
const tm={},busy={},again={};
const status={err:null,offline:false,donde:''};
function pendingCount(){return Object.keys(M.pend).length+[...G.values()].reduce((n,g)=>n+Object.keys(g.pend).length,0);}
function setStatus(){const s=RT.status();if(RT.onStatus)try{RT.onStatus(s);}catch(e){}}
const stOf=k=>k==='main'?M:G.get(k);
const fileOf=k=>k==='main'?MAIN:'grupos/'+k+'.bin';
const aadOf=k=>k==='main'?'datos':'grupo/'+k;
const keyOf=k=>k==='main'?DEK:(G.get(k)||{}).key;
function schedule(k,ms=500){clearTimeout(tm[k]);tm[k]=setTimeout(()=>push(k),ms);}
async function savePend(k){const s=stOf(k);if(!s)return;try{await idb.set((k==='main'?'p:main':'gp:'+k),s.pend);}catch(e){}}
async function cacheRemote(k,bytes,s){try{await idb.set(k==='main'?'c:main':'gc:'+k,{bytes,sha:s.sha,etag:s.etag});}catch(e){}}
async function push(k){if(busy[k]){again[k]=true;return;}const s0=stOf(k);if(!s0||(!Object.keys(s0.pend).length&&!s0.rekey))return;
 busy[k]=true;setStatus();
 try{for(let n=0;;n++){const s=stOf(k);if(!s||(!Object.keys(s.pend).length&&!s.rekey))break;
   const snap={...s.pend},next=merge(s.remote,snap),bytes=await sealJ(keyOf(k),{v:1,docs:next},aadOf(k));
   try{const sha=await putFile(fileOf(k),bytes,s.sha,k==='main'?'Actualizar datos':'Actualizar grupo');
    s.remote=next;s.sha=sha;s.etag=null;s.rekey=false;s.oldKey=null;for(const [p,e] of Object.entries(snap))if(s.pend[p]===e)delete s.pend[p];
    await savePend(k);await cacheRemote(k,bytes,s);break;}
   catch(e){if(e.code==='choque'&&n<6){await pull(k,true);continue;}throw e;}}
  status.err=null;status.offline=false;}
 catch(e){if(e.code==='offline'){status.offline=true;}else{status.err=e;status.donde='guardar';}setTimeout(()=>push(k),e.code==='limite'?60000:15000);}
 finally{busy[k]=false;setStatus();if(again[k]){again[k]=false;push(k);}}}
async function pull(k,force){const s=stOf(k);if(!s)return;
 const f=await getFile(fileOf(k),force?null:s.etag);
 if(f===null){if(k==='main'){s.remote={};s.sha=null;s.etag=null;M.fresh=true;emit();}else if(!Object.keys(s.pend).length){forgetG(k);if(RT.onGone)RT.onGone(k);}return;}
 if(f.same){if(k==='main')M.fresh=true;return;}
 if(f.sha===s.sha){s.etag=f.etag;if(k==='main')M.fresh=true;return;}
 let obj;try{obj=await openJ(keyOf(k),f.bytes,aadOf(k));}
 catch(e){if(k!=='main'&&e.code==='clave'&&s.oldKey){try{obj=await openJ(s.oldKey,f.bytes,aadOf(k));s.rekey=true;}catch(e2){}}
  if(!obj){if(k!=='main'&&e.code==='clave'){forgetG(k);if(RT.onGone)RT.onGone(k,'clave');return;}throw e;}}
 s.remote=obj.docs||{};s.sha=f.sha;s.etag=f.etag;if(k==='main')M.fresh=true;await cacheRemote(k,f.bytes,s);emit();}
let syncing=null;
function syncAll(){if(syncing)return syncing;syncing=(async()=>{
 try{await pull('main');for(const gid of [...G.keys()])await pull(gid);status.offline=false;status.err=null;emit();
  if(Object.keys(M.pend).length)push('main');G.forEach((g,gid)=>{if(Object.keys(g.pend).length)push(gid);});}
 catch(e){if(e.code==='offline')status.offline=true;else{status.err=e;status.donde='leer';console.warn('Regalos: no se pudo cargar',e.code,e.message);}}
 finally{syncing=null;setStatus();}})();return syncing;}

/* ---------- fotos ---------- */
const IMG=new Map(),IMGP=new Map();let slots=4;const waitQ=[];
const slot=()=>slots>0?(slots--,Promise.resolve()):new Promise(r=>waitQ.push(r));
const free=()=>{const n=waitQ.shift();if(n)n();else slots++;};
function loadImg(id){if(IMGP.has(id))return IMGP.get(id);
 const p=(async()=>{let bytes=null;try{bytes=await idb.get('i:'+id);}catch(e){}
  if(!bytes){await slot();try{const f=await getFile('img/'+id+'.bin');if(!f)throw E('nf');bytes=f.bytes;idb.set('i:'+id,bytes).catch(()=>{});}finally{free();}}
  const plain=await unseal(DEK,bytes,'img/'+id),nl=plain.indexOf(10),type=td.decode(plain.subarray(0,nl))||'image/jpeg',blob=new Blob([plain.subarray(nl+1)],{type});
  IMG.set(id,URL.createObjectURL(blob));if(RT.onImg)RT.onImg(id);return blob;})();
 IMGP.set(id,p);p.catch(()=>{IMG.set(id,'');setTimeout(()=>{IMGP.delete(id);IMG.delete(id);},30000);});return p;}
function imgURL(id){if(IMG.has(id))return IMG.get(id);if(DEK)loadImg(id).catch(()=>{});return '';}
let lastList=new Map();
const assets={
 async upload(blob){const id=rid(20),bytes=new Uint8Array(await blob.arrayBuffer()),sealed=await seal(DEK,cat(te.encode((blob.type||'image/jpeg')+'\n'),bytes),'img/'+id);
  await putFile('img/'+id+'.bin',sealed,null,'Agregar foto');idb.set('i:'+id,sealed).catch(()=>{});IMG.set(id,URL.createObjectURL(blob));IMGP.set(id,Promise.resolve(blob));
  return {id,url:'',sizeBytes:blob.size,contentType:blob.type};},
 async list(){const fs=(await listDir('img')).filter(f=>f.name.endsWith('.bin'));lastList=new Map(fs.map(f=>[f.name.slice(0,-4),f.sha]));
  const used=new Set();Object.entries(VIEW).forEach(([p,d])=>{if(p.startsWith('marcas/')&&d&&Array.isArray(d.imgs))d.imgs.forEach(x=>used.add(x));});
  return {assets:fs.map(f=>({id:f.name.slice(0,-4),sizeBytes:f.size,enCarrito:used.has(f.name.slice(0,-4))})),usage:{files:fs.length,bytes:fs.reduce((n,f)=>n+f.size,0),maxFiles:100000,maxBytes:1e9}};},
 async delete(id){let sha=lastList.get(id);if(!sha){await assets.list();sha=lastList.get(id);}if(sha)await delFile('img/'+id+'.bin',sha,'Quitar foto');idb.del('i:'+id).catch(()=>{});}};

/* ---------- lo que la página usa (igual que antes) ---------- */
const chk=p=>{if(!/^[\w\-.~:@+]+(\/[\w\-.~:@+]+)*$/.test(p))throw new TypeError('ruta '+p);};
const db={doc(path){chk(path);return {path,id:path.split('/').pop(),
  get:async()=>snapDoc(path,VIEW[path]),set:async d=>{write(path,d);},update:async d=>{write(path,{...(VIEW[path]||{}),...clone(d)});},delete:async()=>{write(path,null);},
  onSnapshot(fn){const l={t:'d',p:path,fn};L.add(l);setTimeout(()=>deliver(l),0);return()=>L.delete(l);},collection:p=>db.collection(path+'/'+p)};},
 collection(path){chk(path);const q={path,doc:id=>db.doc(path+'/'+(id||rid(16))),get:async()=>{const docs=colDocs(path);return {docs,size:docs.length,empty:!docs.length,metadata:{fromCache:!M.fresh}};},
  onSnapshot(fn){const l={t:'c',p:path,fn};L.add(l);setTimeout(()=>deliver(l),0);return()=>L.delete(l);},where(){return q;},orderBy(){return q;},limit(){return q;}};return q;}};
const user={id:async()=>ls.get('regalos.yo')||null,isOwner:async()=>true,can:async()=>true};
const downloads={save:async({filename,data})=>{const b=new Blob([data],{type:filename.endsWith('.json')?'application/json':'application/octet-stream'});RT.descargar(b,filename);}};

/* ---------- configuración ---------- */
async function readConfig(){let net=null,off=false;try{const r=await fetch('config.json',{cache:'no-store'});if(r.ok)net=await r.json().catch(()=>null);}catch(e){off=true;}
 if(net&&net.box){await idb.set('cfg',net).catch(()=>{});return net;}const c=(await idb.get('cfg').catch(()=>null))||null;if(!c&&off)throw E('offline','Sin conexión');return c;}
async function openBox(cfg,kek){const box=await openJ(kek,b64d(cfg.box),'config');return box;}
async function useBox(box){CF={owner:box.owner,repo:box.repo,branch:box.branch||'main',token:box.token};
 DEK=await crypto.subtle.importKey('raw',b64d(box.dek),'AES-GCM',false,['encrypt','decrypt']);GSALT=b64d(box.gsalt);RT.box=box;}
async function makeConfig(box,pw){const salt=rnd(16),kek=await kdf(pw,salt,ITER);
 return {app:'regalos-amigos',v:1,kdf:{alg:'PBKDF2-SHA256',iter:ITER,salt:b64e(salt)},box:b64e(await sealJ(kek,box,'config'))};}

async function loadLocal(){const c=await idb.get('c:main').catch(()=>null);M.pend=(await idb.get('p:main').catch(()=>null))||{};
 if(c&&c.bytes){try{M.remote=(await openJ(DEK,c.bytes,'datos')).docs||{};M.sha=c.sha;M.etag=c.etag;}catch(e){}}
 let ids=[];try{ids=JSON.parse(ls.get('regalos.gh.grupos')||'[]');}catch(e){}
 for(const gid of ids){const key=await loadKey('gk:'+gid).catch(()=>null);if(!key)continue;const g={gid,key,remote:{},sha:null,etag:null,pend:(await idb.get('gp:'+gid).catch(()=>null))||{},mid:null};
  const gc=await idb.get('gc:'+gid).catch(()=>null);if(gc&&gc.bytes){try{g.remote=(await openJ(key,gc.bytes,'grupo/'+gid)).docs||{};g.sha=gc.sha;g.etag=gc.etag;}catch(e){}}
  const gd=Object.entries(view(g)).find(([p,e])=>p.startsWith('grupos/')&&e.d);if(gd)g.mid=gd[1].d.mid||null;G.set(gid,g);}
 VIEW=docsView();}

const RT={box:null,onImg:null,onStatus:null,onGone:null,
 rid,clone,stable,
 status(){const n=pendingCount(),b=Object.values(busy).some(Boolean);return {pendientes:n,guardando:b,sinConexion:status.offline,error:status.err?{code:status.err.code,msg:status.err.message,donde:status.donde}:null,listo:M.fresh};},
 imgURL,imgBlob:id=>loadImg(id),
 async diagnostico(){DIAG.length=0;let res='';try{await pull('main',true);res='Se leyó bien.';}catch(e){res='Error: '+(e.code||'')+' '+(e.message||'');}
  const box=RT.box||{};return ['Regalos · diagnóstico ('+new Date().toLocaleString('es-MX')+')','Navegador: '+navigator.userAgent,'Repositorio: '+(box.owner||'?')+'/'+(box.repo||'?')+' · rama '+(box.branch||'main'),'Resultado: '+res,...DIAG.map(d=>Object.entries(d).filter(([k,v])=>v!==''&&v!=null).map(([k,v])=>k+'='+v).join(' · '))].join('\n');},
 yo:()=>ls.get('regalos.yo')||null,setYo:id=>ls.set('regalos.yo',id||null),
 sync:syncAll,
 /* pide los cambios más recientes antes de guardar algo editado con calma */
 async fresco(){try{await pull('main',true);status.offline=false;}catch(e){if(e.code==='offline')status.offline=true;}VIEW=docsView();return VIEW;},
 async abrirGrupos(pw){const key=await kdf(pw,GSALT,ITER_G),fs=(await listDir('grupos')).filter(f=>f.name.endsWith('.bin')),abiertos=[];
  for(const f of fs){const gid=f.name.slice(0,-4);if(G.has(gid))continue;const got=await getFile('grupos/'+f.name);if(!got)continue;
   let obj;try{obj=await openJ(key,got.bytes,'grupo/'+gid);}catch(e){continue;}
   const g={gid,key,remote:obj.docs||{},sha:got.sha,etag:got.etag,pend:{},mid:null};const gd=Object.entries(g.remote).find(([p,e])=>p.startsWith('grupos/')&&e.d);
   g.mid=gd?gd[1].d.mid:null;G.set(gid,g);await idb.set('gk:'+gid,key).catch(async()=>{await keepKey('gk:'+gid,pw,GSALT,ITER_G);});await cacheRemote(gid,got.bytes,g);abiertos.push({id:gid,nombre:gd?gd[1].d.nombre:''});}
  rememberG();emit();return abiertos;},
 async claveGrupoNueva(gid,pw){newKeys.set(gid,await keepKey('gk:'+gid,pw,GSALT,ITER_G));},
 async cambiarClaveGrupo(gid,pw){const g=G.get(gid);if(!g)throw E('nf');await pull(gid,true);
  g.oldKey=g.key;g.key=await keepKey('gk:'+gid,pw,GSALT,ITER_G);g.rekey=true;status.err=null;await push(gid);if(status.err)throw status.err;},
 olvidarGrupo:gid=>forgetG(gid),
 grupoAbierto:gid=>G.has(gid),
 async nuevaConfig({pw,token}){const box={...RT.box};if(token){const cf={...CF,token};const r=await gh('',{repoInfo:true,cf});if(!r.ok)throw E('repo','Ese permiso no puede abrir el repositorio de datos.');box.token=token;}
  if(!pw)throw E('pw','Escribe la contraseña del grupo.');return makeConfig(box,pw);},
 async aplicarConfig(cfg,pw){const kek=await keepKey('kek',pw,b64d(cfg.kdf.salt),cfg.kdf.iter);await idb.set('cfg',cfg);const box=await openBox(cfg,kek);await useBox(box);},
 async bloquear(){for(const u of IMG.values())if(u)URL.revokeObjectURL(u);await idb.clear().catch(()=>{});ls.set('regalos.gh.grupos',null);ls.set('regalos.yo',null);
  try{for(let i=localStorage.length-1;i>=0;i--){const k=localStorage.key(i);if(k&&k.startsWith('regalos.'))localStorage.removeItem(k);}}catch(e){}},
 descargar(blob,filename){const u=URL.createObjectURL(blob),a=document.createElement('a');a.href=u;a.download=filename;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),60000);},
 async compartirArchivo(blob,filename){const f=new File([blob],filename,{type:blob.type});if(navigator.canShare&&navigator.canShare({files:[f]})){try{await navigator.share({files:[f]});return true;}catch(e){if(e.name==='AbortError')return true;}}RT.descargar(blob,filename);return false;},

 /* ---------- arranque ---------- */
 async iniciar(){const cfg=await readConfig();if(!cfg)return {paso:'configurar'};RT.cfg=cfg;
  const kek=await loadKey('kek').catch(()=>null);if(!kek)return {paso:'clave'};
  let box;try{box=await openBox(cfg,kek);}catch(e){await idb.del('kek').catch(()=>{});return {paso:'clave',cambio:true};}
  await useBox(box);await loadLocal();return {paso:'listo'};},
 async entrar(pw){const cfg=RT.cfg;let kek;try{kek=await kdf(pw,b64d(cfg.kdf.salt),cfg.kdf.iter);await openBox(cfg,kek);}catch(e){throw E('pw','Esa contraseña no es correcta.');}
  await keepKey('kek',pw,b64d(cfg.kdf.salt),cfg.kdf.iter);const box=await openBox(cfg,await loadKey('kek'));await useBox(box);await loadLocal();},
 async configurar({owner,repo,branch,token,pw}){const cf={owner:owner.trim(),repo:repo.trim(),branch:(branch||'main').trim(),token:token.trim()};
  const r=await gh('',{repoInfo:true,cf});if(r.status===404)throw E('repo','No se encontró ese repositorio, o el permiso no puede verlo.');if(!r.ok)throw E('repo','No se pudo revisar el repositorio.');
  const info=await bodyJSON(r)||{};if(!info.private)throw E('publico','El repositorio de datos debe ser privado.');
  if(await getFile(MAIN,null,cf))throw E('existe','Ese repositorio ya tiene datos. Si perdiste config.json, súbelo otra vez en lugar de configurar de nuevo.');
  const dek=rnd(32),box={owner:cf.owner,repo:cf.repo,branch:cf.branch,token:cf.token,dek:b64e(dek),gsalt:b64e(rnd(16)),creado:new Date().toISOString()};
  DEK=await crypto.subtle.importKey('raw',dek,'AES-GCM',false,['encrypt','decrypt']);
  await putFile(MAIN,await sealJ(DEK,{v:1,docs:{}},'datos'),null,'Crear datos',cf);
  const cfg=await makeConfig(box,pw);RT.cfg=cfg;await RT.aplicarConfig(cfg,pw);await loadLocal();return cfg;},
 arrancar(){window.claude={use:async n=>({db,user,assets,downloads}[n]||null)};VIEW=docsView();M.fresh=false;
  syncAll();setInterval(()=>{if(document.visibilityState==='visible')syncAll();},45000);
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')syncAll();});
  addEventListener('online',()=>syncAll());
  addEventListener('beforeunload',e=>{if(pendingCount()){e.preventDefault();e.returnValue='';}});}
};
window.RT=RT;
})();

(()=>{'use strict';
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const nid=()=>Math.random().toString(36).slice(2,9)+Date.now().toString(36).slice(-5);
const clone=o=>o==null?o:JSON.parse(JSON.stringify(o));
const strip=o=>{const c=clone(o);delete c.id;return c;};
const stable=o=>JSON.stringify(o,(k,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.keys(v).sort().reduce((a,x)=>{a[x]=v[x];return a;},{}):v);
const url=u=>{u=String(u||'').trim();return /^https:\/\/\S+$/i.test(u)?u:'';};
const fixUrl=u=>{u=String(u||'').trim();if(u&&!/^[a-z]+:/i.test(u)&&/^[\w-]+(\.[\w-]+)+/.test(u))u='https://'+u;return u;};
const host=u=>{try{return new URL(u).hostname.replace(/^www\./,'');}catch(e){return 'Link';}};
const hexOk=h=>/^#[0-9a-f]{6}$/i.test(h||'');
const ico=(i,c='')=>`<i class="ti ${/^ti-[a-z0-9-]+$/.test(i)?i:'ti-star'} ${c}" aria-hidden="true"></i>`;
const empty=m=>`<p class="empty">${esc(m)}</p>`;
const byName=(a,b)=>String(a.nombre||'').localeCompare(String(b.nombre||''),'es');
const norm=s=>String(s||'').normalize('NFD').replace(/[̀-ͯ]/g,'').toLowerCase();
const clampN=(v,a,b,d)=>{v=Number(v);return Number.isFinite(v)?Math.min(b,Math.max(a,v)):d;};
const DIAS=['domingo','lunes','martes','miércoles','jueves','viernes','sábado'];
const MES=['enero','febrero','marzo','abril','mayo','junio','julio','agosto','septiembre','octubre','noviembre','diciembre'];
const NIV=[['top','Top'],['encanta','Me encanta'],['gusta','Me gusta'],['sinpref','Sin preferencia'],['nomegusta','No me gusta']];
const LV=NIV.map(n=>n[0]),NIVN=Object.fromEntries(NIV);
const lvOf=x=>LV.includes(x.nivel)?x.nivel:'sinpref';
const byLv=(a,b)=>LV.indexOf(lvOf(a))-LV.indexOf(lvOf(b));
const RKC=r=>r===1?'top':r===2?'encanta':r===3?'gusta':'sinpref';
const CAT=[
 ['Peluches y coleccionables','ti-paw',[['peluches','Peluches','horse-toy'],['figuras','Figuras','chess-knight'],['funkos','Funko Pop','ghost-2'],['coleccionables','Coleccionables en general','trophy'],['autos','Autos a escala (Hot Wheels)','car'],['photocards','Photocards','id-badge-2'],['cartas','Cartas coleccionables','cards'],['blindbox','Cajas sorpresa','package'],['armables','Bloques para armar','lego'],['rompecabezas','Rompecabezas','puzzle']]],
 ['Ropa','ti-shirt',[['ropa','Ropa en general','shirt'],['playeras','Playeras','shirt-sport'],['sudaderas','Sudaderas','hanger'],['pijamas','Pijamas','moon'],['calcetines','Calcetines','sock'],['gorras','Gorras',''],['chamarras','Chamarras','jacket'],['bufandas','Bufandas','snowflake'],['guantes','Guantes','hand-stop'],['pantuflas','Pantuflas','shoe'],['disfraces','Disfraces y cosplay','masks-theater']]],
 ['Accesorios y joyería','ti-diamond',[['llaveros','Llaveros','key'],['pines','Pines','pin'],['pulseras','Pulseras','circle-dot'],['aretes','Aretes','sparkles'],['collares','Collares','diamond'],['anillos','Anillos','circles'],['relojes','Relojes','device-watch'],['lentes','Lentes de sol','eyeglass'],['bolsas','Bolsas','shopping-bag'],['mochilas','Mochilas','backpack'],['cangureras','Cangureras','briefcase-2'],['carteras','Carteras','wallet'],['cabello','Accesorios para el cabello','feather'],['parches','Parches','badge']]],
 ['Papelería','ti-notebook',[['libretas','Libretas','notebook'],['agendas','Agendas','calendar'],['plumas','Plumas','ballpen'],['lapices','Lápices','pencil'],['colores','Colores','palette'],['marcadores','Marcadores','highlight'],['stickers','Stickers','sticker'],['washi','Washi tape','ribbon-health'],['separadores','Separadores','bookmark'],['posters','Pósters','photo'],['postales','Postales','mail'],['calendarios','Calendarios','calendar-event'],['estuches','Estuches','archive']]],
 ['Hogar','ti-home',[['tazas','Tazas','mug'],['vasos','Vasos','glass-full'],['termos','Termos','bottle'],['cojines','Cojines','armchair'],['cobijas','Cobijas','bed'],['toallas','Toallas','bath'],['lamparas','Lámparas','lamp'],['velas','Velas','flame'],['tapetes','Tapetes','layout-board'],['cuadros','Cuadros y decoración','frame'],['portarretratos','Portarretratos','photo-heart'],['adornos','Adornos','christmas-tree']]],
 ['Tecnología','ti-device-mobile',[['fundas','Fundas de celular','device-mobile'],['audifonos','Audífonos','headphones'],['bocinas','Bocinas','device-speaker'],['mousepads','Mouse pads','mouse'],['soportes','Soportes para celular','device-mobile-up'],['cargadores','Cargadores y cables','plug'],['gamer','Accesorios gamer','device-gamepad']]],
 ['Música, libros y juegos','ti-music',[['albumes','Álbumes','disc'],['vinilos','Vinilos','vinyl'],['boletos','Boletos de conciertos','ticket'],['libros','Libros','book'],['manga','Manga y cómics','books'],['videojuegos','Videojuegos','device-gamepad-2'],['juegosmesa','Juegos de mesa','dice'],['tarjetas','Tarjetas de regalo','gift-card']]],
 ['Belleza y cuidado personal','ti-brush',[['maquillaje','Maquillaje','brush'],['perfumes','Perfumes','spray'],['cremas','Cremas','droplet-half'],['skincare','Cuidado de la piel','mood-happy'],['jabones','Jabones','bubble'],['banos','Sales y bombas de baño','bath'],['unas','Uñas y esmaltes','hand-finger'],['cabelloprod','Productos para el cabello','wind'],['higiene','Higiene personal','wash']]],
 ['Comida y bebida','ti-apple',[['comida','Comida','tools-kitchen-2'],['postres','Postres','cake'],['dulces','Dulces','candy'],['chocolates','Chocolates','square-rounded'],['galletas','Galletas','cookie'],['botanas','Botanas','pizza'],['pan','Pan dulce','bread'],['bebidas','Bebidas','glass-full'],['cafe','Café','coffee'],['te','Té','teapot']]],
 ['Flores y plantas','ti-flower',[['flores','Flores','flower'],['ramos','Ramos','flower'],['plantas','Plantas','plant'],['suculentas','Suculentas','cactus'],['macetas','Macetas','plant-2']]],
 ['Experiencias','ti-ticket',[['experiencias','Salidas y experiencias','confetti'],['cine','Ir al cine','movie'],['comer','Salir a comer','tools-kitchen'],['talleres','Talleres y cursos','school'],['parques','Parques y atracciones','trees']]],
 ['Hecho a mano','ti-heart',[['manualidades','Hecho a mano','scissors'],['cartasmano','Cartas escritas a mano','mail-heart'],['personalizados','Regalos personalizados','signature'],['tejidos','Tejidos','needle-thread']]],
 ['Arte e ilustración','ti-palette',[['dibujos','Dibujos','scribble'],['dibujosdig','Dibujos digitales','device-ipad-horizontal'],['retratos','Retratos y caricaturas','user-circle'],['comisiones','Comisiones de arte (personaje u OC)','artboard'],['fanart','Fan art','wand'],['prints','Impresiones de arte (prints)','printer'],['sketchbooks','Sketchbooks','book-2'],['materialarte','Material de arte','palette']]]];
const PI={};CAT.forEach(([cn,ci,its])=>its.forEach(([k,n,i])=>{PI[k]={k,n,i:i?'ti-'+i:ci};}));
const OLDV={encanta:'encanta',si:'gusta',no:'nomegusta'};
const PLAT=[[/(^|\.)spotify\.com$/,'Spotify','ti-brand-spotify'],[/(^|\.)(youtube\.com|youtu\.be)$/,'YouTube','ti-brand-youtube'],[/(^|\.)instagram\.com$/,'Instagram','ti-brand-instagram'],[/(^|\.)tiktok\.com$/,'TikTok','ti-brand-tiktok'],[/(^|\.)(x\.com|twitter\.com)$/,'X','ti-brand-x'],[/(^|\.)facebook\.com$/,'Facebook','ti-brand-facebook'],[/(^|\.)twitch\.tv$/,'Twitch','ti-brand-twitch'],[/(^|\.)soundcloud\.com$/,'SoundCloud','ti-brand-soundcloud'],[/^music\.apple\.com$/,'Apple Music','ti-brand-apple'],[/(^|\.)deezer\.com$/,'Deezer','ti-brand-deezer'],[/(^|\.)steampowered\.com$/,'Steam','ti-brand-steam'],[/(^|\.)pinterest\./,'Pinterest','ti-brand-pinterest'],[/(^|\.)threads\.net$/,'Threads','ti-brand-threads'],[/(^|\.)netflix\.com$/,'Netflix','ti-brand-netflix'],[/(^|\.)amazon\./,'Amazon','ti-brand-amazon']];
const plat=u=>{const h=host(u),m=PLAT.find(p=>p[0].test(h));return m?{n:m[1],i:m[2]}:{n:h,i:'ti-link'};};
const PAL=[['Rojo','#e53935'],['Vino','#7b1e3a'],['Rosa','#f06292'],['Rosa pastel','#f8bbd0'],['Fucsia','#d81b60'],['Naranja','#fb8c00'],['Durazno','#ffccbc'],['Amarillo','#fdd835'],['Mostaza','#c9a227'],['Verde','#43a047'],['Verde menta','#a5d6a7'],['Verde olivo','#6b8e23'],['Turquesa','#26c6da'],['Azul cielo','#81d4fa'],['Azul','#1e88e5'],['Azul marino','#1a237e'],['Morado','#8e24aa'],['Lila','#ce93d8'],['Café','#6d4c41'],['Beige','#e8d5b7'],['Blanco','#ffffff'],['Gris','#9e9e9e'],['Negro','#111111'],['Dorado','#d4af37'],['Plateado','#c0c0c0']];
const BL={galeria:['Galería','ti-layout-grid','Portadas o fotos de favoritos (películas, álbumes, playlists…)'],tier:['Tier list','ti-list-numbers','Personajes, artistas, sabores… ordenados por importancia'],deseos:['Lista de deseos','ti-gift','Cosas concretas que quiere, con foto, precio y link'],texto:['Texto','ti-align-left','Entradas con título y texto, con fotos y links opcionales (curiosidades, hobbies, familia…)'],notas:['Notas','ti-notes','Texto libre']};
const DATOS=[['colores','Colores'],['motivos','Otras cosas favoritas'],['tipos','Productos que le gustan'],['tallas','Tallas'],['alergias','Alergias y sensibilidades']];
const DEFD=['colores','motivos','tipos','alergias'];
const F={};
const PLANT=[
 {k:'fan',n:'Fan de…',i:'ti-star',d:['colores','motivos','tipos','tallas'],b:[['tier','Mis favoritos'],['deseos','Mercancía que quiero']]},
 {k:'cine',n:'Cine y series',i:'ti-movie',d:['colores','tipos'],b:[['galeria','Películas favoritas'],['galeria','Series favoritas'],['deseos','Mercancía que quiero']]},
 {k:'musica',n:'Música',i:'ti-music',d:['tipos','colores'],b:[['tier','Artistas'],['galeria','Álbumes favoritos',{portada:'cuadrada'}],['galeria','Para escuchar',{portada:'cuadrada',vista:'lista'}],['deseos','Lo que quiero']]},
 {k:'juegos',n:'Videojuegos',i:'ti-device-gamepad-2',d:['tipos'],b:[['galeria','Juegos favoritos'],['deseos','Juegos que quiero']]},
 {k:'libros',n:'Libros',i:'ti-books',d:['tipos','motivos'],b:[['galeria','Libros favoritos'],['tier','Autores'],['deseos','Para leer']]},
 {k:'hobbies',n:'Hobbies y proyectos',i:'ti-palette',d:['tipos','colores','motivos'],b:[['texto','Mis hobbies',{estilo:'articulo'}],['texto','Proyectos en los que estoy trabajando',{estilo:'articulo'}],['deseos','Cosas que me servirían']]},
 {k:'animales',n:'Animales',i:'ti-paw',d:['colores','motivos','tipos'],b:[['tier','Animales favoritos'],['deseos','Lo que quiero']]},
 {k:'ropa',n:'Ropa y accesorios',i:'ti-shirt',d:['tallas','colores','motivos','tipos'],b:[['deseos','Lo que quiero'],['notas','Estilo que me gusta']]},
 {k:'belleza',n:'Belleza, perfumes y cuidado personal',i:'ti-brush',d:['alergias','colores','tipos'],b:[['tier','Aromas favoritos',F],['deseos','Productos que quiero'],['notas','Lo que no puedo usar']]},
 {k:'comida',n:'Comida',i:'ti-tools-kitchen-2',d:['alergias','tipos'],x:{prodOculto:true},b:[['tier','Mis favoritos',F],['notas','Lo que no como']]},
 {k:'postres',n:'Postres',i:'ti-cake',d:['alergias','tipos'],x:{prodOculto:true},b:[['tier','Mis favoritos',F],['notas','Lo que no como']]},
 {k:'bebidas',n:'Bebidas',i:'ti-cup',d:['alergias','tipos'],x:{prodOculto:true},b:[['tier','Mis favoritas',F],['notas','Lo que no tomo']]},
 {k:'dulces',n:'Dulces',i:'ti-candy',d:['alergias','tipos'],x:{prodOculto:true},b:[['tier','Mis favoritos',F],['notas','Lo que no como']]},
 {k:'familia',n:'Familia',i:'ti-users',d:[],x:{prodOculto:true},b:[['texto','Mi familia',{estilo:'articulo'}],['texto','Quién es quién',{estilo:'tarjetas'}]]},
 {k:'otros',n:'Otros gustos',i:'ti-sparkles',d:DEFD,b:[['tier','Flores',F],['tier','Varios',F]]},
 {k:'blanco',n:'En blanco',i:'ti-sparkles',d:DEFD,b:[]}];
const ICONS=[['ti-star','Estrella'],['ti-heart','Corazón'],['ti-sparkles','Brillos'],['ti-crown','Corona'],['ti-movie','Película'],['ti-device-tv','Serie'],['ti-masks-theater','Teatro'],['ti-music','Música'],['ti-microphone-2','Artista'],['ti-headphones','Audífonos'],['ti-device-gamepad-2','Videojuego'],['ti-pokeball','Pokébola'],['ti-sword','Espada'],['ti-ghost','Fantasma'],['ti-skull','Calavera'],['ti-wand','Magia'],['ti-book','Libro'],['ti-books','Libros'],['ti-palette','Arte'],['ti-camera','Fotografía'],['ti-paw','Animal'],['ti-cat','Gato'],['ti-dog','Perro'],['ti-fish','Pez'],['ti-butterfly','Mariposa'],['ti-flower','Flores'],['ti-plant','Planta'],['ti-mushroom','Hongo'],['ti-shirt','Ropa'],['ti-brush','Belleza'],['ti-diamond','Joyería'],['ti-tools-kitchen-2','Comida'],['ti-pizza','Pizza'],['ti-cake','Postres'],['ti-ice-cream','Helado'],['ti-candy','Dulces'],['ti-cup','Bebidas'],['ti-coffee','Café'],['ti-ball-football','Futbol'],['ti-ball-basketball','Básquetbol'],['ti-bike','Bicicleta'],['ti-car','Autos'],['ti-plane','Viajes'],['ti-world','Mundo'],['ti-planet','Espacio'],['ti-rocket','Cohete'],['ti-moon','Luna'],['ti-sun','Sol'],['ti-device-laptop','Tecnología'],['ti-puzzle','Rompecabezas'],['ti-confetti','Fiesta'],['ti-gift','Regalo']];
const TALLAS=['Playera','Sudadera','Pantalón','Short','Vestido','Falda','Chamarra','Calzado (MX)','Calcetines','Anillo','Pulsera','Gorra'];
const ALC=[['comida','Comida','ti-apple'],['piel','Piel y maquillaje','ti-brush'],['materiales','Materiales','ti-box'],['otros','Otros','ti-alert-triangle']];
const PRI=[['alta','Prioridad alta'],['media','Prioridad media'],['baja','Prioridad baja']],PRIN=Object.fromEntries(PRI);
const MON=[['MXN','Peso mexicano'],['USD','Dólar estadounidense'],['EUR','Euro'],['GBP','Libra esterlina'],['CAD','Dólar canadiense'],['JPY','Yen japonés'],['KRW','Won coreano'],['CNY','Yuan chino'],['TWD','Dólar taiwanés'],['HKD','Dólar de Hong Kong'],['AUD','Dólar australiano'],['COP','Peso colombiano'],['ARS','Peso argentino'],['CLP','Peso chileno'],['PEN','Sol peruano'],['BRL','Real brasileño']];
const IMGK=new Set(['img','foto','portada','r','imgH','favicon']);
const DEF='#d92f48';
const SWC=['','#e53935','#f06292','#fb8c00','#fdd835','#43a047','#26c6da','#1e88e5','#1a237e','#8e24aa','#6d4c41','#111111'];
const LCOLS=[{k:'url',ph:'https://open.spotify.com/…',type:'url'},{k:'nombre',ph:'Nombre (opcional)'}];
const DCOLS=[{k:'texto',ph:'Ej. Dulcería del centro, la de toldo verde'},{k:'url',ph:'Link (opcional)',type:'url'}];

const S={db:null,user:null,assets:null,dl:null,me:null,owner:false,write:false,aj:new Map(),sug:new Map(),perf:new Map(),secs:{},sr:{},grupos:new Map(),cart:new Map(),pal:new Map(),marcas:new Map(),ready:{p:0,g:0,c:0},slow:false,err:'',v:{v:'home'},edit:false,d:null,saving:false,pend:new Set(),dk:new Set(),ico:false,tagIn:null,cat:{lvl:'encanta',q:''},catHide:{},hl:null};
const subs={},dirty=new Set(),Q={};

/* ---------- helpers ---------- */
const src=r=>typeof r==='string'&&r.startsWith('a:')?RT.imgURL(r.slice(2)):'';
const posOf=p=>({x:clampN(p&&p.x,0,100,50),y:clampN(p&&p.y,0,100,50),z:clampN(p&&p.z,1,3,1)});
const imgSty=p=>{const q=posOf(p);return `object-position:${q.x}% ${q.y}%;transform:scale(${q.z});transform-origin:${q.x}% ${q.y}%`;};
const imgTag=(r,p,alt='',lazy=true)=>src(r)?`<img src="${esc(src(r))}" alt="${esc(alt)}" style="${imgSty(p)}"${lazy?' loading="lazy"':''}>`:'';
const ini=n=>esc((String(n||'?').trim().split(/\s+/).map(w=>w[0]).join('').slice(0,2)||'?').toUpperCase());
const pic=(r,alt,p)=>imgTag(r,p,alt)||ico('ti-photo');
function lum(h){const n=parseInt(h.slice(1),16),f=c=>(c/=255)<=.03928?c/12.92:((c+.055)/1.055)**2.4;return .2126*f(n>>16&255)+.7152*f(n>>8&255)+.0722*f(n&255);}
const inkOn=h=>lum(h)>.36?'#1c1921':'#ffffff';
const partes=x=>(x.partes||[]).filter(q=>hexOk(q.hex));
function bgOf(x,flat){const h=partes(x).map(q=>q.hex);if(!h.length)return '#ccc';if(h.length===1)return h[0];const st=h.length===3&&!flat?[0,38,62,100]:h.map((c,i)=>Math.round(i*100/h.length)).concat(100);return `linear-gradient(135deg,${h.map((c,i)=>`${c} ${st[i]}% ${st[i+1]}%`).join(',')})`;}
const cName=x=>x.nombre||partes(x).map(q=>q.nombre||q.hex).join(' + ')||'Color';
function ranked(items){const r=(items||[]).filter(i=>i.nivel!=='nomegusta'),m=new Map();if(!r.length)return m;
 if(!r.some(i=>Number.isFinite(i.rank))){r.forEach((i,ix)=>m.set(i.id,ix+1));return m;}
 const key=i=>Number.isFinite(i.rank)?i.rank:1e9,vals=[...new Set(r.map(key))].sort((a,b)=>a-b);r.forEach(i=>m.set(i.id,vals.indexOf(key(i))+1));return m;}
const maxRank=items=>Math.max(0,...ranked(items).values());
function normRanks(items){const m=ranked(items);items.forEach(i=>{if(i.nivel==='nomegusta')delete i.rank;else i.rank=m.get(i.id);});}
function topColors(p,n){const c=p.colores;if(!c||!c.items||!c.items.length)return [];let it=c.items.filter(i=>i.nivel!=='nomegusta'&&partes(i).length);
 if(c.modo==='niveles')it=[...it].sort(byLv);else{const m=ranked(c.items);it=[...it].sort((a,b)=>(m.get(a.id)||0)-(m.get(b.id)||0));}return it.slice(0,n);}
const accentOf=p=>{const t=topColors(p,1)[0];return t?partes(t)[0].hex:DEF;};
function avatar(p,cls){const a=accentOf(p),s=src(p.foto);return `<span class="${cls}" style="--pc:${a};--pt:${inkOn(a)}">${s?imgTag(p.foto,p.fotoPos,'',false):`<b>${ini(p.nombre)}</b>`}</span>`;}
function nextB(c){const m=/^(\d{2})-(\d{2})$/.exec(c||'');if(!m)return null;const t=new Date();t.setHours(0,0,0,0);let d=new Date(t.getFullYear(),+m[1]-1,+m[2]);if(d<t)d=new Date(t.getFullYear()+1,+m[1]-1,+m[2]);return {d,days:Math.round((d-t)/864e5),dia:DIAS[d.getDay()],txt:`${+m[2]} de ${MES[+m[1]-1]}`};}
const corta=b=>b.days===0?'¡hoy!':b.days===1?'mañana':`en ${b.days} días`;
const hoy=()=>{const d=new Date();return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;};
/* while editing, the profile and its sections are read from the draft (S.d) instead of the saved data */
const PF=id=>S.d&&S.d.pid===id?S.d.p:S.perf.get(id);
const SM=id=>S.d&&S.d.pid===id?S.d.secs:S.secs[id];
const secList=pid=>{const m=SM(pid);return [...(m?m.values():[])].sort((a,b)=>(a.orden||0)-(b.orden||0));};
const curSec=()=>{const m=SM(S.v.id);return m?m.get(S.v.tab)||null:null;};
const canEdit=p=>S.write&&!!p&&(p.id===S.me||S.owner);
const isMember=g=>!!g&&S.grupos.has(g.id);
const misGrupos=()=>[...S.grupos.values()].filter(g=>g.festejado!==S.me&&isMember(g)).sort((a,b)=>(nextB(S.perf.get(a.festejado)?.cumple)?.days??1e4)-(nextB(S.perf.get(b.festejado)?.cumple)?.days??1e4));
const cartOf=gid=>[...S.cart.values()].filter(c=>c.grupo===gid).sort((a,b)=>(a.t||0)-(b.t||0));
const defName=pid=>{const p=S.perf.get(pid),b=nextB(p?.cumple);return `Cumple de ${p?.nombre||'…'}${b?' '+b.d.getFullYear():''}`;};
const mb=n=>`${(n/1048576).toFixed(1)} MB`;
const conv=o=>Object.fromEntries(Object.entries(o||{}).filter(([k,v])=>OLDV[v]).map(([k,v])=>[k,OLDV[v]]));
const prodOf=p=>p.prod||conv(p.tipos);
const extraOf=p=>p.prodExtra||p.tiposExtra||[];
const ovOf=s=>(s&&(s.prodOv||conv(s.tiposOv)))||{};
function effProd(p,sec){const e={...prodOf(p)};Object.entries(ovOf(sec)).forEach(([k,v])=>{if(v==='x')delete e[k];else if(LV.includes(v))e[k]=v;});return e;}
const prodAll=p=>[...Object.values(PI),...extraOf(p).map(e=>({k:e.k,n:e.n,i:'ti-sparkles'}))];
const pInfo=(p,k)=>PI[k]||extraOf(p).map(e=>({k:e.k,n:e.n,i:'ti-sparkles'})).find(e=>e.k===k);
function pOK(p){if(!p)return null;if(typeof p==='string')return p.trim()?{txt:p.trim()}:null;if(p.monto===''||p.monto==null)return null;const m=Number(p.monto);if(!Number.isFinite(m))return null;
 const d=Math.round(+p.desc);return {monto:m,moneda:/^[A-Z]{3}$/.test(p.moneda||'')?p.moneda:'MXN',aprox:!!p.aprox,envio:!!p.envio,tienda:String(p.tienda||'').trim(),desc:d>0&&d<100?d:0};}
/* Todos los precios de algo: la lista nueva, o el precio único de antes. */
function preciosOf(x){if(!x)return [];if(Array.isArray(x.precios)){const l=x.precios.map(pOK).filter(Boolean);if(l.length)return l;}const p=pOK(x.precio);return p?[p]:[];}
/* El precio que se usa para resumir y para el carrito: el más bajo (en la moneda del primero). */
function precioOf(x){const l=preciosOf(x);if(!l.length)return null;const num=l.filter(p=>p.monto!=null);if(!num.length)return l[0];const m0=num[0].moneda;return num.filter(p=>p.moneda===m0).reduce((a,b)=>b.monto<a.monto?b:a);}
function fmt1(p){if(!p)return '';if(p.txt)return p.txt;let s;try{s=new Intl.NumberFormat('es-MX',{style:'currency',currency:p.moneda,currencyDisplay:'narrowSymbol',minimumFractionDigits:p.monto%1?2:0,maximumFractionDigits:2}).format(p.monto);}catch(e){s=String(p.monto);}return (p.aprox?'~':'')+s+' '+p.moneda+(p.envio?' + envío':'');}
function fmtPrecio(x){const p=precioOf(x);if(!p)return '';return (preciosOf(x).length>1?'Desde ':'')+fmt1(p);}
/* Etiqueta de descuento: la que se escribió, o la mayor de sus precios. */
function descTxt(x){const d=String((x&&x.descuento)||'').trim();if(d){const m=/^-?\s*(\d{1,2})\s*%?$/.exec(d);return m?`−${m[1]}%`:d;}const mx=Math.max(0,...preciosOf(x).map(p=>p.desc||0));return mx?`Hasta −${mx}%`:'';}
const descPill=x=>{const t=descTxt(x);return t?`<span class="pri p-desc">${ico('ti-discount')} ${esc(t)}</span>`:'';};
function preciosHTML(x,cls='prc'){const l=preciosOf(x);if(!l.length)return '';if(l.length===1&&!l[0].tienda&&!l[0].desc)return `<p class="${cls}">${esc(fmt1(l[0]))}</p>`;
 return `<ul class="prl">${l.map(p=>`<li><b>${esc(fmt1(p))}</b>${p.tienda?`<span>${esc(p.tienda)}</span>`:''}${p.desc?`<span class="pdc">−${p.desc}%</span>`:''}</li>`).join('')}</ul>`;}
const lastMon=()=>{try{const m=localStorage.getItem('regalos.moneda');if(MON.some(x=>x[0]===m))return m;}catch(e){}return 'MXN';};
function tagsHTML(x){const t=x.cats||[];if(!t.length)return '';const p=PF(S.v.id);if(!p)return '';const eff=effProd(p,curSec());const h=t.map(k=>{const it=pInfo(p,k);if(!it)return '';const lv=eff[k];return `<span class="tag${lv?' lv-'+lv:''}"${lv?` title="${NIVN[lv]}"`:''}>${ico(it.i)} ${esc(it.n)}</span>`;}).join('');return h?`<div class="tags">${h}</div>`:'';}
const linksOf=x=>(x.links||[]).filter(l=>url(l.url));
const dondeOf=(x,T)=>x.donde&&x.donde.length?x.donde.filter(d=>d.texto||url(d.url)):(T!=='deseos'&&url(x.link)?[{url:x.link,texto:''}]:[]);
const heroLinks=sec=>[...(Array.isArray(sec.links)?sec.links:[]),...(sec.bloques||[]).filter(b=>b.tipo==='links').flatMap(b=>(b.items||[]).map(x=>({url:x.url||'',nombre:x.nombre||''})))];
const VIS=['mosaico','fichas','lista'];
function vistaOf(pid,b){let v=null;try{v=localStorage.getItem(`regalos.vista.${pid}.${b.id}`);}catch(e){}return VIS.includes(v)?v:(VIS.includes(b.vista)?b.vista:'mosaico');}
function getB(bid){const p=PF(S.v.id);if(!p)return null;if(bid==='s')return sugB();if(bid==='m')return p.motivos?{...p.motivos,id:'m',tipo:'tier'}:null;const s=curSec();return s?(s.bloques||[]).find(x=>x.id===bid):null;}
function colorNotes(it){const out=[],same=(a,b)=>a.hex.toLowerCase()===b.hex.toLowerCase()||(!!a.nombre&&String(a.nombre).toLowerCase()===String(b.nombre||'').toLowerCase());
 const sg=it.filter(x=>partes(x).length===1),cb=it.filter(x=>partes(x).length>1);
 sg.forEach(s=>{const sp=partes(s)[0],sNo=s.nivel==='nomegusta';cb.forEach(c=>{const cp=partes(c);if(!cp.some(q=>same(q,sp)))return;const cNo=c.nivel==='nomegusta';if(sNo===cNo)return;const o=cp.filter(q=>!same(q,sp)).map(q=>q.nombre||q.hex).join(' y ');const n=sp.nombre||sp.hex;out.push(sNo?`${n} solo no, pero combinado con ${o} sí`:`${n} sí, pero no combinado con ${o}`);});});
 return out;}
const canPlan=p=>!!(p&&S.write&&p.id!==S.me);
const cartOk=(b,x)=>!!(b&&x)&&(b.tipo==='galeria'||(b.tipo==='tier'&&x.nivel!=='nomegusta'));
const fichaLink=x=>{const d=(x.donde||[]).find(q=>url(q.url));return d?url(d.url):'';};
const blkName=b=>b.id==='m'?'Otras cosas favoritas':(b.titulo||(BL[b.tipo]||['Bloque'])[0]);
function stBadge(pid,key,x){const st=estadoItem(pid,key,x);return st?`<span class="stb st-${st[0]}" title="${st[1]}" aria-label="${st[1]}">${ico(st[2])}</span>`:'';}
function estadoItem(pid,key,it){
 const es=[...S.cart.values()].filter(c=>c.festejado===pid&&c.item===key&&S.grupos.has(c.grupo)),mine=pid===S.me;
 const mios=new Set([...S.grupos.values()].map(g=>g.mid).filter(Boolean));
 const mk=[...S.marcas.values()].filter(m=>m&&m.festejado===pid&&!mios.has(m.id)&&m.items&&m.items[key]).map(m=>m.items[key]);
 const rec=es.some(c=>c.revelado)||mk.some(x=>x.r>0);
 if(mine)return rec?['got','Recibido','ti-gift']:it.yaLoTengo?['got','Ya lo tengo','ti-check']:null;
 const act=es.filter(c=>!c.revelado&&isMember(S.grupos.get(c.grupo))),n=act.length,lab=t=>n>1?`${t} ×${n}`:t;
 if(n)return act.some(c=>c.estado!=='comprado')?['cart',lab('En carrito'),'ti-shopping-cart']:['ok',lab('Comprado'),'ti-check'];
 if(rec)return ['got','Recibido','ti-gift'];
 if(it.yaLoTengo)return ['got','Ya lo tiene','ti-check'];
 if(es.length||mk.some(x=>x.n>x.r))return ['hold','Apartado','ti-lock'];
 return null;}
const again=st=>!!st&&(st[0]==='cart'||st[0]==='ok'),addOk=st=>!st||again(st);
const fmtMoney=(v,m)=>{let t;try{t=new Intl.NumberFormat('es-MX',{style:'currency',currency:m,currencyDisplay:'narrowSymbol',minimumFractionDigits:Math.abs(v%1)>0.004?2:0,maximumFractionDigits:2}).format(v);}catch(e){t=(Math.round(v*100)/100).toString();}return t+' '+m;};
function costoOf(e){const c=e&&e.costo;if(c===null)return null;if(c&&typeof c==='object')return c.monto!==''&&c.monto!=null&&Number.isFinite(+c.monto)?{monto:+c.monto,moneda:/^[A-Z]{3}$/.test(c.moneda||'')?c.moneda:'MXN'}:null;const p=precioOf(e);return p&&p.monto!=null?{monto:p.monto,moneda:p.moneda}:null;}
const monOf=e=>{const c=e&&e.costo;if(c&&/^[A-Z]{3}$/.test(c.moneda||''))return c.moneda;const p=precioOf(e);return p&&p.moneda?p.moneda:'MXN';};
const cantOf=e=>Math.max(1,Math.round(+(e&&e.cant)||1));
function giftArt(){return `<svg viewBox="0 0 320 300" role="img" aria-label="Caja de regalo"><ellipse cx="160" cy="280" rx="118" ry="13" fill="rgba(0,0,0,.22)"/><rect x="52" y="138" width="216" height="140" rx="10" fill="#ffcf4d"/><rect x="196" y="138" width="72" height="140" rx="10" fill="#f0b429"/><rect x="196" y="138" width="20" height="140" fill="#f0b429"/><rect x="38" y="104" width="244" height="46" rx="9" fill="#ffe08a"/><rect x="210" y="104" width="72" height="46" rx="9" fill="#ffd166"/><rect x="38" y="140" width="244" height="10" fill="#f0b429"/><rect x="141" y="104" width="38" height="174" fill="#e3384f"/><rect x="164" y="104" width="15" height="174" fill="#c4233a"/><path d="M160 104C126 44 66 56 92 98c14 20 46 12 68 6z" fill="#e3384f"/><path d="M160 104C194 44 254 56 228 98c-14 20-46 12-68 6z" fill="#c4233a"/><path d="M112 84c12-8 30-2 44 14" stroke="#ff8a9b" stroke-width="5" fill="none" stroke-linecap="round"/><circle cx="160" cy="104" r="15" fill="#b01d33"/><rect x="34" y="40" width="14" height="14" rx="3" fill="#7fd1c7" transform="rotate(20 41 47)"/><circle cx="276" cy="56" r="7" fill="#ffffff"/><rect x="262" y="196" width="10" height="22" rx="3" fill="#7fd1c7" transform="rotate(-24 267 207)"/><circle cx="20" cy="190" r="6" fill="#ffffff"/><rect x="292" y="124" width="12" height="12" rx="3" fill="#ffcf4d" transform="rotate(40 298 130)"/></svg>`;}

/* ---------- toasts, pickers & modal ---------- */
function toast(m,ms=3200){const t=document.createElement('div');t.className='toast';t.setAttribute('role','status');t.textContent=m;$('#toasts').append(t);let tm;const close=()=>{clearTimeout(tm);t.remove();};if(ms)tm=setTimeout(close,ms);return {close,set:x=>{t.textContent=x;},done:x=>{t.textContent=x;clearTimeout(tm);tm=setTimeout(close,2600);}};}
const val=(w,id)=>{const e=$('#'+id,w);return e?String(e.value).trim():'';};
const err=(w,m)=>{const e=$('.er',w);if(e)e.textContent=m;};
const imgVal=(w,id)=>$(`.imf[data-img="${id}"]`,w)?.dataset.ref||'';
const posVal=(w,id)=>{try{return posOf(JSON.parse($(`.imf[data-img="${id}"]`,w)?.dataset.pos||'{}'));}catch(e){return posOf();}};
const fText=(id,l,v,ph='',type='text',hint='')=>{const inp=`<input id="${id}" type="${type}" value="${esc(v)}" placeholder="${esc(ph)}">`;return `<label class="f"><span>${l}</span>${hint?`<small class="hint">${hint}</small>`:''}${type==='password'?`<span class="pwf">${inp}<button type="button" class="pweye" aria-label="Mostrar contraseña" title="Mostrar contraseña" aria-pressed="false"><i class="ti ti-eye" aria-hidden="true"></i></button></span>`:inp}</label>`;};
const fArea=(id,l,v,ph='',rows=3,hint='')=>`<label class="f"><span>${l}</span>${hint?`<small class="hint">${hint}</small>`:''}<textarea id="${id}" rows="${rows}" placeholder="${esc(ph)}">${esc(v)}</textarea></label>`;
const fSel=(id,l,opts,v)=>`<label class="f"><span>${l}</span><select id="${id}">${opts.map(([k,n])=>`<option value="${esc(k)}" ${String(v)===String(k)?'selected':''}>${esc(n)}</option>`).join('')}</select></label>`;
function lvPick(id,cur,act,small){return `<div class="lvp${small?' sm':''}" role="radiogroup" aria-label="Nivel"${id?` id="${id}"`:''} data-v="${cur}">${NIV.map(([k,n])=>`<button type="button" role="radio" aria-checked="${cur===k}" class="lvb lv-${k}${cur===k?' on':''}" data-lv="${k}"${act?` data-act="${act}" data-l="${k}"`:''}>${n}</button>`).join('')}</div>`;}
function rankPick(id,mx,cur){const o=[...Array.from({length:mx},(_,i)=>[String(i+1),'Lugar '+(i+1),RKC(i+1)]),['new',mx?'Lugar nuevo ('+(mx+1)+')':'Lugar 1',RKC(mx+1)],['no','No me gusta','nomegusta']];
 return `<div class="lvp" role="radiogroup" aria-label="Lugar" id="${id}" data-v="${cur}">${o.map(([k,n,c])=>`<button type="button" role="radio" aria-checked="${String(cur)===k}" class="lvb lv-${c}${String(cur)===k?' on':''}" data-lv="${k}">${n}</button>`).join('')}</div>`;}
function fImg(id,l,r,pos,asp='1/1'){const s=src(r);
 return `<div class="f">${l?`<span>${l}</span>`:''}<div class="imf" tabindex="0" data-img="${id}" data-ref="${esc(r||'')}" data-pos="${esc(JSON.stringify(posOf(pos)))}" data-asp="${asp}"><div class="imp" style="aspect-ratio:${asp}">${s?imgTag(r,pos):ico('ti-photo')}</div><div class="imb">${S.assets?`<label class="b sm">${ico('ti-upload')} Subir foto<input type="file" accept="image/*" hidden></label>`:''}<button type="button" class="b sm" data-imcrop${s?'':' hidden'}>${ico('ti-crop')} Ajustar encuadre</button><button type="button" class="b sm neg" data-imx${s?'':' hidden'}>${ico('ti-trash')} Quitar</button><small>${S.assets?'También puedes copiar una imagen y pegarla aquí (Ctrl+V). Con "Ajustar encuadre" eliges qué parte se ve.':'Desde aquí no se pueden subir fotos.'}</small></div></div></div>`;}
const rowH=(cols,r)=>`<div class="rw">${cols.map(c=>`<input data-k="${c.k}" value="${esc(r[c.k])}" placeholder="${esc(c.ph)}" aria-label="${esc(c.ph)}" type="${c.type||'text'}">`).join('')}<button type="button" class="ib" data-rm aria-label="Quitar fila">${ico('ti-x')}</button></div>`;
const rowsBox=(id,cols,data,add)=>`<div id="${id}" data-cols="${id}">${data.map(r=>rowH(cols,r)).join('')}</div><button type="button" class="b sm" data-addrow="${id}" style="justify-self:start">${ico('ti-plus')} ${add}</button>`;
function wireRows(w,map){w.addEventListener('click',e=>{const a=e.target.closest('[data-addrow]');if(a&&map[a.dataset.addrow]){const id=a.dataset.addrow;$('#'+id,w).insertAdjacentHTML('beforeend',rowH(map[id],{}));const r=$$('#'+id+' .rw',w).at(-1);r&&$('input',r).focus();return;}const rm=e.target.closest('[data-rm]');if(rm&&rm.closest('[data-cols]'))rm.closest('.rw').remove();});}
const VK='regalos.ventana';
const rawRows=(w,id)=>$$('#'+id+' .rw',w).map(r=>Object.fromEntries($$('[data-k]',r).map(i=>[i.dataset.k,i.value]))).filter(o=>Object.values(o).some(v=>String(v).trim()));
function readRows(w,id,urlKey){const out=[];for(const r of $$('#'+id+' .rw',w)){const o=Object.fromEntries($$('[data-k]',r).map(i=>[i.dataset.k,i.value.trim()]));if(!Object.values(o).some(Boolean))continue;if(urlKey){o[urlKey]=fixUrl(o[urlKey]);if(o[urlKey]&&!url(o[urlKey]))return {bad:true};}out.push(o);}return {rows:out};}
const FOC='a[href],button:not([disabled]),input:not([disabled]):not([type=hidden]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])';
function modal(o){
 hidePop();hideTip();const lastF=document.activeElement;
 const w=document.createElement('div');w.className='mo';
 const okC=o.okCls||(o.danger?'b neg':'b p'),cnC=o.cnCls||(o.danger||o.noOk?'b':'b neg');
 w.innerHTML=`<div class="md${o.wide?' wd':''}${o.noFoot?' nf':''}" role="dialog" aria-modal="true" aria-labelledby="mT"><div class="mh"><h3 id="mT">${esc(o.t)}</h3><button type="button" class="ib" data-x aria-label="Cerrar">${ico('ti-x')}</button></div><form class="mb" novalidate><div class="mbs">${o.body}</div><div class="mf"${o.noFoot?' hidden':''}><p class="er" role="alert"></p>${o.foot?`<div class="mfx">${o.foot}</div>`:''}<div class="mfr">${o.del?`<button type="button" class="b neg" data-del>${ico(o.delIco||'ti-trash')} ${esc(o.del)}</button>`:''}${o.footRow?`<div class="mfi">${o.footRow}</div>`:'<span class="sp"></span>'}<span class="mfb"><button type="button" class="${cnC}" data-x>${esc(o.cancel||(o.noOk?'Cerrar':'Cancelar'))}</button>${o.noOk?'':`<button type="submit" class="${okC}">${esc(o.ok||'Guardar')}</button>`}</span></div></div></form></div>`;
 document.body.append(w);document.body.classList.add('lock');
 /* dialogs where something is filled in only close with X / Cancelar; view-only ones also close by clicking outside or with Escape */
 const strict=o.strict!=null?!!o.strict:(!o.noOk&&!!$('.mbs :is(input:not([type=hidden]),textarea,select)',w));w._dirty=false;
 const nudge=()=>{const md=$('.md',w);md.classList.remove('nudge');void md.offsetWidth;md.classList.add('nudge');clearTimeout(md._nt);md._nt=setTimeout(()=>md.classList.remove('nudge'),600);};
 const kd=e=>{if($$('.mo').at(-1)!==w)return;
  if(e.key==='Escape'){if(strict)nudge();else close();return;}
  if(e.key==='Tab'){const f=$$(FOC,w).filter(x=>!x.closest('[inert],[hidden]')&&x.getClientRects().length);if(!f.length){e.preventDefault();return;}
   const i=f.indexOf(document.activeElement);if(e.shiftKey){if(i<=0){e.preventDefault();f.at(-1).focus();}}else if(i<0||i===f.length-1){e.preventDefault();f[0].focus();}}};
 const close=()=>{if(w._dclean)w._dclean();w.remove();if(!$('.mo'))document.body.classList.remove('lock');document.removeEventListener('keydown',kd);try{lastF&&lastF.focus&&lastF.focus({preventScroll:true});}catch(e){}};
 const ask=()=>{if(!strict||!w._dirty){close();return;}
  modal({t:'¿Salir sin guardar?',body:`<p style="margin:0">Lo que cambiaste en esta ventana se va a perder.</p>`,ok:'Salir sin guardar',cancel:'Seguir editando',danger:true,onOk:()=>{close();}});};
 ['input','change','paste','drop'].forEach(ev=>w.addEventListener(ev,()=>{w._dirty=true;}));
 w._loose=!strict;w._nudge=nudge;
 /* draft of the open window: kept on this device while you type, so a reload (e.g. the phone closing the page in the background) doesn't lose it */
 if(o.draft){let tm=0;const put=()=>{clearTimeout(tm);if(!w.isConnected||!w._dirty)return;try{localStorage.setItem(VK,JSON.stringify({...o.draft.meta,me:S.me,t:Date.now(),data:o.draft.get(w)}));}catch(e){}};
  const sch=()=>{clearTimeout(tm);tm=setTimeout(put,700);};['input','change','paste','drop','click'].forEach(ev=>w.addEventListener(ev,sch));
  const vh=()=>{if(document.visibilityState==='hidden')put();};document.addEventListener('visibilitychange',vh);addEventListener('pagehide',put);
  w._dclean=()=>{clearTimeout(tm);document.removeEventListener('visibilitychange',vh);removeEventListener('pagehide',put);try{localStorage.removeItem(VK);}catch(e){}};}
 document.addEventListener('keydown',kd);
 w.addEventListener('click',e=>{
  const lb=e.target.closest('.lvb');if(lb&&!lb.dataset.act){const g=lb.closest('.lvp');$$('.lvb',g).forEach(x=>{x.classList.toggle('on',x===lb);x.setAttribute('aria-checked',String(x===lb));});g.dataset.v=lb.dataset.lv;g.dispatchEvent(new Event('change',{bubbles:true}));return;}
  if(e.target===w){if(strict)nudge();else close();return;}
  if(e.target.closest('[data-x]')){ask();return;}if(e.target.closest('[data-del]')){close();o.onDel&&o.onDel();return;}
  if(e.target.closest('.mbs button'))w._dirty=true;});
 w._ups=new Set();w._close=close;
 $('form',w).addEventListener('submit',async e=>{e.preventDefault();if(w._busy)return;w._busy=true;try{if(w._ups.size){err(w,'Esperando a que termine de subir la foto…');await Promise.allSettled([...w._ups]);err(w,'');}const r=await (o.onOk?o.onOk(w):true);if(r!==false)close();}catch(x){err(w,'Algo salió mal. Inténtalo otra vez.');}finally{w._busy=false;}});
 wireImgs(w);
 o.mount&&o.mount(w,close);
 if(matchMedia('(pointer:fine)').matches)setTimeout(()=>{const f=$(o.focus||'.mb input:not([type=hidden]):not([type=file]):not([type=checkbox]):not([type=radio]):not([type=color]):not([type=range]),.mb textarea,.mb select',w);(f||$('[data-x]',w)).focus({preventScroll:true});},30);
 return {w,close};}
function confirmar(t,msg,ok,fn,danger=true){modal({t,body:`<p style="margin:0">${esc(msg)}</p>`,ok,danger,onOk:()=>{fn();}});}

/* ---------- images ---------- */
function wireImgs(w){
 $$('.imf',w).forEach(f=>{const inp=$('input[type=file]',f);
  if(inp)inp.addEventListener('change',e=>{const fl=e.target.files&&e.target.files[0];if(fl)setImg(w,f,fl);e.target.value='';});
  $('[data-imx]',f).addEventListener('click',()=>{f.dataset.ref='';prev(f);});
  $('[data-imcrop]',f).addEventListener('click',()=>{let p;try{p=JSON.parse(f.dataset.pos);}catch(e){}cropModal(f.dataset.ref,p,f.dataset.asp||'1/1',false,np=>{f.dataset.pos=JSON.stringify(np);prev(f);});});
  f.addEventListener('dragover',e=>{if(S.assets)e.preventDefault();});
  f.addEventListener('drop',e=>{const fl=[...(e.dataTransfer?.files||[])].find(x=>x.type.startsWith('image/'));if(fl&&S.assets){e.preventDefault();setImg(w,f,fl);}});});
 w.addEventListener('paste',e=>{if(!S.assets)return;const fl=[...(e.clipboardData?.files||[])].find(x=>x.type.startsWith('image/'));if(!fl)return;const a=document.activeElement;const f=(a&&a.closest&&a.closest('.imf'))||$('.imf',w);if(!f)return;e.preventDefault();setImg(w,f,fl);});}
function prev(f){const s=src(f.dataset.ref);let p;try{p=JSON.parse(f.dataset.pos);}catch(e){}$('.imp',f).innerHTML=s?imgTag(f.dataset.ref,p):ico('ti-photo');$('[data-imcrop]',f).hidden=!s;$('[data-imx]',f).hidden=!s;}
function setImg(w,f,fl){$('.imp',f).innerHTML='<span class="ld">Subiendo…</span>';
 const pr=toRef(fl).then(r=>{f.dataset.ref=r;f.dataset.pos=JSON.stringify(posOf());prev(f);}).catch(e=>{prev(f);upErr(e);}).finally(()=>w._ups.delete(pr));
 w._ups.add(pr);}
function upErr(e){const c=e&&e.code;toast(c==='quota_or_state'?'Ya no hay espacio para más fotos.':c==='unsupported_type'?String(e.message||'Ese archivo no se puede subir.'):c==='too_large'?'La foto es demasiado grande.':'No se pudo subir la foto. Intenta con otra.');}
async function toRef(file){if(!S.assets)throw {code:'none'};const b=await shrink(file);const r=await S.assets.upload(b);return 'a:'+r.id;}
async function blobDims(b){const u=URL.createObjectURL(b);try{const i=await new Promise((res,rej)=>{const m=new Image();m.onload=()=>res(m);m.onerror=rej;m.src=u;});return {w:i.naturalWidth,h:i.naturalHeight};}catch(e){return {w:0,h:0};}finally{URL.revokeObjectURL(u);}}
async function toRefD(file){if(!S.assets)throw {code:'none'};const b=await shrink(file),d=await blobDims(b),r=await S.assets.upload(b);return {r:'a:'+r.id,w:d.w,h:d.h};}
async function shrink(file){
 if(file.type==='image/gif'&&file.size<4e6)return file;
 const u=URL.createObjectURL(file);
 try{const img=await new Promise((res,rej)=>{const i=new Image();i.onload=()=>res(i);i.onerror=rej;i.src=u;});
  let w=img.naturalWidth,h=img.naturalHeight;const k=Math.min(1,1600/Math.max(w,h));w=Math.max(1,Math.round(w*k));h=Math.max(1,Math.round(h*k));
  const c=document.createElement('canvas');c.width=w;c.height=h;const x=c.getContext('2d');x.drawImage(img,0,0,w,h);
  let b=await new Promise(r=>c.toBlob(r,'image/webp',.86));
  if(!b||b.type!=='image/webp'){if(file.type==='image/png')b=await new Promise(r=>c.toBlob(r,'image/png'));else{x.globalCompositeOperation='destination-over';x.fillStyle='#fff';x.fillRect(0,0,w,h);b=await new Promise(r=>c.toBlob(r,'image/jpeg',.86));}}
  if(!b)throw new Error('enc');return b;}
 catch(e){if(/^image\/(png|jpeg|webp|gif)$/.test(file.type))return file;throw {code:'unsupported_type',message:'Ese formato de imagen no se puede usar. Prueba con JPG o PNG.'};}
 finally{URL.revokeObjectURL(u);}}
const toData=b=>new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(r.result);r.onerror=rej;r.readAsDataURL(b);});
function dataToBlob(d){const m=/^data:([^;,]+)(;base64)?,(.*)$/s.exec(d||'');if(!m)return null;const bin=m[2]?atob(m[3]):decodeURIComponent(m[3]);const a=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)a[i]=bin.charCodeAt(i);return new Blob([a],{type:m[1]});}
function cropModal(ref,pos,asp,round,cb,alt){const s=src(ref);if(!s)return;let q=posOf(pos);const [aw,ah]=asp.split('/').map(Number),a=aw/ah||1;
 const main=`<div class="crop${round?' rd':''}" style="aspect-ratio:${asp};--a:${a}" tabindex="0" aria-label="Arrastra para acomodar la imagen"><img src="${esc(s)}" alt="" draggable="false" style="${imgSty(q)}"></div>`;
 modal({t:'Ajustar encuadre',ok:'Listo',body:`<p class="hint">Arrastra la imagen para elegir qué parte se ve, y usa el control para acercarla.</p>${alt?`<div class="crps"><div>${main}<small>En computadora</small></div><div class="mini-w"><div class="mini"><img src="${esc(s)}" alt="" style="${imgSty(q)}"></div><small>En celular</small></div></div>`:main}<label class="f"><span>Acercar</span><input type="range" id="crZ" min="1" max="3" step="0.05" value="${q.z}"></label><button type="button" class="b sm" id="crR" style="justify-self:start">${ico('ti-arrow-back-up')} Centrar</button>`,
  mount:w=>{const box=$('.crop',w),ims=$$('.crop img,.mini img',w),upd=()=>ims.forEach(i=>{i.style.cssText=imgSty(q);});let st=null;const im=$('.crop img',w);
   box.addEventListener('pointerdown',e=>{e.preventDefault();try{box.setPointerCapture(e.pointerId);}catch(x){}st={x:e.clientX,y:e.clientY,q:{...q}};});
   box.addEventListener('pointermove',e=>{if(!st)return;const r=box.getBoundingClientRect(),iw=im.naturalWidth||r.width,ih=im.naturalHeight||r.height,sc=Math.max(r.width/iw,r.height/ih),ox=iw*sc-r.width,oy=ih*sc-r.height,fx=ox>2?100/ox:100/r.width,fy=oy>2?100/oy:100/r.height;q.x=clampN(st.q.x-(e.clientX-st.x)*fx/q.z,0,100,50);q.y=clampN(st.q.y-(e.clientY-st.y)*fy/q.z,0,100,50);upd();});
   const end=()=>{st=null;};box.addEventListener('pointerup',end);box.addEventListener('pointercancel',end);
   box.addEventListener('keydown',e=>{const d={ArrowLeft:[-2,0],ArrowRight:[2,0],ArrowUp:[0,-2],ArrowDown:[0,2]}[e.key];if(!d)return;e.preventDefault();q.x=clampN(q.x+d[0],0,100,50);q.y=clampN(q.y+d[1],0,100,50);upd();});
   $('#crZ',w).addEventListener('input',e=>{q.z=clampN(e.target.value,1,3,1);upd();});
   $('#crR',w).onclick=()=>{q={x:50,y:50,z:1};$('#crZ',w).value=1;upd();};},
  onOk:()=>{cb({x:Math.round(q.x*10)/10,y:Math.round(q.y*10)/10,z:Math.round(q.z*100)/100});}});}

/* ---------- data layer ---------- */
function fail(e){const c=e&&e.code;if(c==='sinclave'||c==='token'||c==='limite'||c==='permiso'){toast(e.message,6000);return;}toast(c==='invalid_argument'?'No se pudo guardar: no tienes permiso para cambiar esto.':c==='quota_exceeded'?'Se llenó el espacio de la página. Borra algo para seguir guardando.':c==='resource_exhausted'?'Demasiados cambios seguidos. Espera un momento.':'No se pudo guardar. Revisa tu conexión e inténtalo otra vez.',5000);}
function save(path,data,ms=0){if(!S.write||!S.db){toast('Solo tienes acceso de lectura.');return;}dirty.add(path);const q=Q[path]||(Q[path]={});q.d=data;clearTimeout(q.t);q.t=setTimeout(()=>flush(path),ms);}
async function flush(path){const q=Q[path];if(!q||q.run)return;q.run=true;
 try{while(q.d!==undefined){const d=q.d;q.d=undefined;const ref=S.db.doc(path);if(d===null)await ref.delete();else await ref.set(d);}}
 catch(e){q.d=undefined;fail(e);}
 finally{q.run=false;if(q.d!==undefined)flush(path);else{dirty.delete(path);}}}
const remove=path=>save(path,null);
const drafting=pid=>!!(S.d&&S.d.pid===pid);
function putPerfilQ(p,ms=700){if(drafting(p.id)){S.d.p=p;dmark();return;}S.perf.set(p.id,p);save('perfiles/'+p.id,strip(p),ms);}
function putPerfil(p,ms=0){putPerfilQ(p,ms);render();}
function putSecQ(pid,sec,ms=700){if(drafting(pid)){S.d.secs.set(sec.id,sec);dmark();return;}if(!S.secs[pid])S.secs[pid]=new Map();S.secs[pid].set(sec.id,sec);save(`perfiles/${pid}/secciones/${sec.id}`,strip(sec),ms);}
function putSec(pid,sec){putSecQ(pid,sec,0);render();}
function delSec(pid,sid){if(drafting(pid)){S.d.secs.delete(sid);dmark();return;}if(S.secs[pid])S.secs[pid].delete(sid);remove(`perfiles/${pid}/secciones/${sid}`);}
/* ---------- draft: edits stay here until "Guardar cambios" ---------- */
const DK=pid=>'regalos.borrador.'+pid;
const sig=o=>stable(strip(o));
function mkDraft(pid){const p=S.perf.get(pid),m=S.secs[pid]||new Map();return {pid,p:clone(p),secs:new Map([...m].map(([k,v])=>[k,clone(v)])),base:{p:sig(p),secs:new Map([...m].map(([k,v])=>[k,sig(v)]))}};}
function mergeLive(d){const m=S.secs[d.pid];if(!m)return false;let n=false;m.forEach((v,k)=>{if(!d.secs.has(k)&&!d.base.secs.has(k)){d.secs.set(k,clone(v));d.base.secs.set(k,sig(v));n=true;}});return n;}
function dChanged(){const d=S.d;if(!d)return false;if(sig(d.p)!==d.base.p||d.secs.size!==d.base.secs.size)return true;for(const [k,s] of d.secs){const b=d.base.secs.get(k);if(b===undefined||sig(s)!==b)return true;}return false;}
let dmT=0;
function dmark(){clearTimeout(dmT);dmT=setTimeout(()=>{const c=dChanged(),el=$('#ebSt');if(el){el.textContent=c?'Hay cambios sin guardar.':'Sin cambios todavía.';el.classList.toggle('on',c);}keepDraft(c);},250);}
function keepDraft(c){const d=S.d;if(!d)return;try{if(c){localStorage.setItem(DK(d.pid),JSON.stringify({t:Date.now(),p:d.p,secs:[...d.secs],bp:d.base.p,bs:[...d.base.secs]}));S.pend.add(d.pid);}else{localStorage.removeItem(DK(d.pid));S.pend.delete(d.pid);}}catch(e){}}
function dropDraft(pid){try{localStorage.removeItem(DK(pid));}catch(e){}S.pend.delete(pid);}
/* a ficha or tutorial window that was open when the page closed or reloaded comes back as it was */
let vTry=0;
function ventanaRestore(){let o=null;try{o=JSON.parse(localStorage.getItem(VK)||'null');}catch(e){}
 const drop=()=>{try{localStorage.removeItem(VK);}catch(e){}};
 if(!o||!o.data||!o.pid||Date.now()-(o.t||0)>7*864e5){if(o)drop();return;}
 const later=()=>{if(++vTry<50)setTimeout(ventanaRestore,400);};
 const p=S.perf.get(o.pid);
 if(o.k==='sug'){if(!S.ready.p||!p||(o.me&&S.me&&o.me!==S.me)||$('.mo')){if(S.ready.p&&!p&&vTry>10){drop();return;}later();return;}
  if(o.sid&&!S.sug.has(o.sid)){if(vTry>20){drop();return;}later();return;}
  if(S.v.v!=='perfil'||S.v.id!==o.pid||(S.v.tab||'general')!==o.tab)go({v:'perfil',id:o.pid,tab:o.tab},true);
  if(o.tab!=='general'&&!curSec()){if(S.sr[o.pid]&&vTry>20){drop();return;}later();return;}
  sugModal(o.sid||undefined,o.data);return;}
 if(!S.ready.p||!p||!canEdit(p)||(o.me&&S.me&&o.me!==S.me)||$('.mo')){if(S.ready.p&&!p&&vTry>10){drop();return;}later();return;}
 if(S.v.v!=='perfil'||S.v.id!==o.pid||(S.v.tab||'general')!==o.tab)go({v:'perfil',id:o.pid,tab:o.tab},true);
 if(!S.edit)startEdit();
 if(!S.edit){later();return;}
 if(o.k==='item'){const L=listFor(o.bid);if(!L){if(S.sr[o.pid]&&vTry>20){drop();return;}later();return;}if(o.iid&&!L.items.some(x=>x.id===o.iid)){drop();return;}itemModal(o.bid,o.iid||undefined,o.data._pre,o.data);}
 else if(o.k==='tx'){const L=listFor(o.bid);if(!L){if(S.sr[o.pid]&&vTry>20){drop();return;}later();return;}if(o.iid&&!L.items.some(x=>x.id===o.iid)){drop();return;}txModal(o.bid,o.iid||undefined,o.data);}
 else if(o.k==='tut'){const T=bindTarget(o.bind);if(!T){later();return;}if(!T.arr()[o.i]){if(S.sr[o.pid]&&vTry>20){drop();return;}later();return;}tutModal(o.bind,o.i,o.data);}
 else{drop();return;}
 const m=$$('.mo').at(-1);if(m){m._dirty=true;toast('Recuperé lo que estabas escribiendo en esta ventana.',4500);}}
function startEdit(){const p=S.perf.get(S.v.id);if(!p||!canEdit(p))return;let d=mkDraft(p.id),rec=false;
 try{const o=JSON.parse(localStorage.getItem(DK(p.id))||'null');if(o&&o.p&&Array.isArray(o.secs)){d={pid:p.id,p:{...o.p,id:p.id},secs:new Map(o.secs),base:{p:o.bp,secs:new Map(o.bs||[])}};rec=true;}}catch(e){}
 mergeLive(d);S.d=d;S.edit=true;S.hl=null;S.ico=false;S.tagIn=null;
 if(rec){if(dChanged())toast('Recuperé los cambios que no habías guardado.',4200);else dropDraft(p.id);}
 draw();}
function endEdit(){const d=S.d;S.d=null;S.edit=false;S.hl=null;S.ico=false;S.tagIn=null;S.saving=false;if(d)dropDraft(d.pid);}
async function commitDraft(){const d=S.d;if(!d||S.saving)return false;
 const W=[];if(sig(d.p)!==d.base.p)W.push(['p','perfiles/'+d.pid,strip(d.p)]);
 d.secs.forEach((s,k)=>{if(d.base.secs.get(k)!==sig(s))W.push([k,`perfiles/${d.pid}/secciones/${k}`,strip(s)]);});
 d.base.secs.forEach((v,k)=>{if(!d.secs.has(k))W.push([k,`perfiles/${d.pid}/secciones/${k}`,null]);});
 if(!W.length){endEdit();draw();toast('No había cambios que guardar.');return true;}
 if(!S.write||!S.db){toast('Solo tienes acceso de lectura.');return false;}
 S.saving=true;draw();
 const V=await RT.fresco(),cho=W.filter(([k,path])=>{const r=V[path],b=k==='p'?d.base.p:d.base.secs.get(k);return r?sig(r)!==b&&b!==undefined:b!==undefined;});
 if(cho.length&&!(await choqueModal(d,cho))){S.saving=false;draw();return false;}
 try{for(const [k,path,data] of W){dirty.add(path);try{if(data===null)await S.db.doc(path).delete();else await S.db.doc(path).set(data);}finally{dirty.delete(path);}
   if(k==='p'){d.base.p=stable(data);S.perf.set(d.pid,{...clone(data),id:d.pid});}
   else{const m=S.secs[d.pid]||(S.secs[d.pid]=new Map());if(data===null){d.base.secs.delete(k);m.delete(k);}else{d.base.secs.set(k,stable(data));m.set(k,{...clone(data),id:k});}}}
  W.forEach(([k,,data])=>{if(data===null&&k!=='p')[...S.sug.values()].filter(s=>s.pid===d.pid&&s.sec===k).forEach(s=>{S.sug.delete(s.id);remove('sugerencias/'+s.id);});});
  endEdit();draw();toast('Cambios guardados');return true;}
 catch(e){S.saving=false;fail(e);keepDraft(true);draw();return false;}}
function choqueModal(d,cho){const p=S.perf.get(d.pid)||d.p,nm=esc(p.nombre||'este perfil');
 const partes=cho.map(([k])=>k==='p'?'los datos generales':`la sección "${esc((d.secs.get(k)||S.secs[d.pid]?.get(k)||{}).titulo||'sin nombre')}"`);
 return new Promise(res=>{let done=false;const fin=v=>{if(!done){done=true;res(v);}};
  modal({t:'Alguien más editó esto',ok:'Guardar los míos',okCls:'b okg',cancel:'Seguir editando',del:'Descartar los míos',delIco:'ti-x',
   body:`<p style="margin:0">Mientras editabas, alguien más cambió ${partes.join(' y ')} de ${nm}. Si guardas los tuyos, se reemplazan esos cambios en ${cho.length===1?'esa parte':'esas partes'}.</p>`,
   onOk:()=>{fin(true);},onDel:()=>{fin(false);endEdit();draw();toast('Se quedó la versión de la otra persona.');},
   mount:w=>{const o=new MutationObserver(()=>{if(!w.isConnected){o.disconnect();fin(false);}});o.observe(document.body,{childList:true});}});});}
function syncChip(st){const el=document.getElementById('sync');if(!el)return;let h='',t='',c='';
 if(st.error&&st.error.code!=='offline'){const e=st.error,M={token:'El permiso de GitHub ya no funciona; quizá caducó. Quien administra la página debe renovarlo en Ajustes → Contraseña y permiso.',permiso:'El permiso de GitHub no deja usar el repositorio de datos. Revisa que tenga "Contents: Read and write" y acceso a ese repositorio.',limite:'GitHub pidió esperar un momento. Se volverá a intentar solo.',servidor:'GitHub no respondió. Se volverá a intentar solo.',clave:'Los datos no se pudieron descifrar con esta configuración.',formato:'GitHub mandó los datos en una forma inesperada.'};
  h=`${ico('ti-alert-triangle')}<span>${e.donde==='leer'?'No se pudo cargar':'No se guardó'}</span>`;t=(M[e.code]||e.msg||'Hubo un problema.')+` (código: ${e.code||'?'})`;c='bad';}
 else if(st.sinConexion){h=`${ico('ti-wifi-off')}<span>Sin conexión</span>`;t=st.pendientes?'Tus cambios se guardarán cuando vuelva el internet.':'Estás viendo lo último que se cargó.';c='off';}
 else if(st.guardando||st.pendientes){h=`${ico('ti-loader-2')}<span>Guardando…</span>`;t='Guardando tus cambios.';c='run';}
 el.hidden=!h;el.className='sync '+c;el.innerHTML=h;el.title=t;el.setAttribute('aria-label',t);el.dataset.act='syncInfo';}
function cancelEdit(){if(!S.d){endEdit();draw();return;}
 if(!dChanged()){endEdit();draw();return;}
 confirmar('¿Descartar tus cambios?','Todo lo que cambiaste desde que entraste a editar se va a perder.','Descartar cambios',()=>{endEdit();draw();toast('Cambios descartados');});}
function leaveGuard(next){
 modal({t:'¿Guardar tus cambios?',body:'<p style="margin:0">Tienes cambios sin guardar en este perfil. ¿Quieres guardarlos antes de salir?</p>',ok:'Guardar cambios',okCls:'b okg',cancel:'Seguir editando',cnCls:'b',del:'Descartar cambios',delIco:'ti-x',
  onOk:async()=>{const ok=await commitDraft();if(ok)setTimeout(next,0);return ok;},onDel:()=>{endEdit();next();}});}
function mapFrom(snap,prefix,old){const m=new Map();let ch=false;
 snap.docs.forEach(d=>{const p=prefix+d.id;if(dirty.has(p)){if(old.has(d.id))m.set(d.id,old.get(d.id));return;}const o=old.get(d.id),n={...clone(d.data()),id:d.id};if(o&&stable(o)===stable(n))m.set(d.id,o);else{m.set(d.id,n);ch=true;}});
 old.forEach((v,id)=>{if(!m.has(id)){if(dirty.has(prefix+id))m.set(id,v);else ch=true;}});
 if(m.size!==old.size)ch=true;m.changed=ch;return m;}
function sub(key,ref,fn){if(subs[key])return;subs[key]=ref.onSnapshot(fn,e=>{delete subs[key];if(e&&e.code==='revoked')S.err='revoked';render();});}
function unsub(k){if(subs[k]){try{subs[k]();}catch(e){}delete subs[k];}}
function syncSubs(){if(!S.db)return;const need=new Set();
 if(S.v.v==='perfil'&&S.v.id)need.add(S.v.id);
 if(S.v.v==='grupo'){const g=S.grupos.get(S.v.id);if(g&&g.festejado)need.add(g.festejado);}
 need.forEach(id=>{if(subs['s:'+id])return;if(!S.secs[id])S.secs[id]=new Map();
  try{sub('s:'+id,S.db.collection(`perfiles/${id}/secciones`),s=>{const first=!S.sr[id];S.secs[id]=mapFrom(s,`perfiles/${id}/secciones/`,S.secs[id]);if(!s.metadata.fromCache)S.sr[id]=1;const nd=drafting(id)&&mergeLive(S.d);if(S.secs[id].changed||first||nd)render();});}catch(e){}});
 Object.keys(subs).forEach(k=>{if(k.startsWith('s:')&&!need.has(k.slice(2)))unsub(k);});}
function listFor(k){const p0=PF(S.v.id);if(!p0)return null;
 if(k==='c'){const p=clone(p0);p.colores=p.colores||{modo:'niveles',items:[]};p.colores.items=p.colores.items||[];return {items:p.colores.items,col:p.colores,commit:()=>putPerfil(p)};}
 if(k==='q'){const p=clone(p0);const b=p.curios=curOf(p0);return {items:b.items,b,commit:()=>putPerfil(p)};}
 if(k==='m'){const p=clone(p0);p.motivos=p.motivos||{modo:'niveles',items:[]};const b=p.motivos;b.items=b.items||[];b.id='m';b.tipo='tier';b.titulo='Otras cosas favoritas';if(!b.modo)b.modo='niveles';return {items:b.items,b,commit:()=>putPerfil(p)};}
 const sec=clone(curSec());if(!sec)return null;const b=(sec.bloques||[]).find(x=>x.id===k);if(!b)return null;b.items=b.items||[];
 return {items:b.items,b,sec,pid:p0.id,commit:()=>putSec(p0.id,sec)};}
const modeOf=(k,L)=>(k==='c'?L.col.modo:L.b.modo)||'niveles';
function cleanPerfil(p){p.prod=prodOf(p);p.prodExtra=extraOf(p);delete p.tipos;delete p.tiposExtra;return p;}
function setProdMany(key,ks,lv){const p0=PF(S.v.id);if(!p0||!ks.length)return;S.hl=ks.map(k=>`P:${key}|${k}`);
 if(key==='g'){const p=cleanPerfil(clone(p0));ks.forEach(k=>{p.prod[k]=lv;});putPerfil(p);}
 else{const sec=clone(curSec());if(!sec)return;const ov={...ovOf(sec)},base=prodOf(p0);ks.forEach(k=>{if(base[k]===lv)delete ov[k];else ov[k]=lv;});sec.prodOv=ov;delete sec.tiposOv;putSec(p0.id,sec);}
 toast(`${ks.length} ${ks.length===1?'producto pasó':'productos pasaron'} a ${NIVN[lv]}`);}
function setProd(key,k,lv){const p0=PF(S.v.id);if(!p0)return;S.hl=lv?`P:${key}|${k}`:null;
 if(key==='g'){const p=cleanPerfil(clone(p0));if(lv)p.prod[k]=lv;else delete p.prod[k];putPerfil(p);return;}
 const sec=clone(curSec());if(!sec)return;const ov={...ovOf(sec)},base=prodOf(p0)[k];
 if(lv){if(base===lv)delete ov[k];else ov[k]=lv;}else{if(base)ov[k]='x';else delete ov[k];}
 sec.prodOv=ov;delete sec.tiposOv;putSec(p0.id,sec);}

/* ---------- navigation & render ---------- */
/* browser history: each view gets its own entry, so the browser's back/forward buttons move between views */
let hPop=false;
const hSame=(a,b)=>JSON.stringify(a||null)===JSON.stringify(b||null);
function hPush(){if(hPop)return;try{const st=history.state;if(st&&hSame(st.rv,S.v))return;if(st&&st.rv)history.replaceState({...st,y:scrollY},'');history.pushState({rv:S.v,y:0},'');}catch(e){}}
function hRep(){try{history.replaceState({rv:S.v,y:scrollY},'');}catch(e){}}
function onPop(e){const st=e.state,v=st&&st.rv;if(!v||!v.v)return;
 const top=$$('.mo').at(-1);
 if(top){try{history.pushState({rv:S.v,y:scrollY},'');}catch(x){}if(top._loose&&top._close)top._close();else if(top._nudge)top._nudge();return;}
 hPop=true;try{if(v.v==='perfil'&&S.v.v==='perfil'&&v.id===S.v.id){S.v=v;S.hl=null;S.ico=false;S.tagIn=null;try{localStorage.setItem('regalos.v',JSON.stringify(v));}catch(x){}draw();}else go(v);}finally{hPop=false;}
 if(!hSame(S.v,v)){try{history.pushState({rv:S.v,y:scrollY},'');}catch(x){}return;}
 const y=+st.y||0;requestAnimationFrame(()=>scrollTo(0,y));}
function go(v,force){const same=v.v==='perfil'&&S.v.v==='perfil'&&v.id===S.v.id;
 if(S.edit&&!same){if(!force&&S.d&&dChanged()){leaveGuard(()=>go(v,true));return;}endEdit();}
 S.hl=null;S.ico=false;S.tagIn=null;S.v=v;try{localStorage.setItem('regalos.v',JSON.stringify(v));}catch(e){}hPush();syncSubs();draw();scrollTo(0,0);}
function yo(){if(!S.me||!S.perf.has(S.me)&&S.perf.size){quienModal();return;}if(S.perf.has(S.me))go({v:'perfil',id:S.me,tab:'general'});else perfilModal(null,false);}
function quienAuto(){if(S.me&&S.perf.has(S.me))return;try{if(sessionStorage.getItem('regalos.quien'))return;}catch(e){}if(document.querySelector('.mo'))return;if(S.perf.size)quienModal(true);}
function quienModal(auto){const L=[...S.perf.values()].sort(byName);
 const body=`<p style="margin:0">Elige tu perfil. Así la página no te enseña sorpresas de tus propios regalos.</p><div class="who">${L.map(p=>`<button type="button" class="whob${p.id===S.me?' on':''}" data-who="${esc(p.id)}">${avatar(p,'av')}<span>${esc(p.nombre||'Sin nombre')}</span></button>`).join('')}</div><button type="button" class="b w" data-who="">${ico('ti-user-plus')} Soy nuevo: crear mi perfil</button><p class="mu" style="margin:0;font-size:14px">Cualquiera puede editar cualquier perfil; esto solo cambia lo que ves tú en este dispositivo.</p>`;
 const m=modal({t:'¿Quién eres?',body,noOk:true,cancel:auto?'Ahora no':'Cancelar',mount:(w,close)=>w.addEventListener('click',e=>{const b=e.target.closest('[data-who]');if(!b)return;e.stopPropagation();close();
  const id=b.dataset.who;if(!id){const nid0='m-'+nid();RT.setYo(nid0);S.me=nid0;perfilModal(null,false);return;}RT.setYo(id);S.me=id;render();toast('Listo, '+(S.perf.get(id)?.nombre||'')+'.');})});
 if(auto)try{sessionStorage.setItem('regalos.quien','1');}catch(e){}return m;}
let rq=0;
function render(){if(rq)return;rq=requestAnimationFrame(()=>{rq=0;draw();});}
let tipEl=null,tipT=0;
function showTip(t,ms){const s=t&&t.dataset.tip;if(!s||!document.body.contains(t))return;if(!tipEl){tipEl=document.createElement('div');tipEl.className='tip';tipEl.setAttribute('role','tooltip');document.body.append(tipEl);}
 clearTimeout(tipT);tipEl.textContent=s;tipEl.hidden=false;const r=t.getBoundingClientRect(),w=tipEl.offsetWidth,h=tipEl.offsetHeight;tipEl.style.left=Math.max(8,Math.min(innerWidth-w-8,r.left+r.width/2-w/2))+'px';tipEl.style.top=(r.top-h-8<8?r.bottom+8:r.top-h-8)+'px';if(ms)tipT=setTimeout(hideTip,ms);}
function hideTip(){clearTimeout(tipT);if(tipEl)tipEl.hidden=true;}
/* when edit mode turns on or off, the part you were looking at stays at the same height on screen */
let lastDraw={ed:null,vk:null};
const barBottom=()=>Math.max(0,...[$('.top'),$('#app .ebar')].filter(Boolean).map(e=>e.getBoundingClientRect().bottom));
function ankGet(app){if(scrollY<40)return null;const t0=barBottom(),H=innerHeight;
 const c=[...new Set($$('[data-ank],[data-b][data-i]',app).filter(e=>!e.closest('.sd')).map(e=>e.dataset.ank?e:(e.closest('[data-ank^="i:"]')||e)))].map(e=>({e,r:e.getBoundingClientRect()})).filter(o=>o.r.height>0);
 const isIt=e=>!e.dataset.ank||e.dataset.ank.startsWith('i:');let best=null;
 for(const pass of [1,2])if(!best)for(const o of c){if((pass===2||isIt(o.e))&&o.r.top>=t0-2&&o.r.top<H&&(!best||o.r.top<best.r.top))best=o;}
 if(!best)for(const o of c){if(o.r.top<t0&&o.r.bottom>t0)best=o;}
 if(!best)return null;const e=best.e;return {k:e.dataset.ank?['ank',e.dataset.ank]:['bi',e.dataset.b,e.dataset.i],off:best.r.top-t0};}
function ankSet(app,a){const q=a.k[0]==='ank'?`[data-ank="${CSS.escape(a.k[1])}"]`:`[data-b="${CSS.escape(a.k[1])}"][data-i="${CSS.escape(a.k[2])}"]`;
 const el=$$(q,app).find(e=>!e.closest('.sd'));if(!el)return;scrollBy(0,el.getBoundingClientRect().top-(barBottom()+a.off));}
function draw(){hidePop();hideTip();let h;
 if(S.err)h=vErr();
 else if(!S.ready.p&&!S.perf.size)h=`<section class="band load"><div>${giftArt()}<p>${S.slow?'No se pudo conectar todavía. Revisa tu conexión; la página seguirá intentando.':'Cargando perfiles…'}</p></div></section>`;
 else{const v=S.v.v;h=v==='perfil'?vPerfil():v==='grupos'?vGrupos():v==='grupo'?vGrupo():v==='ajustes'?vAjustes():vHome();
  if(S.slow)h=`<div class="band0"><p class="note">${ico('ti-wifi-off')} Puede que lo que ves no esté actualizado; no se ha podido confirmar con el servidor.</p></div>`+h;}
 const ae=document.activeElement,app=$('#app'),fid=ae&&ae.id&&app.contains(ae)?ae.id:null,sel=fid&&typeof ae.selectionStart==='number'?[ae.selectionStart,ae.selectionEnd]:null,ks={};
 $$('[data-ks]',app).forEach(e=>{ks[e.dataset.ks]=[e.scrollTop,e.scrollLeft];});
 const vk=[S.v.v,S.v.id,S.v.tab||''].join('|'),ak=lastDraw.vk===vk&&lastDraw.ed!==null&&lastDraw.ed!==!!S.edit?ankGet(app):null;lastDraw={ed:!!S.edit,vk};
 app.innerHTML=h;
 document.body.classList.toggle('editing',!!(S.edit&&S.d));
 {const rs=document.documentElement.style,tp=$('.top'),eb=$('.ebar',app);rs.setProperty('--navh',(tp?tp.offsetHeight:61)+'px');rs.setProperty('--ebh',(eb?eb.offsetHeight:0)+'px');}
 $$('[data-ks]',app).forEach(e=>{const k=ks[e.dataset.ks];if(k){e.scrollTop=k[0];e.scrollLeft=k[1];}});
 $$('.sld',app).forEach(wireSld);
 if(ak)ankSet(app,ak);
 if(fid){const el=document.getElementById(fid);if(el){el.focus({preventScroll:true});try{if(sel)el.setSelectionRange(sel[0],sel[1]);}catch(e){}}}
 if(S.edit&&S.hl)[].concat(S.hl).forEach(x=>{const el=app.querySelector(`[data-dnd="${CSS.escape(x)}"]`);if(el)el.classList.add('hl');});
 const tl=$('.ptl',app),ta=tl&&$('.ptab.on',tl);if(tl&&ta&&!ks.tabs){tl.scrollLeft=Math.max(0,ta.offsetLeft-tl.offsetLeft-24);}
 const v=S.v.v,mine=v==='perfil'&&S.v.id===S.me;
 $$('.nb').forEach(b=>{const k=b.dataset.v;b.classList.toggle('on',k===v||(k==='grupos'&&v==='grupo')||(k==='yo'&&mine)||(k==='home'&&v==='perfil'&&!mine));});
 $('#fab').hidden=!(v==='perfil'&&!S.edit&&S.v.tab&&S.v.tab!=='general'&&S.perf.has(S.v.id));
 {const fs=$('#fabSug');if(fs){fs.hidden=!(v==='perfil'&&S.perf.has(S.v.id)&&sugPuede(PF(S.v.id)));fs.classList.toggle('sgg',(S.v.tab||'general')==='general');}}syncBell();
 {const ne=$('#navEd'),pp=v==='perfil'&&S.perf.has(S.v.id)?PF(S.v.id):null,show=!!(pp&&!S.edit&&canEdit(pp));if(ne){ne.hidden=!show;if(show){const t=pp.id===S.me?'Editar mi perfil':'Editar el perfil de '+(pp.nombre||'');ne.title=t;ne.setAttribute('aria-label',t);}}}}
function vErr(){return `<section class="band load"><div>${giftArt()}<h2>${S.err==='revoked'?'No se pueden cargar los datos en este momento':'No se pudo abrir la página'}</h2><p class="mu">${S.err==='revoked'?'Inténtalo más tarde.':'Recarga la página. Si sigue igual, avísale a quien la administra.'}</p></div></section>`;}

/* ---------- home ---------- */
function fCard(p,b){const tc=topColors(p,5);
 return `<button class="fc" data-act="verPerfil" data-id="${esc(p.id)}">${avatar(p,'fa')}<span class="fn">${esc(p.nombre||'Sin nombre')}${p.id===S.me?' <small>(tú)</small>':''}</span><span class="pill ${b&&b.days<=30?'hot':''}">${ico('ti-cake')} ${b?esc(b.days===0?'¡Hoy!':b.days===1?'Mañana':`${b.days} días`):'Sin fecha'}</span>${b?`<span class="fdt">${esc(b.dia+' '+b.txt)}</span>`:''}${tc.length?`<span class="strip">${tc.map(c=>`<i style="background:${bgOf(c,true)}"></i>`).join('')}</span>`:''}</button>`;}
function gCard(g){const p=S.perf.get(g.festejado)||{nombre:'Perfil borrado',id:''},b=nextB(p.cumple),es=cartOf(g.id),n=f=>es.filter(f).length;
 return `<button class="gcd" data-act="verGrupo" data-id="${esc(g.id)}">${avatar(p,'av')}<span class="gt"><b>${esc(g.nombre||'Grupo')}</b><small>Para ${esc(p.nombre)} · ${esc(b?b.dia+' '+b.txt+', '+corta(b):'sin fecha')}</small></span><span class="gn"><span class="pill st-cart">${n(e=>e.estado!=='comprado'&&!e.revelado)} en carrito</span><span class="pill st-ok">${n(e=>e.estado==='comprado'&&!e.revelado)} comprados</span></span></button>`;}
function vHome(){
 const L=[...S.perf.values()].map(p=>({p,b:nextB(p.cumple)})).sort((x,y)=>(x.b?x.b.days:1e4)-(y.b?y.b.days:1e4)||byName(x.p,y.p));
 const mine=S.me&&S.perf.get(S.me);let h='';
 if(!L.length){h+=`<section class="hh" style="--pc:#3b1f4a;--pt:#ffffff"><div class="hhw"><div><p class="eb">Gustos, tallas y listas de deseos en un solo lugar</p><h1>Empieza con tu perfil</h1><p>Cuando tus amigos llenen el suyo, aquí vas a ver quién cumple años primero y qué le gustaría recibir.</p><div class="row">${S.write?`<button class="b w" data-act="nuevoPerfil">${ico('ti-user-plus')} Crear mi perfil</button>`:''}${S.owner?`<button class="b wo" data-act="nuevoManual">${ico('ti-users-plus')} Agregar a alguien</button>`:''}</div></div><div class="hhp">${giftArt()}</div></div></section>`;}
 else{const n=L.find(x=>x.b)||L[0],a=accentOf(n.p),t=inkOn(a),b=n.b;
  h+=`<section class="hh" style="--pc:${a};--pt:${t}"><div class="hhw"><div><p class="eb">${n.p.id===S.me?'Tu cumpleaños es el próximo':'Próximo cumpleaños'}</p><h1>${esc(n.p.nombre||'Sin nombre')}</h1><div class="cd">${b?(b.days===0?'<b>¡Hoy!</b>':`<b>${b.days}</b><span>${b.days===1?'día':'días'}<br>${esc(b.dia+' '+b.txt)}</span>`):'<span>Sin fecha de cumpleaños</span>'}</div><div class="row"><button class="b w" data-act="verPerfil" data-id="${esc(n.p.id)}">${n.p.id===S.me?'Ver mi perfil':'Ver sus gustos'} ${ico('ti-arrow-right')}</button></div></div><div class="hhp"><span class="cf"><i></i><i></i><i></i><i></i><i></i></span>${avatar(n.p,'big')}</div></div></section>`;}
 if(S.db&&!S.write)h+=`<div class="band0"><p class="note">${ico('ti-eye')} Tienes acceso de solo lectura. Para llenar tu perfil, pídele al dueño que te invite como Editor.</p></div>`;
 if(L.length&&!mine&&S.me&&S.write)h+=`<div class="band0"><div class="cta">${ico('ti-user-plus')}<div><b>Todavía no tienes perfil</b><p>Crea el tuyo para que tus amigos sepan qué regalarte.</p></div><button class="b p" data-act="nuevoPerfil">Crear mi perfil</button></div></div>`;
 if(L.length)h+=`<section class="band"><div class="hd"><h2>Amigos</h2>${S.owner&&S.write?`<button class="b sm" data-act="nuevoManual">${ico('ti-user-plus')} Agregar a alguien</button>`:''}</div><div class="fg">${L.map(({p,b})=>fCard(p,b)).join('')}</div></section>`;
 const gs=misGrupos();
 if(gs.length)h+=`<section class="band"><div class="hd"><h2>Tus grupos de regalo</h2><button class="b sm" data-act="go" data-v="grupos">Ver todos</button></div><div class="gl">${gs.slice(0,4).map(gCard).join('')}</div></section>`;
 return h;}

/* ---------- fichas ---------- */
function lvPill(b,x){if(!b||b.tipo!=='tier')return '';if(x.nivel==='nomegusta')return `<span class="tvl t-nomegusta">No me gusta</span>`;if(b.modo==='ranking'){const r=ranked(b.items||[]).get(x.id)||1;return `<span class="tvl t-${RKC(r)}">Lugar ${r}</span>`;}return `<span class="tvl t-${lvOf(x)}">${NIVN[lvOf(x)]}</span>`;}
function fichaBody(b,x){const no=b&&b.tipo==='tier'&&x.nivel==='nomegusta';let h=preciosHTML(x)+descPill(x)+tagsHTML(x);
 if(x.nota)h+=`<div class="fq"><span>${no?'¿Por qué no me gusta?':'¿Por qué me gusta?'}</span><p>${esc(x.nota)}</p></div>`;
 if(!no&&x.peros)h+=`<div class="fq"><span>¿Hay algo que no me convence?</span><p>${esc(x.peros)}</p></div>`;
 const ls=linksOf(x);if(ls.length)h+=`<div class="fq"><span>Para conocerlo mejor</span><div class="fl">${ls.map(l=>{const pl=plat(l.url);return `<a class="lk" href="${esc(url(l.url))}" target="_blank" rel="noopener">${ico(pl.i)} ${esc(l.nombre||pl.n)}</a>`;}).join('')}</div></div>`;
 h+=dondeHTML(dondeOf(x,b&&b.tipo));
 const vs=(x.vars||[]).filter(v=>v.nombre||v.img);
 if(vs.length)h+=`<div class="fq"><span>Versiones específicas</span><div class="vs">${vs.map(v=>`<div class="vr2"><span class="vim">${src(v.img)?imgTag(v.img,v.imgPos):ico('ti-photo')}</span><span><b>${esc(v.nombre)}</b>${v.detalle?`<small>${esc(v.detalle)}</small>`:''}${fmtPrecio(v)?`<small class="prv">${esc(fmtPrecio(v))}</small>`:''}${v.lugar||url(v.url)?`<small>${ico('ti-map-pin')} ${url(v.url)?`<a href="${esc(url(v.url))}" target="_blank" rel="noopener">${esc(v.lugar||host(v.url))}</a>`:esc(v.lugar)}</small>`:''}</span></div>`).join('')}</div></div>`;
 return h+sugDeHTML(x);}
function dondeHTML(dn){return dn.length?`<div class="fq"><span>Dónde comprarlo</span><ul class="dnl">${dn.map(d=>`<li>${ico(url(d.url)?'ti-external-link':'ti-map-pin')}<span>${url(d.url)?`<a href="${esc(url(d.url))}" target="_blank" rel="noopener">${esc(d.texto||host(d.url))}</a>`:esc(d.texto)}</span></li>`).join('')}</ul></div>`:'';}
const isRef=r=>typeof r==='string'&&r.startsWith('a:');
function slideRefs(x){const out=[];[x.imgH||x.img,...(x.fotos||[]).map(f=>f&&f.img)].forEach(r=>{if(isRef(r)&&!out.includes(r))out.push(r);});return out;}
function slidesHTML(x,full){const rs=slideRefs(x),n=rs.length;if(!n)return '';const im=(r,c,alt,sty)=>{const u=src(r);return `<img class="${c}" data-ref="${esc(r)}"${u?` src="${esc(u)}"`:''} alt="${alt}"${c==='slbg'?' aria-hidden="true"':''}${sty?` style="${sty}"`:''}>`;};
 const hc=isRef(x.imgH)&&!x.imgHFull;
 return `<div class="vimg sld${full?' full':''}" data-n="${n}" data-i="0"${n>1?` role="group" aria-roledescription="carrusel" aria-label="Imágenes de ${esc(x.nombre||'este elemento')}"`:''}><div class="sldt">${rs.map((r,i)=>`<div class="sl"${n>1?` aria-label="Imagen ${i+1} de ${n}"`:''}>${im(r,'slbg','')}${i===0&&hc?`<div class="slcr">${im(r,'slcv',esc(x.nombre||''),imgSty(x.imgHPos))}</div>`:im(r,'slfg',i?'':esc(x.nombre||''))}</div>`).join('')}</div>${n>1&&full?`<button type="button" class="slb p" data-sl="-1" aria-label="Imagen anterior">${ico('ti-chevron-left')}</button><button type="button" class="slb n" data-sl="1" aria-label="Imagen siguiente">${ico('ti-chevron-right')}</button>`:''}${n>1?'<div class="sldots" aria-hidden="true"></div>':''}</div>`;}
function slideGo(el,i){const n=+el.dataset.n;if(!n)return;i=((i%n)+n)%n;el.dataset.i=i;$('.sldt',el).style.transform=`translateX(${-i*100}%)`;$$('.sl',el).forEach((s,k)=>s.toggleAttribute('inert',k!==i));
 /* dots: one per image on a strip; the white dot slides over them, and with more than 5 the strip slides so the white one stays in the middle */
 const d=$('.sldots',el);if(!d)return;const m=Math.min(5,n),P=13,st=Math.max(0,Math.min(i-2,n-m));
 if(!$('.sdt',d))d.innerHTML=`<span class="sdw" style="width:${m*P-6}px"><span class="sdt">${'<i></i>'.repeat(n)}<b class="sdo"></b></span></span>`;
 $('.sdt',d).style.transform=`translateX(${-st*P}px)`;$('.sdo',d).style.transform=`translateX(${i*P}px)`;
 $$('.sdt i',d).forEach((e,j)=>{const k=j-st;e.className=k<0||k>=m?'out':(k===0&&st>0)||(k===m-1&&st+m<n)?'sm':'';});}
function wireSld(el){if(el._w)return;el._w=1;slideGo(el,0);if(+el.dataset.n<2)return;
 el.addEventListener('click',e=>{const b=e.target.closest('[data-sl]');if(!b)return;e.stopPropagation();e.preventDefault();slideGo(el,+el.dataset.i+ +b.dataset.sl);});
 let x0=null;el.addEventListener('touchstart',e=>{x0=e.touches[0].clientX;},{passive:true});el.addEventListener('touchend',e=>{if(x0==null)return;const dx=e.changedTouches[0].clientX-x0;x0=null;if(Math.abs(dx)>40)slideGo(el,+el.dataset.i+(dx<0?1:-1));});}
function wireSlides(w){const el=$('.sld',w);if(!el)return;wireSld(el);if(+el.dataset.n<2)return;
 w.addEventListener('keydown',e=>{if(e.target.closest('input,textarea,select'))return;if(e.key==='ArrowRight'){slideGo(el,+el.dataset.i+1);e.preventDefault();}if(e.key==='ArrowLeft'){slideGo(el,+el.dataset.i-1);e.preventDefault();}});}
function fichaFull(b,x,inModal){if(b&&b.id==='s')return sugFull(x,inModal);return `${slidesHTML(x,!!inModal)}<div class="fxh"><span class="fxn"><b>${esc(x.nombre||'Sin nombre')}</b>${x.de?`<small>${esc(x.de)}</small>`:''}</span>${lvPill(b,x)}</div>${fichaBody(b,x)||'<p class="mu" style="margin:6px 0 0;font-size:14px">Sin más detalles todavía.</p>'}`;}
function fichasHTML(b,items,ed){const bid=esc(b.id),gal=b.tipo==='galeria'&&!sqOf(b);
 const card=x=>`<article class="fx" ${ed?`draggable="true" data-dnd="${bid}|${esc(x.id)}" data-act="item" data-b="${bid}" data-i="${esc(x.id)}" role="button" tabindex="0"`:`data-act="ver" data-b="${bid}" data-i="${esc(x.id)}"`}><div class="fxi${gal?' g':''}">${src(x.img)?imgTag(x.img,x.imgPos):(gal?ico('ti-photo'):`<b>${ini(x.nombre)}</b>`)}${ed?'':stBadge(S.v.id,(S.v.tab||'general')+':'+x.id,x)}</div><div><div class="fxh"><span class="fxn"><b>${esc(x.nombre||'Sin nombre')}</b>${x.de?`<small>${esc(x.de)}</small>`:''}</span></div>${fichaBody(b,x)}</div></article>`;
 const add=ed?`<button class="addt fxadd" data-act="item" data-b="${bid}">${ico('ti-plus')}<span>Agregar</span></button>`:'';
 if(gal)return `<div class="fxg" data-drop="${bid}|g">${items.map(card).join('')}${add}</div>`;
 const grp=(label,cls,zone,l)=>(l.length||ed)?`<div class="fxl"><span class="fxb ${cls}">${label}</span></div><div class="fxg" data-drop="${bid}|${zone}">${l.map(card).join('')||(ed?'<span class="dz">Arrastra aquí</span>':'')}</div>`:'';
 let h='';
 if(b.modo==='ranking'){const m=ranked(items),mx=Math.max(0,...m.values());for(let r=1;r<=mx;r++)h+=grp('Lugar '+r,'t-'+RKC(r),'r'+r,items.filter(i=>i.nivel!=='nomegusta'&&m.get(i.id)===r));if(ed)h+=grp(mx?'Lugar nuevo':'Lugar 1','t-'+RKC(mx+1),'r'+(mx+1),[]);h+=grp('No me gusta','t-nomegusta','nomegusta',items.filter(i=>i.nivel==='nomegusta'));}
 else h=NIV.map(([lv,n])=>grp(n,'t-'+lv,lv,items.filter(i=>lvOf(i)===lv))).join('');
 return h+(ed?`<div class="fxg">${add}</div>`:'');}
let pop=null,popT=0,popFor=null;
let popSl=0;
function hidePop(){clearTimeout(popT);clearInterval(popSl);if(pop){pop.remove();pop=null;}popFor=null;}
function showPop(t){const b=getB(t.dataset.b),x=b&&(b.items||[]).find(i=>i.id===t.dataset.i);if(!x||!document.body.contains(t))return;hidePop();popFor=t;
 pop=document.createElement('div');pop.className='pop';pop.setAttribute('role','tooltip');pop.innerHTML=fichaFull(b,x);document.body.append(pop);celebrar(pop);{const sd=$('.sld',pop);if(sd){slideGo(sd,0);if(+sd.dataset.n>1)popSl=setInterval(()=>{if(!sd.isConnected){clearInterval(popSl);return;}slideGo(sd,+sd.dataset.i+1);},2800);}}
 const r=t.getBoundingClientRect(),w=pop.offsetWidth,h=pop.offsetHeight;let l=r.right+12;if(l+w>innerWidth-8)l=r.left-w-12;if(l<8)l=Math.max(8,Math.min(innerWidth-w-8,r.left));
 pop.style.left=l+'px';pop.style.top=Math.max(8,Math.min(r.top,innerHeight-h-8))+'px';
 pop.addEventListener('mouseenter',()=>clearTimeout(popT));pop.addEventListener('mouseleave',()=>{popT=setTimeout(hidePop,200);});}

/* ---------- inline editing pieces ---------- */
const bid2id=s=>String(s).replace(/[^a-z0-9]/gi,'-');
const tutBtn=(bind,r,i)=>{const t=tutOf(r);return `<button type="button" class="ib tutb${t?' on':''}" data-act="tutEd" data-b="${bind}" data-i="${i}" data-tip="${t?'Editar tutorial: '+esc(t.titulo||''):'Crear un tutorial para este link'}" aria-label="${t?'Editar tutorial':'Crear tutorial'}">${ico(t?'ti-question-mark':'ti-help')}</button>`;};
function inlineRows(bind,rows,cols,add,btn='b',tut=false){return `<div class="irs">${rows.map((r,i)=>`<div class="ir${tut?' t4':''}">${cols.map(c=>{const id=`ir-${bid2id(bind)}-${i}-${c.k}`,b=`row:${bind}:${i}:${c.k}`;return c.opts?`<select id="${id}" data-b="${b}" aria-label="${esc(c.ph||'Categoría')}">${c.opts.map(([v,n])=>`<option value="${v}" ${r[c.k]===v?'selected':''}>${n}</option>`).join('')}</select>`:`<input id="${id}" data-b="${b}" value="${esc(r[c.k])}" placeholder="${esc(c.ph)}" aria-label="${esc(c.ph)}" type="${c.type||'text'}"${c.list?` list="${c.list}"`:''}>`;}).join('')}${tut?tutBtn(bind,r,i):''}<button class="ib" data-act="rowDel" data-b="${bind}" data-i="${i}" aria-label="Quitar fila">${ico('ti-x')}</button></div>`).join('')}<button class="${btn} sm" data-act="rowAdd" data-b="${bind}">${ico('ti-plus')} ${add}</button></div>`;}
/* background colors: the usual ones, then this profile's own custom colors ("Mis colores"), then "Otro color" */
const misColOf=p=>(p&&Array.isArray(p.misColores)?p.misColores:[]).map(h=>String(h).toLowerCase()).filter(h=>hexOk(h)&&!SWC.includes(h));
function colorRow(bind,cur,def){const c=hexOk(cur)?cur.toLowerCase():'',mc=misColOf(PF(S.v.id));
 const sw=h=>`<button type="button" class="csw${c===h?' on':''}" data-act="setColor" data-b="${bind}" data-c="${h}" style="background:${h||def};color:${inkOn(h||def)}" aria-label="${h?'Color '+h:'Automático: tu color favorito'}" title="${h?h:'Automático (tu color favorito)'}">${h?'':ico('ti-star')}</button>`;
 return `<div class="crow">${SWC.map(sw).join('')}${mc.length?`<span class="cmis" role="group" aria-label="Mis colores">${mc.map(sw).join('')}</span>`:''}${c&&!SWC.includes(c)&&!mc.includes(c)?sw(c):''}<button type="button" class="csw cus" data-act="colOtro" data-b="${bind}" data-c="${esc(c||def)}" aria-label="Elegir otro color" title="Otro color">${ico('ti-plus')}</button></div>`;}
function colOtroModal(bind,start){const ok=h=>hexOk(h)?h.toLowerCase():'';let cur=ok(start)||'#7f77dd';
 modal({t:'Otro color',ok:'Usar este color',body:`<div class="cpw"><label class="cpk" title="Elegir el tono"><input type="color" id="cpIn" value="${cur}" aria-label="Elegir el tono"><span>${ico('ti-color-picker')} Elegir tono</span></label><div class="cpv" id="cpV"><b>Así se verá</b><small>el fondo con este color</small></div></div>
${fText('cpHex','Código del color',cur,'#7f77dd','text','También puedes escribirlo, por ejemplo #2e7d32.')}
<div class="f"><span>Mis colores</span><small class="hint">Los colores que uses se guardan en este perfil y aparecen junto a los demás en todas sus secciones. No se comparten con otros perfiles.</small><div id="cpMis" class="cpm"></div></div>`,
  mount:w=>{const inp=$('#cpIn',w),hx=$('#cpHex',w),pv=$('#cpV',w),mis=$('#cpMis',w);hx.maxLength=7;hx.autocapitalize='off';hx.spellcheck=false;
   const show=h=>{cur=h;pv.style.background=h;pv.style.color=inkOn(h);};
   const dm=()=>{const l=misColOf(PF(S.v.id));mis.innerHTML=l.length?l.map(h=>`<span class="cpi"><button type="button" class="csw" data-cp="${h}" style="background:${h}" aria-label="Usar ${h}" title="${h}"></button><button type="button" class="ib sm" data-cx="${h}" aria-label="Quitar ${h} de mis colores">${ico('ti-x')}</button></span>`).join(''):'<p class="mu" style="margin:0">Todavía no hay. Se agregan cuando usas un color de aquí.</p>';};
   inp.addEventListener('input',()=>{hx.value=inp.value;show(inp.value);});
   hx.addEventListener('input',()=>{let v=hx.value.trim();if(v&&v[0]!=='#')v='#'+v;if(/^#[0-9a-f]{6}$/i.test(v)){inp.value=v.toLowerCase();show(v.toLowerCase());}});
   mis.addEventListener('click',e=>{const a=e.target.closest('[data-cp]'),x=e.target.closest('[data-cx]');if(a){inp.value=a.dataset.cp;hx.value=a.dataset.cp;show(a.dataset.cp);}
    if(x){const p=clone(PF(S.v.id));if(!p)return;p.misColores=misColOf(p).filter(h=>h!==x.dataset.cx);putPerfil(p);dm();}});
   show(cur);dm();},
  onOk:w=>{let v=$('#cpHex',w).value.trim();if(v&&v[0]!=='#')v='#'+v;v=ok(v)||ok($('#cpIn',w).value);if(!v){err(w,'Escribe un color como #2e7d32.');return false;}
   if(!SWC.includes(v)){const p=clone(PF(S.v.id));if(p){p.misColores=[v,...misColOf(p).filter(h=>h!==v)].slice(0,12);putPerfil(p);}}
   applyBind(bind,v,false);}});}
function bindTarget(bind){const [sc,f]=bind.split(':');
 if(sc==='per'){const p=clone(PF(S.v.id));if(!p)return null;return {arr:()=>Array.isArray(p[f])?p[f]:(p[f]=[]),save:q=>q?putPerfilQ(p):putPerfil(p)};}
 if(sc==='sec'){const pid=S.v.id,sec=clone(curSec());if(!sec)return null;if(f==='links'){sec.links=heroLinks(sec);sec.bloques=(sec.bloques||[]).filter(b=>b.tipo!=='links');}return {arr:()=>Array.isArray(sec[f])?sec[f]:(sec[f]=[]),save:q=>q?putSecQ(pid,sec):putSec(pid,sec)};}
 return null;}
function applyBind(b,v,quiet){const pr=b.split(':'),sc=pr[0];
 if(sc==='row'){const T=bindTarget(pr[1]+':'+pr[2]);if(!T)return;const a=T.arr(),i=+pr[3];a[i]=a[i]||{};a[i][pr[4]]=v;T.save(quiet);return;}
 if(sc==='per'){const p=clone(PF(S.v.id));if(!p)return;const f=pr[1];
  if(f==='dia'||f==='mes'){const d=($('#gpDia')||{}).value||'',m=($('#gpMes')||{}).value||'';if(d&&m){if(new Date(2024,+m-1,+d).getMonth()!==+m-1){toast('Esa fecha no existe.');return;}p.cumple=`${m}-${d}`;}else if(!d&&!m)p.cumple='';else return;putPerfil(p);return;}
  if(f==='dat'){const k=pr[2];if(!['ig','chino','chinoEl','mbti','mbtiV','sangre','medico','zodOff'].includes(k))return;const d={...(p.dat||{})};const x=k==='zodOff'?!!v:String(v).slice(0,k==='medico'?600:80);if(x===''||x===false)delete d[k];else d[k]=x;p.dat=d;quiet?putPerfilQ(p):putPerfil(p);return;}
  if(f==='red'){const i=+pr[2],k=pr[3],a=redesOf(p).map(r=>({...r}));if(!(i>=0&&i<a.length)||!['red','v'].includes(k))return;if(k==='red'&&!REDES[v])return;a[i][k]=String(v).slice(0,200);p.redes=a;if(p.dat&&p.dat.ig){p.dat={...p.dat};delete p.dat.ig;}quiet?putPerfilQ(p):putPerfil(p);return;}
  if(f==='apo'){const i=+pr[2],a=Array.isArray(p.apodos)?[...p.apodos]:[];if(!(i>=0&&i<a.length))return;a[i]=String(v).slice(0,40);p.apodos=a;quiet?putPerfilQ(p):putPerfil(p);return;}
  if(f==='nombre'){if(!v.trim())return;p.nombre=v;}else if(f==='notas')p.notas=v;else if(f==='fondo')p.fondo=hexOk(v)?v.toLowerCase():'';else return;
  quiet?putPerfilQ(p):putPerfil(p);return;}
 if(sc==='sec'){const pid=S.v.id,sec=clone(curSec());if(!sec)return;const f=pr[1];
  if(f==='titulo'){if(!v.trim())return;sec.titulo=v;}else if(f==='desc')sec.desc=v;else if(f==='icono')sec.icono=/^ti-[a-z0-9-]+$/.test(v)?v:'ti-star';else if(f==='color')sec.color=hexOk(v)?v.toLowerCase():'';else return;
  quiet?putSecQ(pid,sec):putSec(pid,sec);return;}
 if(sc==='blk'){const pid=S.v.id,sec=clone(curSec());if(!sec)return;const bk=(sec.bloques||[]).find(x=>x.id===pr[1]);if(!bk)return;if(pr[2]==='titulo')bk.titulo=v;else if(pr[2]==='texto')bk.texto=v;else return;quiet?putSecQ(pid,sec):putSec(pid,sec);}}
function addTag(bind,v){v=v.trim().slice(0,40);if(!v)return;const [sc,f]=bind.split(':');if(sc!=='sec')return;const pid=S.v.id,sec=clone(curSec());if(!sec)return;const l=Array.isArray(sec[f])?sec[f]:[];if(l.some(t=>norm(t)===norm(v))){toast('Esa etiqueta ya está.');return;}if(l.length>=12){toast('Máximo 12 etiquetas.');return;}sec[f]=[...l,v];putSec(pid,sec);}

/* ---------- profile ---------- */
function vPerfil(){
 const p=PF(S.v.id);
 if(!p)return `<section class="band">${empty('Este perfil ya no existe.')}<button class="b" data-act="go" data-v="home">Volver al inicio</button></section>`;
 const can=canEdit(p),mine=p.id===S.me,ed=S.edit&&can&&drafting(p.id),secs=secList(p.id),sm=SM(p.id);
 let tab=S.v.tab||'general',sec=tab==='general'?null:(sm&&sm.get(tab))||null;
 if(tab!=='general'&&!sec&&(S.sr[p.id]||ed))tab='general';
 const isG=tab==='general',fav=accentOf(p);let bg=fav,img=null,pos=null;
 if(isG){bg=hexOk(p.fondo)?p.fondo:fav;if(src(p.portada)){img=p.portada;pos=p.portadaPos;}}
 else if(sec){bg=hexOk(sec.color)?sec.color:fav;if(src(sec.portada)){img=sec.portada;pos=sec.portadaPos;}}
 const ink=img?'#ffffff':inkOn(bg),inv=img?'#1c1921':bg,dk=ink==='#ffffff';
 const tabs=`<nav class="ptabs" aria-label="Secciones"><div class="ptl" data-ks="tabs"><button class="ptab${isG?' on':''}" data-act="tab" data-t="general"${isG?' aria-current="page"':''}>${avatar(p,'pav')} ${esc(p.nombre||'Perfil')}</button>${secs.map(s=>`<button class="ptab${tab===s.id?' on':''}" data-act="tab" data-t="${esc(s.id)}"${tab===s.id?' aria-current="page"':''}>${ico(s.icono||'ti-star')} ${esc(s.titulo||'Sin título')}</button>`).join('')}${ed?`<button class="ptab add" data-act="nuevaSec">${ico('ti-plus')} Nueva sección</button>`:''}</div><div class="pta">${!mine&&S.write&&S.me&&!ed?`<button class="ptab" data-act="planear" data-id="${esc(p.id)}">${ico('ti-shopping-cart')} Planear regalo</button>`:''}</div></nav>`;
 const body=isG?(ed?heroGenEd(p,mine):heroGen(p)):sec?(ed?heroSecEd(p,sec):heroSec(sec)):`<p>Cargando…</p>`;
 let h='';
 if(ed){const c=dChanged();h+=`<div class="ebar" role="region" aria-label="Modo edición"><div class="ebw"><p class="ebt">${ico('ti-pencil')} <b>Estás en modo edición</b> <span class="ebm${mine?' ebx':''}">${mine?'Tus cambios se guardan cuando tocas "Guardar cambios".':`Estás editando el perfil de ${esc(p.nombre||'otra persona')}.`}</span> <span id="ebSt" class="ebs${c?' on':''}" role="status">${S.saving?'Guardando…':c?'Hay cambios sin guardar.':'Sin cambios todavía.'}</span></p><div class="ebb"><button class="b neg" data-act="cancelEdit"${S.saving?' disabled':''}>${ico('ti-x')} Cancelar</button><button class="b okg" data-act="saveEdit"${S.saving?' disabled':''}>${ico(S.saving?'ti-loader-2':'ti-device-floppy')} ${S.saving?'Guardando…':'Guardar cambios'}</button></div></div></div>`;}
 else if(can&&S.pend.has(p.id))h+=`<div class="ebar" role="region" aria-label="Cambios sin guardar"><div class="ebw"><p class="ebt">${ico('ti-alert-circle')} <b>Tienes cambios sin guardar</b> <span class="ebm ebx">Son de la última vez que editaste este perfil.</span></p><div class="ebb"><button class="b neg" data-act="dropPend">Descartar</button><button class="b" data-act="resume">${ico('ti-pencil')} Continuar editando</button></div></div></div>`;
 h+=`<section class="hero ${dk?'dk':'lt'}${img?' img':''}${ed?' ed':''}" style="--hb:${bg};--ht:${ink};--hi:${inv}">${img?`<div class="hbg">${imgTag(img,pos,'',false)}</div><div class="hsc"></div>`:''}<div class="hw">${tabs}<div class="hbody">${body}</div></div></section>`;
 h+=isG?vGeneral(p,ed):vSeccion(p,sec,ed);
 return h;}
const tutOf=x=>x&&x.tut&&Array.isArray(x.tut.pasos)&&x.tut.pasos.length?x.tut:null;
function hLinks(list,sk){const l=list.map((x,i)=>[x,i]).filter(([x])=>url(x.url));return l.length?`<div class="hlinks">${l.map(([x,i])=>{const pl=plat(x.url),t=tutOf(x),a=`<a class="hbtn" href="${esc(url(x.url))}" target="_blank" rel="noopener">${ico(pl.i)} ${esc(x.nombre||pl.n)}</a>`;return t?`<span class="hlw">${a}<button type="button" class="tq" data-act="tut" data-s="${sk}" data-i="${i}" data-tip="${esc(t.titulo||'Tutorial')}" aria-label="Tutorial: ${esc(t.titulo||'cómo usar esta página')}">?</button></span>`:a;}).join('')}</div>`:'';}
/* basic facts shown in the profile header */
const CHINO=['Rata','Buey','Tigre','Conejo','Dragón','Serpiente','Caballo','Cabra','Mono','Gallo','Perro','Cerdo'];
const MBTI={INTJ:'Arquitecto',INTP:'Lógico',ENTJ:'Comandante',ENTP:'Innovador',INFJ:'Abogado',INFP:'Mediador',ENFJ:'Protagonista',ENFP:'Activista',ISTJ:'Logista',ISFJ:'Defensor',ESTJ:'Ejecutivo',ESFJ:'Cónsul',ISTP:'Virtuoso',ISFP:'Aventurero',ESTP:'Emprendedor',ESFP:'Animador'};
const SANGRE=['A+','A−','B+','B−','AB+','AB−','O+','O−'];
const CHINO_EL=['Madera','Fuego','Tierra','Metal','Agua'];
const REDES={instagram:['Instagram','ti-brand-instagram',u=>`https://www.instagram.com/${u}/`],tiktok:['TikTok','ti-brand-tiktok',u=>`https://www.tiktok.com/@${u}`],x:['X (Twitter)','ti-brand-x',u=>`https://x.com/${u}`],facebook:['Facebook','ti-brand-facebook',u=>`https://www.facebook.com/${u}`],youtube:['YouTube','ti-brand-youtube',u=>`https://www.youtube.com/@${u}`],twitch:['Twitch','ti-brand-twitch',u=>`https://www.twitch.tv/${u}`],threads:['Threads','ti-brand-threads',u=>`https://www.threads.net/@${u}`],pinterest:['Pinterest','ti-brand-pinterest',u=>`https://www.pinterest.com/${u}/`],spotify:['Spotify','ti-brand-spotify',null],steam:['Steam','ti-brand-steam',null],discord:['Discord','ti-brand-discord',null],otra:['Otra','ti-link',null]};
/* a profile's social networks (the old single Instagram field counts as the first one) */
function redesOf(p){if(Array.isArray(p.redes))return p.redes.filter(r=>r&&REDES[r.red]);const ig=p.dat&&p.dat.ig;return ig?[{red:'instagram',v:ig}]:[];}
function redLink(r){const R=REDES[r.red]||REDES.otra,v=String(r.v||'').trim();if(!v)return null;
 if(/^https:\/\//i.test(v)){const u=url(v);if(!u)return null;let t=R[0];try{const q=new URL(u),seg=q.pathname.split('/').filter(Boolean)[0]||'';t=r.red==='otra'?q.hostname.replace(/^www\./,''):(R[2]&&/^@?[A-Za-z0-9._-]{1,40}$/.test(seg)?'@'+seg.replace(/^@/,''):R[0]);}catch(e){}return {i:R[1],n:R[0],href:u,t};}
 const m=/instagram\.com\/([^/?#]+)/i.exec(v),us=(m?m[1]:v).replace(/^@+/,'');
 if(R[2]&&/^[A-Za-z0-9._-]{1,40}$/.test(us))return {i:R[1],n:R[0],href:R[2](encodeURIComponent(us)),t:'@'+us};
 return {i:R[1],n:R[0],href:null,t:v.slice(0,60)};}
function redesHTML(p){const L=redesOf(p).map(redLink).filter(Boolean);if(!L.length)return '';
 const a=l=>l.href?`<a href="${esc(l.href)}" target="_blank" rel="noopener noreferrer" aria-label="${esc(l.n)}: ${esc(l.t)}">${l.t}</a>`:`<span>${esc(l.t)}</span>`;
 if(L.length===1){const l=L[0];return `<div class="hdi">${ico(l.i)}<div><dt>${esc(l.n)}</dt><dd>${l.href?`<a href="${esc(l.href)}" target="_blank" rel="noopener noreferrer">${esc(l.t)}</a>`:esc(l.t)}</dd></div></div>`;}
 return `<div class="hdi w">${ico('ti-at')}<div><dt>Redes sociales</dt><dd class="hrd">${L.map(l=>l.href?`<a class="hrl" href="${esc(l.href)}" target="_blank" rel="noopener noreferrer" title="${esc(l.n)}" aria-label="${esc(l.n)}: ${esc(l.t)}">${ico(l.i)} ${esc(l.t)}</a>`:`<span class="hrl" title="${esc(l.n)}">${ico(l.i)} ${esc(l.t)}</span>`).join('')}</dd></div></div>`;}
function zodOf(c){const m=/^(\d{2})-(\d{2})$/.exec(c||'');if(!m)return null;const v=+m[1]*100+ +m[2];
 for(const [lim,k,n] of [[120,'ti-zodiac-capricorn','Capricornio'],[219,'ti-zodiac-aquarius','Acuario'],[321,'ti-zodiac-pisces','Piscis'],[420,'ti-zodiac-aries','Aries'],[521,'ti-zodiac-taurus','Tauro'],[621,'ti-zodiac-gemini','Géminis'],[723,'ti-zodiac-cancer','Cáncer'],[823,'ti-zodiac-leo','Leo'],[923,'ti-zodiac-virgo','Virgo'],[1023,'ti-zodiac-libra','Libra'],[1122,'ti-zodiac-scorpio','Escorpio'],[1222,'ti-zodiac-sagittarius','Sagitario'],[1300,'ti-zodiac-capricorn','Capricornio']])if(v<lim)return {k,n};return null;}
function igUser(v){v=String(v||'').trim();const m=/instagram\.com\/([^/?#]+)/i.exec(v);if(m)v=m[1];v=v.replace(/^@+/,'');return /^[A-Za-z0-9._]{1,30}$/.test(v)?v:'';}
const apodosOf=p=>(Array.isArray(p.apodos)?p.apodos:[]).map(x=>String(x||'').trim()).filter(Boolean);
function datItems(p){const d=p.dat||{},o=[],z=!d.zodOff&&zodOf(p.cumple);
 if(z)o.push([z.k,'Signo zodiacal',z.n]);
 if(CHINO.includes(d.chino))o.push(['ti-yin-yang','Signo chino',d.chino+(CHINO_EL.includes(d.chinoEl)?' de '+d.chinoEl:'')]);
 if(MBTI[d.mbti])o.push(['ti-puzzle','Personalidad',d.mbti+(d.mbtiV==='A'||d.mbtiV==='T'?'-'+d.mbtiV:'')+' · '+MBTI[d.mbti]]);
 if(SANGRE.includes(d.sangre))o.push(['ti-droplet','Tipo de sangre',d.sangre]);
 if(String(d.medico||'').trim())o.push(['ti-first-aid-kit','Condiciones médicas',String(d.medico).trim(),null,1]);
 (Array.isArray(p.datos)?p.datos:[]).forEach(r=>{const e=String(r&&r.etq||'').trim(),v=String(r&&r.val||'').trim();if(e&&v)o.push(['ti-point',e,v]);});
 return o;}
function datHTML(p){const o=datItems(p),rd=redesHTML(p);if(!o.length&&!rd)return '';
 return `<dl class="hdat">${rd}${o.map(([i,l,v,href,w])=>`<div class="hdi${w?' w':''}">${ico(i)}<div><dt>${esc(l)}</dt><dd>${href?`<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(v)}</a>`:esc(v)}</dd></div></div>`).join('')}</dl>`;}
function heroGen(p){const b=nextB(p.cumple),ap=apodosOf(p);
 return `<div class="hgx"><div class="hgen">${avatar(p,'pa')}<div class="hgt"><h1>${esc(p.nombre||'Sin nombre')}</h1>${ap.length?`<p class="hapo">También: ${ap.map(esc).join(' · ')}</p>`:''}<p class="hmeta">${b?`${ico('ti-cake')} ${esc(b.txt)} · ${b.days===0?'¡hoy es su cumpleaños!':corta(b)}`:'Sin fecha de cumpleaños'}</p>${hLinks(p.wishlists||[],'per')}</div></div>${datHTML(p)}</div>`;}
const hbox=(cls,inner)=>`<div class="hbox${cls?' '+cls:''}">${inner}</div>`;
function datEd(p){const d=p.dat||{},z=zodOf(p.cumple),sel=(id,b,list,cur,first)=>`<select id="${id}" data-b="${b}">${[['',first],...list].map(([v,n])=>`<option value="${esc(v)}"${v===(cur||'')?' selected':''}>${esc(n)}</option>`).join('')}</select>`;
 return hbox('hb-dat',`<div class="hf"><span>Datos</span><small>Todos son opcionales. Los que dejes vacíos no se muestran.</small><div class="hdg">
<div class="hf2 w"><span>Redes sociales</span><small class="hint">Escribe tu usuario (por ejemplo @diego) o pega el link de tu perfil.</small><div class="rdl">${redesOf(p).map((r,i)=>`<div class="rdr">${sel('gpRed'+i,'per:red:'+i+':red',Object.entries(REDES).map(([k,v])=>[k,v[0]]),r.red,'Red')}<input id="gpRedV${i}" data-b="per:red:${i}:v" value="${esc(r.v||'')}" placeholder="${REDES[r.red]&&REDES[r.red][2]?'@usuario':'Link (https://…)'}" maxlength="200" autocapitalize="off" spellcheck="false" aria-label="Usuario o link de ${esc((REDES[r.red]||REDES.otra)[0])}"><button type="button" class="ib" data-act="redDel" data-i="${i}" aria-label="Quitar esta red">${ico('ti-x')}</button></div>`).join('')}</div>${redesOf(p).length<12?`<button type="button" class="hbtn sm" data-act="redAdd">${ico('ti-plus')} Agregar red</button>`:''}</div>
<div class="hf2"><span>Signo zodiacal</span><p class="hzv">${z?`${ico(z.k)} ${z.n} <small>(con tu cumpleaños)</small>`:'Se calcula solo cuando pones tu cumpleaños.'}</p>${z?`<label class="chk sm"><input type="checkbox" id="gpZod" data-b="per:dat:zodOff"${d.zodOff?' checked':''}> No mostrarlo</label>`:''}</div>
<div class="hf2"><span>Signo chino y su elemento</span><div class="two">${sel('gpChino','per:dat:chino',CHINO.map(n=>[n,n]),d.chino,'Signo')}${sel('gpChinoEl','per:dat:chinoEl',CHINO_EL.map(n=>[n,n]),d.chinoEl,'Elemento')}</div></div>
<div class="hf2"><span>Personalidad (16 tipos)</span><div class="two">${sel('gpMbti','per:dat:mbti',Object.entries(MBTI).map(([k,n])=>[k,k+' · '+n]),d.mbti,'Sin elegir')}${sel('gpMbtiV','per:dat:mbtiV',[['A','-A (asertivo)'],['T','-T (cauteloso)']],d.mbtiV,'Sin -A/-T')}</div></div>
<label class="hf2"><span>Tipo de sangre</span>${sel('gpSangre','per:dat:sangre',SANGRE.map(n=>[n,n]),d.sangre,'Sin elegir')}</label>
<label class="hf2 w"><span>Condiciones médicas relevantes</span><textarea id="gpMed" data-b="per:dat:medico" rows="2" maxlength="600" placeholder="Ej. asma, uso lentes de contacto…">${esc(d.medico||'')}</textarea></label>
<div class="hf2 w"><span>Otros datos</span>${inlineRows('per:datos',Array.isArray(p.datos)?p.datos:[],[{k:'etq',ph:'Ej. Pronombres'},{k:'val',ph:'Ej. él'}],'Agregar dato','hbtn')}</div>
</div></div>`);}
function heroGenEd(p,mine){const [mm,dd]=(p.cumple||'-').split('-'),hasF=!!src(p.foto);
 return `<div class="hed g">
<div class="hcol hc1">${hbox('hph',`<span class="hlb">Foto</span>${avatar(p,'pa')}<div class="hrow">${S.assets?`<label class="hbtn sm">${ico('ti-upload')} ${hasF?'Cambiar':'Subir'} foto<input type="file" accept="image/*" hidden data-up="foto"></label>`:''}${hasF?`<button class="hbtn sm" data-act="crop" data-w="foto">${ico('ti-crop')} Ajustar</button><button class="hbtn sm neg" data-act="imgDel" data-w="foto">${ico('ti-trash')} Quitar</button>`:''}</div>`)}
${hbox('hb-cum',`<div class="hf"><span>Cumpleaños</span><small>Día y mes. El año no se pide.</small><div class="two"><select id="gpDia" data-b="per:dia" aria-label="Día">${[['','Día'],...Array.from({length:31},(_,i)=>[String(i+1).padStart(2,'0'),String(i+1)])].map(([k,n])=>`<option value="${k}" ${k===(dd||'')?'selected':''}>${n}</option>`).join('')}</select><select id="gpMes" data-b="per:mes" aria-label="Mes">${[['','Mes'],...MES.map((m,i)=>[String(i+1).padStart(2,'0'),m[0].toUpperCase()+m.slice(1)])].map(([k,n])=>`<option value="${k}" ${k===(mm||'')?'selected':''}>${n}</option>`).join('')}</select></div></div>`)}</div>
<div class="hcol hc2">${hbox('hb-apo',`<div class="hf"><span>Apodos</span><small>El de la estrella es el principal: se ve en Inicio y en los grupos. Toca la estrella de otro para hacerlo el principal.</small><div class="apr"><span class="apst on" title="Apodo principal">${ico('ti-star')}</span><input id="gpNom" class="htin" data-b="per:nombre" value="${esc(p.nombre||'')}" placeholder="Tu nombre o apodo" maxlength="40" aria-label="Apodo principal"></div>${apodosOf(p).length?`<div class="apc" role="list" aria-label="Otros apodos">${apodosOf(p).map((v,i)=>`<span class="apchip" role="listitem"><button type="button" class="apcs" data-act="apoMain" data-i="${i}" title="Hacer principal" aria-label="Hacer principal a ${esc(v)}">${ico('ti-star')}</button><span class="apct">${esc(v)}</span><button type="button" class="apcx" data-act="apoDel" data-i="${i}" aria-label="Quitar ${esc(v)}">${ico('ti-x')}</button></span>`).join('')}</div>`:''}${apodosOf(p).length<10?`<div class="apadd"><input id="gpApoNew" placeholder="Otro apodo" maxlength="40" aria-label="Escribe otro apodo y presiona Enter"><button type="button" class="hbtn sm" data-act="apoAdd">${ico('ti-plus')} Agregar</button></div>`:''}</div>`)}
${hbox('hb-wl',`<div class="hf"><span>Listas de deseos en tiendas</span><small>Listas que no son de un tema en particular, como tu wishlist de Amazon o de Steam. Con ${ico('ti-help')} puedes explicar paso a paso cómo comprarte algo ahí.</small>${inlineRows('per:wishlists',p.wishlists||[],[{k:'nombre',ph:'Ej. Amazon'},{k:'url',ph:'https://…',type:'url'}],'Agregar lista','hbtn',true)}</div>`)}</div>
${datEd(p)}
${hbox('hb-fondo',`<div class="hf"><span>Fondo</span><small>Una imagen o, si no hay imagen, un color. El de la estrella es tu color favorito.</small>${fondoEd(p,p,'pfondo','per:fondo',p.fondo)}</div>`)}
${S.owner||mine?`<div class="hacts">${S.owner&&!mine?`<button class="hbtn sm" data-act="vincular">${ico('ti-link')} Vincular a una cuenta</button>`:''}<button class="hbtn sm neg" data-act="borrarPerfil">${ico('ti-trash')} Borrar perfil</button></div>`:''}</div>`;}
function heroSec(sec){const t=sec.etiquetas||[];
 return `<div class="hsec"><h1>${ico(sec.icono||'ti-star')}${esc(sec.titulo||'Sin título')}</h1>${t.length?`<div class="htags">${t.map(x=>`<span class="htag">${esc(x)}</span>`).join('')}</div>`:''}${sec.desc?`<p class="hdesc">${esc(sec.desc)}</p>`:''}${hLinks(heroLinks(sec),'sec')}</div>`;}
function icoMenu(cur){return `<div class="icom" role="listbox" aria-label="Elige un ícono">${ICONS.map(([k,n])=>`<button type="button" class="icoo${k===cur?' on':''}" role="option" aria-selected="${k===cur}" data-act="icoSet" data-v="${k}" title="${esc(n)}" aria-label="${esc(n)}">${ico(k)}</button>`).join('')}</div>`;}
function tagPills(bind,list){const id='tg-'+bid2id(bind),open=S.tagIn===bind;
 return `<div class="tgl">${list.map((t,i)=>`<span class="tg">${esc(t)}<button type="button" class="x" data-act="tagDel" data-b="${bind}" data-i="${i}" aria-label="Quitar ${esc(t)}">${ico('ti-x')}</button></span>`).join('')}${open?`<span class="tgin"><input id="${id}" data-tag="${bind}" maxlength="40" placeholder="Escribe y presiona Enter" aria-label="Nueva etiqueta" autocomplete="off"><button type="button" class="x" data-act="tagOk" data-b="${bind}" aria-label="Agregar etiqueta">${ico('ti-check')}</button></span>`:`<button type="button" class="hbtn sm" data-act="tagOpen" data-b="${bind}">${ico('ti-plus')} Agregar etiqueta</button>`}</div>`;}
function fondoEd(p,sec,w='portada',cb='sec:color',cv=sec.color){const has=!!src(sec.portada);
 const up=S.assets?`<label class="hbtn sm">${ico('ti-upload')} ${has?'Cambiar imagen':'Subir imagen'}<input type="file" accept="image/*" hidden data-up="${w}"></label>`:'';
 const more=has?`<button class="hbtn sm" data-act="crop" data-w="${w}">${ico('ti-crop')} Ajustar encuadre</button><button class="hbtn sm neg" data-act="imgDel" data-w="${w}">${ico('ti-trash')} Quitar imagen</button>`:'';
 const zone=`<div class="fdz${has?' has':''}" tabindex="0" data-fdz="${w}" aria-label="Imagen de fondo. Haz clic aquí y pega una imagen con Ctrl+V, o arrástrala.">${has?imgTag(sec.portada,sec.portadaPos,'Imagen de fondo actual',false):`<span class="fdzi">${ico('ti-photo-plus')}<small>${S.assets?'Arrastra una imagen aquí, o haz clic y pégala con Ctrl+V':'Sin imagen'}</small></span>`}</div>`;
 return `<div class="fed${has?'':' no'}">${zone}<div class="fctl">${has?'':colorRow(cb,cv,accentOf(p))}<div class="hrow">${up}${more}</div><small class="fhint">${S.assets?'También puedes copiar una imagen, hacer clic en el recuadro y pegarla (Ctrl+V).':''}${has?' Con "Ajustar encuadre" eliges qué parte se ve en computadora y en celular.':''}</small></div></div>`;}
function heroSecEd(p,sec){const ic=sec.icono||'ti-star',icn=(ICONS.find(x=>x[0]===ic)||[0,'Ícono'])[1];
 return `<div class="hed s">
${hbox('htop',`<div class="hf hico"><span id="icoL">Ícono</span><button type="button" class="icob" data-act="icoOpen" aria-haspopup="listbox" aria-expanded="${S.ico}" aria-labelledby="icoL icoV"><span id="icoV" hidden>${esc(icn)}</span>${ico(ic)}<i class="ti ti-chevron-down cv" aria-hidden="true"></i></button>${S.ico?icoMenu(ic):''}</div><label class="hf"><span>Título</span><input id="shTit" class="htin" data-b="sec:titulo" value="${esc(sec.titulo)}" placeholder="Nombre del tema"></label>`)}
${hbox('hb-desc',`<label class="hf"><span>Descripción</span><small>¿De qué trata? Cuéntales por qué te gusta este tema.</small><textarea id="shDesc" data-b="sec:desc" rows="4" placeholder="Ej. Serie animada de terror y comedia. Me gusta por sus personajes y su música.">${esc(sec.desc)}</textarea></label>`)}
${hbox('hb-tags',`<div class="hf"><span>Etiquetas</span><small>Género, tipo o lo que quieras. Puedes agregar varias.</small>${tagPills('sec:etiquetas',sec.etiquetas||[])}</div>`)}
${hbox('hb-links',`<div class="hf"><span>Links del tema</span><small>Canal de YouTube, playlist, página de mercancía… para que tus amigos conozcan el tema. Con ${ico('ti-help')} puedes agregar un tutorial de cómo comprar ahí.</small>${inlineRows('sec:links',heroLinks(sec),[{k:'url',ph:'https://…',type:'url'},{k:'nombre',ph:'Nombre (opcional)'}],'Agregar link','hbtn',true)}</div>`)}
${hbox('hb-fondo',`<div class="hf"><span>Fondo</span><small>Una imagen del tema o, si no hay imagen, un color.</small>${fondoEd(p,sec)}</div>`)}
<div class="hacts"><button class="hbtn sm" data-act="secMv" data-d="-1">${ico('ti-arrow-left')} Mover sección</button><button class="hbtn sm" data-act="secMv" data-d="1">Mover sección ${ico('ti-arrow-right')}</button><button class="hbtn sm neg" data-act="secDel">${ico('ti-trash')} Borrar sección</button></div></div>`;}
const modeSw=(k,m)=>`<div class="seg" role="group" aria-label="Forma de ordenar"><button class="${m==='ranking'?'on':''}" data-act="modo" data-k="${esc(k)}" data-m="ranking" aria-pressed="${m==='ranking'}">Ranking</button><button class="${m!=='ranking'?'on':''}" data-act="modo" data-k="${esc(k)}" data-m="niveles" aria-pressed="${m!=='ranking'}">Niveles</button></div>`;
const vistaSw=(b,cur,ed)=>`<div class="vsw">${ed?'<span class="vl">Vista inicial</span>':''}<div class="seg sm" role="group" aria-label="Vista">${[['mosaico','Mosaico','ti-layout-grid'],['fichas','Fichas','ti-layout-list'],['lista','Lista','ti-list']].map(([v,n,i])=>`<button class="${cur===v?'on':''}" data-act="vista" data-b="${esc(b.id)}" data-v="${v}" aria-pressed="${cur===v}">${ico(i)} ${n}</button>`).join('')}</div></div>`;
function tierHTML({items,modo,key,ed,tile,add}){
 if(!items.length&&!ed)return '';const k=esc(key),plus=(z,lb)=>ed&&add?add(z,lb):'';
 if(modo==='ranking'){const m=ranked(items),mx=Math.max(0,...m.values()),no=items.filter(i=>i.nivel==='nomegusta');let h='<div class="rkw">';
  for(let r=1;r<=mx;r++){const l=items.filter(i=>i.nivel!=='nomegusta'&&m.get(i.id)===r);h+=`<div class="rkg lv-${RKC(r)}" data-drop="${k}|r${r}"><b class="rkn">${r}</b><div class="rki">${l.map(x=>tile(x)).join('')}${plus('r'+r,'el lugar '+r)}</div></div>`;}
  if(ed)h+=`<div class="rkg new" data-drop="${k}|r${mx+1}"><b class="rkn">${mx+1}</b><div class="rki">${plus('r'+(mx+1),mx?'un lugar nuevo':'el lugar 1')}<span class="dz">${mx?'Lugar nuevo':'Primer lugar'}</span></div></div>`;
  h+='</div>';if(no.length||ed)h+=`<div class="trw"><div class="tl t-nomegusta">No me gusta</div><div class="tc" data-drop="${k}|nomegusta">${no.map(x=>tile(x)).join('')}${plus('nomegusta','No me gusta')}</div></div>`;return h;}
 return NIV.map(([lv,n])=>{const l=items.filter(i=>lvOf(i)===lv);if(!l.length&&!ed)return '';return `<div class="trw"><div class="tl t-${lv}">${n}</div><div class="tc" data-drop="${k}|${lv}">${l.map(x=>tile(x)).join('')}${plus(lv,n)}</div></div>`;}).join('');}
const addTile=(act,attrs,lb,sw)=>`<button type="button" class="tadd${sw?' sw':''}" data-act="${act}" ${attrs} aria-label="Agregar en ${esc(lb)}" title="Agregar en ${esc(lb)}">${ico('ti-plus')}</button>`;
function tallasHTML(p){const t=(p.tallas||[]).filter(x=>x.prenda||x.talla);return t.length?`<dl class="kv">${t.map(x=>`<div><dt>${esc(x.prenda||'Talla')}</dt><dd>${esc(x.talla||'—')}</dd></div>`).join('')}</dl>`:empty('Sin tallas todavía.');}
function alergiasHTML(p){const a=(p.alergias||[]).filter(x=>x.texto);return a.length?`<div class="chips al">${a.map(x=>{const c=ALC.find(c=>c[0]===x.cat)||ALC[3];return `<span class="chip" title="${esc(c[1])}">${ico(c[2])} ${esc(x.texto)}</span>`;}).join('')}</div>`:empty('Ninguna registrada.');}
function coloresHTML(p,ed){const c=p.colores||{modo:'niveles',items:[]},it=(c.items||[]).filter(x=>partes(x).length);
 if(!it.length&&!ed)return empty('Todavía no hay colores.');
 const tile=x=>`<div class="ct" ${ed?`draggable="true" data-dnd="c|${esc(x.id)}" data-act="color" data-i="${esc(x.id)}" role="button" tabindex="0" aria-label="Editar ${esc(cName(x))}"`:''}><span class="sw" style="background:${bgOf(x)}"></span><span class="cn">${esc(cName(x))}</span></div>`;
 const notes=colorNotes(it).concat(it.filter(x=>x.nota).map(x=>`${cName(x)}: ${x.nota}`));
 return tierHTML({items:it,modo:c.modo||'niveles',key:'c',ed,tile,add:(z,lb)=>addTile('color',`data-lv="${z}"`,lb,1)})+(notes.length?`<ul class="cnotes">${notes.map(n=>`<li>${ico('ti-info-circle')}<span>${esc(n)}</span></li>`).join('')}</ul>`:'');}
function recibidosHTML(p){const r=[...S.cart.values()].filter(c=>c.festejado===p.id&&c.revelado&&S.grupos.has(c.grupo));if(!r.length)return '';
 return `<article class="gc full"><h2>Regalos recibidos</h2><div class="rg">${r.map(e=>`<div class="ce"><span class="cim">${pic(e.img,e.nombre,e.imgPos)}</span><span class="cet"><b>${esc(e.nombre||'Regalo')}</b><small>${e.item?'De su perfil':'Sorpresa'}</small></span></div>`).join('')}</div></article>`;}
/* products */
function prodListHTML(p,sec,key,ed){const eff=effProd(p,sec),ov=sec?ovOf(sec):{},all=prodAll(p),plan=!ed&&canPlan(p);
 const chip=x=>{const st=plan?estadoItem(p.id,`prod:${sec?sec.id:'g'}:${x.k}`,{}):null,tap=plan&&eff[x.k]!=='nomegusta';return `<span class="pch${ov[x.k]&&ov[x.k]!=='x'?' ov':''}${tap?' tap':''}" ${ed?`draggable="true" data-dnd="P:${key}|${esc(x.k)}" data-act="prodChip" data-p="${key}" data-k="${esc(x.k)}" role="button" tabindex="0"`:tap?`data-act="prodCart" data-p="${key}" data-k="${esc(x.k)}" role="button" tabindex="0"`:''}${ov[x.k]&&ov[x.k]!=='x'?' title="Ajustado solo para este tema"':''}>${ico(x.i)} ${esc(x.n)}${st?` <span class="pst st-${st[0]}" title="${st[1]}">${ico(st[2])}</span>`:''}</span>`;};
 return NIV.map(([lv,n])=>{const l=all.filter(x=>eff[x.k]===lv);if(!l.length&&!ed)return '';return `<div class="trw"><div class="tl t-${lv}">${n}</div><div class="tc" data-drop="P:${key}|${lv}">${l.map(chip).join('')||(ed?'<span class="dz">Toca un producto del catálogo o arrástralo aquí</span>':'')}</div></div>`;}).join('');}
const catGroups=p=>[...CAT.map(([n,i,its])=>({n,i,its:its.map(([k])=>PI[k])})),{n:'Tus productos',i:'ti-sparkles',its:extraOf(p).map(e=>({k:e.k,n:e.n,i:'ti-sparkles'}))}];
function catLeft(p,sec,g){const eff=effProd(p,sec),q=norm(S.cat.q);return g.its.filter(x=>!eff[x.k]&&(!q||norm(x.n).includes(q)||norm(g.n).includes(q)));}
function catAll(key,gi,lv){const p=PF(S.v.id);if(!p||!LV.includes(lv))return;const g=catGroups(p)[gi];if(!g)return;setProdMany(key,catLeft(p,key==='g'?null:curSec(),g).map(x=>x.k),lv);}
function catListHTML(p,sec,key){const q=norm(S.cat.q);
 const h=catGroups(p).map((g,gi)=>{const its=catLeft(p,sec,g);if(!its.length)return '';
  return `<div class="cg"><div class="cgh" draggable="true" data-dnd="P:${key}|cat:${gi}">${ico(g.i)}<span>${esc(g.n)}</span><small>${its.length}</small><button type="button" class="cga" data-act="catAll" data-p="${key}" data-c="${gi}" data-tip="Agregar ${its.length===1?'el producto':'los '+its.length} a ${esc(NIVN[S.cat.lvl]||'')}" aria-label="Agregar todos los productos de ${esc(g.n)} a ${esc(NIVN[S.cat.lvl]||'')}">${ico('ti-plus')} Todos</button></div>${its.map(x=>`<span class="cc" role="button" tabindex="0" data-act="catAdd" data-p="${key}" data-k="${esc(x.k)}" draggable="true" data-dnd="P:${key}|${esc(x.k)}">${ico(x.i)}${esc(x.n)}</span>`).join('')}</div>`;}).join('');
 return h||empty(q?'Nada coincide. Agrégalo como otro producto.':'Ya agregaste todos los productos del catálogo.');}
function catPanelHTML(p,sec,key){
 return `<aside class="catw" aria-label="Catálogo de productos" data-drop="P:${key}|trash"><div class="catp" data-ks="cat-${key}" data-lv="${esc(S.cat.lvl||'')}"><div class="cph"><b>Catálogo de productos</b><button class="ib" data-act="catHide" data-p="${key}" aria-label="Ocultar catálogo">${ico('ti-x')}</button></div><p class="hint">1. Elige el nivel. 2. Toca un producto y pasa a la lista. Para pasar una categoría completa, toca "Todos" en su franja gris. En computadora también puedes arrastrar un producto o una franja a la fila que quieras, o regresar un producto aquí para quitarlo.</p><div class="catbar">${lvPick('',S.cat.lvl,'catLvl',true)}<input id="catQ" type="search" placeholder="Buscar producto…" value="${esc(S.cat.q||'')}" aria-label="Buscar producto" autocomplete="off"></div><div class="catl">${catListHTML(p,sec,key)}</div><button class="b sm" data-act="prodExtra" data-p="${key}">${ico('ti-plus')} Agregar otro producto</button></div><div class="catov" aria-hidden="true">${ico('ti-arrow-back-up')}<b>Suelta aquí para quitarlo de la lista</b></div></aside>`;}
function prodBlockHTML(p,sec,ed){const key=sec?'s':'g',hid=!!(sec&&sec.prodOculto),ovn=sec?Object.keys(ovOf(sec)).length:0,list=prodListHTML(p,sec,key,ed),open=ed&&!S.catHide[key];
 if(!ed){if(hid||!list)return sec?'':empty('Todavía no elige qué productos le gustarían.');return `${sec&&ovn?'<p class="hint">Los que tienen punto rojo están ajustados a este tema.</p>':''}<div class="prw">${list}</div>`;}
 const hint=sec?(hid?'Esta lista está oculta: los demás no la ven en esta sección.':ovn?'Los que tienen punto rojo están ajustados solo para este tema; lo demás viene de General.':'Por ahora es igual que en General. Si en este tema es diferente, cámbialo aquí y solo se guardará para este tema.'):'Organízalos una vez aquí y aplican para todos los temas. Si en un tema es diferente, lo cambias en esa sección.';
 return `<p class="hint">${hint}</p><div class="bctl">${sec?`<label class="tog"><input type="checkbox" data-act="prodHide" ${hid?'':'checked'}> Mostrar esta lista a los demás</label>`:''}${sec&&ovn?`<button class="b sm" data-act="prodReset">${ico('ti-arrow-back-up')} Usar lo de General</button>`:''}<button class="b sm neg" data-act="prodClear" data-p="${key}">${ico('ti-trash-x')} Borrar todo</button>${open?'':`<button class="b sm" data-act="catShow" data-p="${key}">${ico('ti-layout-sidebar-right')} Mostrar catálogo</button>`}</div><div class="pwrap${open?' open':''}"><div class="prw">${list}</div>${open?catPanelHTML(p,sec,key):''}</div>`;}
function vGeneral(p,ed){
 const mo=p.motivos||{},mb2={...mo,id:'m',tipo:'tier',titulo:'Otras cosas favoritas',modo:mo.modo||'niveles',items:mo.items||[]};
 const card=(t,body,full,extra='')=>`<article class="gc${full?' full':''}" data-ank="g:${esc(t)}"><div class="gh"><h2>${t}</h2>${extra}</div>${body}</article>`;
 const cm=(p.colores&&p.colores.modo)||'niveles';
 return `<div class="band gen">
${(()=>{const q=curOf(p);return ed||q.items.some(txOk)?card('Curiosidades',(ed?'<p class="hint">Toca una tarjeta para escribirla. Las que dejes vacías no se ven. Puedes agregar más con "Agregar entrada".</p>':'')+textoBody(q,ed),1,ed?`<div class="bctl">${txSw(q)}</div>`:''):'';})()}
${card('Tallas',ed?`<p class="hint">Escribe la prenda y su talla. Puedes elegir de la lista o escribir otra.</p>${inlineRows('per:tallas',p.tallas||[],[{k:'prenda',ph:'Prenda',list:'dlT'},{k:'talla',ph:'Talla, ej. M o 24'}],'Agregar talla')}<datalist id="dlT">${TALLAS.map(t=>`<option value="${t}">`).join('')}</datalist>`:tallasHTML(p),0)}
${card('Alergias y sensibilidades',ed?`<p class="hint">Alimentos, materiales, fragancias o productos que te hacen daño o no puedes usar.</p>${inlineRows('per:alergias',p.alergias||[],[{k:'texto',ph:'Ej. nuez, fragancias, níquel'},{k:'cat',ph:'Categoría',opts:ALC.map(a=>[a[0],a[1]])}],'Agregar')}`:alergiasHTML(p),0)}
${card('Colores',(ed?`<div class="bctl">${modeSw('c',cm)}</div><p class="hint">${cm==='ranking'?'Toca + en un lugar para agregar un color ahí. Varios colores pueden compartir el mismo lugar; arrástralos para moverlos.':'Toca + en un nivel para agregar un color ahí. Arrastra los colores para cambiarlos de nivel.'} Toca un color para editarlo.</p>`:'')+coloresHTML(p,ed),1)}
${card('Otras cosas favoritas',(ed||!mb2.items.length?'<p class="hint">Animales, frutas, estrellas, personajes… cosas que te gustan y que pueden estar en cualquier producto (por ejemplo, un llavero de zorro).</p>':'')+(mb2.items.length||ed?blockBody(p,null,mb2,ed):empty('Todavía no hay nada aquí.')),1,mb2.items.length||ed?vistaSw(mb2,ed?(mb2.vista||'mosaico'):vistaOf(p.id,mb2),ed):'')}
${card('Notas',ed?`<p class="hint">Cualquier otra cosa que tus amigos deban saber.</p><textarea id="gpNotas" data-b="per:notas" rows="4" placeholder="Ej. Prefiero cosas hechas a mano">${esc(p.notas)}</textarea>`:(p.notas?`<p class="pre">${esc(p.notas)}</p>`:empty('Sin notas.')),1)}
${card('Productos que me gustarían',prodBlockHTML(p,null,ed),1)}
${recibidosHTML(p)}
${ed?'':sugBlk(p,null)}</div>`;}
function datoBody(p,sec,k){
 if(k==='colores'){const c=p.colores||{},all=c.items||[],its=all.filter(x=>partes(x).length),notes=colorNotes(all);if(!its.length)return '<p class="mu">Sin colores.</p>';
  let gr;if(c.modo!=='ranking')gr=LV.map(lv=>[NIVN[lv],lv,its.filter(x=>lvOf(x)===lv),0]);
  else{const m=ranked(all),mx=maxRank(all),ok=its.filter(x=>x.nivel!=='nomegusta');gr=[1,2,3].map(r=>['Lugar '+r,RKC(r),ok.filter(x=>m.get(x.id)===r),0]);gr.push([mx>4?'Lugar 4 en adelante':'Lugar 4','sinpref',ok.filter(x=>(m.get(x.id)||0)>=4).sort((a,b)=>m.get(a.id)-m.get(b.id)),m]);gr.push([NIVN.nomegusta,'nomegusta',its.filter(x=>x.nivel==='nomegusta'),0]);}
  const dot=(x,m)=>{const n=(m&&m.get(x.id)>3?`Lugar ${m.get(x.id)} · `:'')+cName(x);return `<button type="button" class="dcc" style="background:${bgOf(x)}" data-tip="${esc(n)}" aria-label="${esc(n)}"></button>`;};
  return `<div class="dpl">${gr.filter(g=>g[2].length).map(([n,lv,l,m])=>`<div class="dpg"><span class="dph t-${lv}">${n}</span><div class="dcs">${l.map(x=>dot(x,m)).join('')}</div></div>`).join('')}</div>${notes.map(n=>`<p>${ico('ti-info-circle')} ${esc(n)}</p>`).join('')}`;}
 if(k==='motivos'){const m=p.motivos||{},its=(m.items||[]).filter(Boolean);if(!its.length)return '<p class="mu">Sin elegir.</p>';
  let gr;if(m.modo!=='ranking')gr=LV.map(lv=>[NIVN[lv],lv,its.filter(x=>lvOf(x)===lv),null]);
  else{const r=ranked(its),mx=maxRank(its),ok=its.filter(x=>x.nivel!=='nomegusta');gr=[1,2,3].map(n=>['Lugar '+n,RKC(n),ok.filter(x=>r.get(x.id)===n),null]);gr.push([mx>4?'Lugar 4 en adelante':'Lugar 4','sinpref',ok.filter(x=>(r.get(x.id)||0)>=4).sort((a,b)=>r.get(a.id)-r.get(b.id)),r]);gr.push([NIVN.nomegusta,'nomegusta',its.filter(x=>x.nivel==='nomegusta'),null]);}
  const tile=(x,r)=>`<button type="button" class="dmi" data-act="ver" data-b="m" data-i="${esc(x.id)}" aria-label="Ver ${esc(x.nombre||'Sin nombre')}"><span class="vim">${src(x.img)?imgTag(x.img,x.imgPos):`<b>${ini(x.nombre)}</b>`}</span><small>${r&&r.get(x.id)>3?`${r.get(x.id)}. `:''}${esc(x.nombre||'Sin nombre')}</small></button>`;
  return `<div class="dpl">${gr.filter(g=>g[2].length).map(([n,lv,l,r])=>`<div class="dpg"><span class="dph t-${lv}">${n}</span><div class="dmo">${l.map(x=>tile(x,r)).join('')}</div></div>`).join('')}</div>`;}
 if(k==='tipos'){const eff=effProd(p,sec),all=prodAll(p);const g=['top','encanta','gusta','nomegusta'].map(lv=>{const l=all.filter(x=>eff[x.k]===lv);return l.length?`<div class="dpg"><span class="dph t-${lv}">${NIVN[lv]}</span><ul>${l.map(x=>`<li>${esc(x.n)}</li>`).join('')}</ul></div>`:'';}).join('');return g?`<div class="dpl">${g}</div>`:'<p class="mu">Sin elegir.</p>';}
 if(k==='tallas')return tallasHTML(p);
 if(k==='alergias')return alergiasHTML(p);
 return '';}
function datosHTML(p,sec,pre='dk'){
 return DATOS.map(([k,n])=>{const open=!S.dk.has(k);
  return `<div class="dk${open?'':' cl'}"><h4 class="dkh"><button type="button" class="dkt" id="${pre}-${k}" data-act="dkTog" data-k="${k}" aria-expanded="${open}"><span>${n}${k==='tipos'&&sec&&Object.keys(ovOf(sec)).length?' <small>· ajustados a esta sección</small>':''}</span>${ico('ti-chevron-down')}</button></h4>${open?`<div class="dkb">${datoBody(p,sec,k)}</div>`:''}</div>`;}).join('');}
function vSeccion(p,sec,ed){
 if(!sec)return `<div class="band">${empty('Cargando sección…')}</div>`;
 const bl=(sec.bloques||[]).filter(b=>b.tipo!=='links'),blocks=bl.map((b,i)=>blkHTML(p,sec,b,i,bl.length,ed)).join(''),prods=prodBlockHTML(p,sec,ed);
 const main=`${blocks||(ed?empty('Esta sección no tiene bloques. Agrega uno para empezar.'):'')}${ed?`<button class="b addb" data-act="nuevoBloque">${ico('ti-plus')} Agregar bloque</button>`:''}${prods?`<section class="blk prods${sec.prodOculto?' off':''}" data-ank="prods"><div class="bh"><h3>Productos de este tema que me gustarían</h3></div>${prods}</section>`:''}${!blocks&&!prods&&!ed?empty('Esta sección todavía está vacía.'):''}`;
 const sb=!ed&&sugPuede(p);
 return `<div class="band split${ed?' ed':''}"><div>${main}${sugBlk(p,sec)}</div><div class="sdw${sb?' sb':''}"><aside class="sd" aria-label="Datos clave"><h3>${ico('ti-info-circle')} Datos clave</h3>${datosHTML(p,sec)}</aside>${sb?sugBtn():''}</div></div>`;}
/* cover shape of a gallery block: tall like a movie poster, or square like an album */
const sqOf=b=>b&&b.tipo==='galeria'&&b.portada==='cuadrada';
const portSw=b=>`<div class="vsw"><span class="vl">Portada</span><div class="seg sm" role="group" aria-label="Forma de la portada">${[['poster','Póster','ti-rectangle-vertical'],['cuadrada','Cuadrada','ti-square']].map(([v,n,i])=>{const on=(sqOf(b)?'cuadrada':'poster')===v;return `<button class="${on?'on':''}" data-act="forma" data-b="${esc(b.id)}" data-v="${v}" aria-pressed="${on}">${ico(i)} ${n}</button>`;}).join('')}</div></div>`;
function setForma(bid,v){const p=PF(S.v.id);if(!p||!S.edit||!canEdit(p))return;const L=listFor(bid);if(!L)return;L.b.portada=v==='cuadrada'?'cuadrada':'poster';L.commit();}
/* buttons for the links of an item (songs: Spotify, YouTube…), with the same platform icons as the card */
function linkBtn(l,x){const pl=plat(l.url),t=l.nombre||pl.n;return `<a class="lrl" href="${esc(url(l.url))}" target="_blank" rel="noopener noreferrer" title="${esc(t)}" aria-label="${esc(t)}: ${esc(x.nombre||'')}">${ico(pl.i)}</a>`;}
/* list view: one row per item, small cover, name, "pertenece a" below, link buttons on the right */
function listaHTML(p,sec,b,items,ed,edA){const bid=esc(b.id),tier=b.tipo==='tier',g=b.tipo==='galeria'&&!sqOf(b);
 let ord=items;if(tier){const rk=b.modo==='ranking'?ranked(items):null;ord=[...items].sort((a,c)=>{const na=a.nivel==='nomegusta',nc=c.nivel==='nomegusta';if(na!==nc)return na?1:-1;return rk?(rk.get(a.id)||1e9)-(rk.get(c.id)||1e9):byLv(a,c);});}
 const row=x=>{const all=ed?[]:linksOf(x),ls=all.slice(0,3),more=all.length-ls.length;
  return `<div class="lr" data-ank="i:${bid}|${esc(x.id)}" ${ed?edA(x):`data-act="ver" data-b="${bid}" data-i="${esc(x.id)}" role="button" tabindex="0"`}><span class="lri${g?' g':''}">${src(x.img)?imgTag(x.img,x.imgPos):tier?`<b>${ini(x.nombre)}</b>`:ico('ti-photo')}</span><span class="lrt"><b>${esc(x.nombre||'Sin nombre')}</b>${x.de?`<small>${esc(x.de)}</small>`:''}</span>${tier?lvPill(b,x):''}${ed?'':stBadge(p.id,(sec?sec.id:'general')+':'+x.id,x)}${ls.length?`<span class="lra">${ls.map(l=>linkBtn(l,x)).join('')}${more>0?`<span class="lrm">+${more}</span>`:''}</span>`:''}</div>`;};
 return `<div class="lst" data-drop="${bid}|g">${ord.map(row).join('')}${ed?`<button class="addt" data-act="item" data-b="${bid}">${ico('ti-plus')}<span>Agregar</span></button>`:''}</div>`;}
function blockBody(p,sec,b,ed){
 const bid=esc(b.id),items=b.items||[],vis=ed?(b.vista==='fichas'?'fichas':b.vista==='lista'&&b.tipo==='galeria'?'lista':'mosaico'):vistaOf(p.id,b);
 const add=`<button class="addt" data-act="item" data-b="${bid}">${ico('ti-plus')}<span>Agregar</span></button>`;
 const ctl=ed&&b.tipo==='tier'?`<div class="bctl">${modeSw(b.id,b.modo||'niveles')}</div>`:'';
 const edA=x=>`draggable="true" data-dnd="${bid}|${esc(x.id)}" data-act="item" data-b="${bid}" data-i="${esc(x.id)}" role="button" tabindex="0"`;
 const vwA=x=>`data-act="ver" data-pop data-b="${bid}" data-i="${esc(x.id)}" role="button" tabindex="0"`;
 let body='';
 if(b.tipo==='texto')body=textoBody(b,ed);
 else if(vis==='lista'&&(b.tipo==='galeria'||(b.tipo==='tier'&&!ed)))body=listaHTML(p,sec,b,items,ed,edA);
 else if(b.tipo==='galeria')body=vis==='fichas'?fichasHTML(b,items,ed):`<div class="gal${sqOf(b)?' sq':''}" data-drop="${bid}|g">${items.map(x=>`<figure class="pt" ${ed?edA(x):vwA(x)}><div class="pi">${pic(x.img,x.nombre,x.imgPos)}${ed?'':stBadge(p.id,(sec?sec.id:'general')+':'+x.id,x)}</div><figcaption>${esc(x.nombre)}${x.de?`<small>${esc(x.de)}</small>`:''}</figcaption></figure>`).join('')}${ed?add:''}</div>`;
 else if(b.tipo==='tier'){const mode=b.modo||'niveles';if(vis==='fichas')body=fichasHTML(b,items,ed);else{const tile=x=>`<div class="tt" ${ed?edA(x):vwA(x)}><span class="tim">${src(x.img)?imgTag(x.img,x.imgPos):`<b>${ini(x.nombre)}</b>`}${ed?'':stBadge(p.id,(sec?sec.id:'general')+':'+x.id,x)}</span><span class="tn">${esc(x.nombre)}</span>${x.de?`<span class="tde">${esc(x.de)}</span>`:''}</div>`;body=(ed?`<p class="hint">${mode==='ranking'?'Toca + en un lugar para agregar algo ahí. Varios pueden compartir el mismo lugar; arrástralos para moverlos.':'Toca + en la fila donde quieras agregar algo. Arrastra los elementos para cambiarlos de nivel.'} Tócalos para editarlos.</p>`:'')+tierHTML({items,modo:mode,key:b.id,ed,tile,add:(z,lb)=>addTile('item',`data-b="${bid}" data-lv="${z}"`,lb)});}}
 else if(b.tipo==='deseos')body=`<div class="wg" data-drop="${bid}|g">${items.map(x=>wish(p,sec,b,x,ed)).join('')}${ed?add:''}</div>`;
 else if(b.tipo==='notas')body=ed?`<textarea class="bnt" id="bn-${bid}" data-b="blk:${bid}:texto" rows="4" placeholder="Escribe aquí…">${esc(b.texto)}</textarea>`:(b.texto?`<p class="pre">${esc(b.texto)}</p>`:'');
 return ctl+body;}
/* ---------- text block: curiosities, hobbies, family ---------- */
const TXF=12;
const CURQ=[['Fobias o miedos','ti-ghost','Cosas que te dan miedo.'],['Algo que odio','ti-mood-angry','Cosas que te molestan.'],['Algo que amo demasiado','ti-heart','Cosas que te encantan.'],['Algo que me pone feliz de inmediato','ti-mood-happy','Situaciones o cosas que te alegran cuando estás de mal humor.'],['Lugar al que quiero viajar','ti-plane','Puedes agregar fotos del lugar.'],['Cosas que deben saber de mí','ti-info-circle','Cualquier cosa extra que quieras contar.']];
function curOf(p){if(p.curios&&Array.isArray(p.curios.items))return {...clone(p.curios),id:'q',tipo:'texto',titulo:'Curiosidades'};
 return {id:'q',tipo:'texto',titulo:'Curiosidades',estilo:'tarjetas',fotos:'grid',items:CURQ.map(([t,i,a],k)=>({id:'q'+(k+1),titulo:t,icono:i,ayuda:a,texto:''}))};}
function txtHTML(t){const L=String(t||'').replace(/\r/g,'').split('\n');let h='',ul=[],pa=[];
 const fp=()=>{if(pa.length){h+=`<p>${pa.map(esc).join('<br>')}</p>`;pa=[];}},fu=()=>{if(ul.length){h+=`<ul>${ul.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`;ul=[];}};
 for(const l of L){const m=/^\s*[-•*]\s+(.*)$/.exec(l);if(m){fp();ul.push(m[1]);}else if(!l.trim()){fp();fu();}else{fu();pa.push(l.trim());}}
 fp();fu();return h;}
const txFo=x=>(Array.isArray(x.fotos)?x.fotos:[]).filter(o=>o&&isRef(o.img));
const txOk=x=>!!x&&(!!String(x.texto||'').trim()||txFo(x).length>0||linksOf(x).length>0);
function txFotos(b,x,bid,ed){const f=txFo(x);if(!f.length)return '';
 if(b.fotos==='slide')return `<div class="txs">${slidesHTML({nombre:x.titulo||'',fotos:f},true)}</div>`;
 const n=f.length,more=n-4,tg=ed?'span':'button';
 return `<div class="tph n${Math.min(n,4)}">${f.slice(0,4).map((o,k)=>{const u=src(o.img);return `<${tg} ${ed?'':`type="button" data-act="txVer" data-b="${bid}" data-i="${esc(x.id)}" data-k="${k}" aria-label="Ver foto ${k+1} de ${n}"`} class="tpi"><img data-ref="${esc(o.img)}"${u?` src="${esc(u)}"`:''} alt="">${k===3&&more>0?`<span class="tpm">+${more}</span>`:''}</${tg}>`;}).join('')}</div>`;}
function txEntry(b,x,ed,bid){const ok=txOk(x),ls=linksOf(x),fo=txFotos(b,x,bid,ed);
 const head=`<h4>${x.icono?ico(x.icono):''}${esc(x.titulo||'Sin título')}</h4>`;
 const txt=String(x.texto||'').trim()?`<div class="txt">${txtHTML(x.texto)}</div>`:(ed&&!ok?`<p class="txv">${esc(x.ayuda||'Sin escribir todavía.')} Toca para escribir.</p>`:'');
 const lk=ls.length?`<div class="fl">${ls.map(l=>{const pl=plat(l.url);return `<a class="lk" href="${esc(url(l.url))}" target="_blank" rel="noopener noreferrer">${ico(pl.i)} ${esc(l.nombre||pl.n)}</a>`;}).join('')}</div>`:'';
 const at=ed?`draggable="true" data-dnd="${bid}|${esc(x.id)}" data-act="txEd" data-b="${bid}" data-i="${esc(x.id)}" role="button" tabindex="0" aria-label="Editar ${esc(x.titulo||'entrada')}"`:'';
 const sg=sugDeHTML(x);
 if(b.estilo==='articulo')return `<article class="txe art${ok?'':' vac'}${fo?' hf':''}" data-ank="i:${bid}|${esc(x.id)}" ${at}><div class="txb">${head}${txt}${lk}${sg}</div>${fo}</article>`;
 return `<article class="txe card${ok?'':' vac'}" data-ank="i:${bid}|${esc(x.id)}" ${at}>${head}${txt}${fo}${lk}${sg}</article>`;}
function textoBody(b,ed){const bid=esc(b.id),items=(b.items||[]).filter(x=>ed||txOk(x));
 return `<div class="${b.estilo==='articulo'?'txl':'txg'}" data-drop="${bid}|g">${items.map(x=>txEntry(b,x,ed,bid)).join('')}${ed?`<button class="addt txadd" data-act="txEd" data-b="${bid}">${ico('ti-plus')}<span>Agregar entrada</span></button>`:''}</div>`;}
const txSw=b=>[['estilo','Estilo',[['tarjetas','Tarjetas','ti-layout-cards'],['articulo','Artículo','ti-article']],b.estilo==='articulo'?'articulo':'tarjetas'],['fotos','Fotos',[['grid','Cuadrícula','ti-layout-grid'],['slide','Slideshow','ti-slideshow']],b.fotos==='slide'?'slide':'grid']]
 .map(([k,l,o,cur])=>`<div class="vsw"><span class="vl">${l}</span><div class="seg sm" role="group" aria-label="${l}">${o.map(([v,n,i])=>`<button class="${cur===v?'on':''}" data-act="txSet" data-b="${esc(b.id)}" data-k="${k}" data-v="${v}" aria-pressed="${cur===v}">${ico(i)} ${n}</button>`).join('')}</div></div>`).join('');
function setTx(bid,k,v){const p=PF(S.v.id);if(!p||!S.edit||!canEdit(p))return;const L=listFor(bid);if(!L)return;if(k==='estilo')L.b.estilo=v==='articulo'?'articulo':'tarjetas';else if(k==='fotos')L.b.fotos=v==='slide'?'slide':'grid';else return;L.commit();}
function txVer(bid,iid,k){const L=listFor(bid);if(!L)return;const x=L.items.find(o=>o.id===iid);if(!x)return;const f=txFo(x);if(!f.length)return;
 modal({t:x.titulo||'Fotos',noOk:true,wide:true,body:slidesHTML({nombre:x.titulo||'',fotos:f},true),mount:w=>{wireSlides(w);const el=$('.sld',w);if(el)slideGo(el,+k||0);}});}
function txModal(bid,iid,dd){const L=listFor(bid);if(!L)return;const old=iid?L.items.find(x=>x.id===iid):null;if(iid&&!old)return;const x=old||{},xv=dd?{...x,...dd}:x;
 const ls=xv._lRaw||linksOf(xv);
 const body=`${fText('txTit','Título',xv.titulo||'','Ej. Algo que me pone feliz')}
<label class="f"><span>Texto</span><small class="hint">${xv.ayuda?esc(xv.ayuda)+' ':''}Para hacer una lista, empieza cada renglón con un guion (-). Deja un renglón vacío para separar párrafos.</small><textarea id="txTxt" rows="7" maxlength="6000" placeholder="Escribe aquí…">${esc(xv.texto||'')}</textarea></label>
<div class="f"><span>Fotos (opcional, hasta ${TXF})</span><small class="hint">Súbelas, arrástralas aquí, o haz clic en el recuadro y pégalas con Ctrl+V. Para cambiar el orden, arrastra una foto (en celular, mantenla presionada y luego arrástrala).</small><div class="glr" id="fGal" tabindex="0" aria-label="Fotos"></div></div>
<details class="f"${ls.length?' open':''}><summary>Links (opcional)</summary><small class="hint">Por ejemplo, tu Instagram de fotos o un video. Se ven como botones debajo del texto.</small>${rowsBox('rL',LCOLS,ls.length?ls:[{}])}</details>`;
 modal({t:old?'Editar entrada':'Nueva entrada',body,del:old?'Eliminar':'',ok:old?'Guardar':'Agregar',
  draft:{meta:{k:'tx',pid:S.v.id,tab:S.v.tab||'general',bid,iid:iid||null},get:w=>({titulo:val(w,'txTit'),texto:$('#txTxt',w).value,fotos:(w._gal||[]).map(f=>({img:f.img})),_lRaw:rawRows(w,'rL')})},
  mount:w=>{wireRows(w,{rL:LCOLS});wireGal(w,xv.fotos||[],TXF);},
  onOk:w=>{const r=readRows(w,'rL','url');if(r.bad){err(w,'Los links deben empezar con https://');return false;}
   const t=val(w,'txTit').slice(0,120),tx=$('#txTxt',w).value.replace(/\s+$/,'').slice(0,6000),fo=(w._gal||[]).map(f=>({img:f.img}));
   if(!t&&!tx.trim()&&!fo.length){err(w,'Escribe un título o un texto.');return false;}
   const L2=listFor(bid);if(!L2)return;const n={...x,id:x.id||nid(),titulo:t,texto:tx,fotos:fo,links:r.rows};
   const i=L2.items.findIndex(o=>o.id===n.id);if(i>=0)L2.items[i]=n;else L2.items.push(n);L2.commit();},
  onDel:()=>confirmar(`¿Borrar "${x.titulo||'esta entrada'}"?`,'Se borra con sus fotos y links. No se puede deshacer.','Borrar',()=>{const L2=listFor(bid);if(!L2)return;const i=L2.items.findIndex(o=>o.id===x.id);if(i>=0)L2.items.splice(i,1);L2.commit();})});}
function blkHTML(p,sec,b,i,n,ed){const items=b.items||[];if(!ed&&(b.tipo==='notas'?!b.texto:b.tipo==='texto'?!items.some(txOk):!items.length))return '';
 const bid=esc(b.id),vw=b.tipo==='galeria'||b.tipo==='tier',dt=(BL[b.tipo]||['Bloque'])[0];
 const head=ed?`<div class="bh"><input class="bti" id="bt-${bid}" data-b="blk:${bid}:titulo" value="${esc(b.titulo)}" placeholder="${esc(dt)}" aria-label="Título del bloque">${vw?vistaSw(b,b.vista||'mosaico',true):''}${b.tipo==='galeria'?portSw(b):''}${b.tipo==='texto'?txSw(b):''}<div class="bc">${i>0?`<button class="ib" data-act="blkMv" data-b="${bid}" data-d="-1" aria-label="Subir bloque">${ico('ti-arrow-up')}</button>`:''}${i<n-1?`<button class="ib" data-act="blkMv" data-b="${bid}" data-d="1" aria-label="Bajar bloque">${ico('ti-arrow-down')}</button>`:''}<button class="ib" data-act="blkDel" data-b="${bid}" aria-label="Borrar bloque">${ico('ti-trash')}</button></div></div>`
  :`<div class="bh"><h3>${esc(b.titulo||dt)}</h3>${vw?vistaSw(b,vistaOf(p.id,b),false):''}</div>`;
 return `<section class="blk" data-ank="b:${bid}">${head}${blockBody(p,sec,b,ed)}</section>`;}
function wish(p,sec,b,x,ed){
 const st=estadoItem(p.id,sec.id+':'+x.id,x),mine=p.id===S.me,u=url(x.link),bid=esc(b.id),iid=esc(x.id);let acts='';
 if(!ed){if(u)acts+=`<a class="b sm" href="${esc(u)}" target="_blank" rel="noopener">${ico('ti-external-link')} Ver en tienda</a>`;
  if(mine&&S.write)acts+=`<button class="b sm" data-act="yaLo" data-b="${bid}" data-i="${iid}">${x.yaLoTengo?'Ya no lo tengo':'Ya lo tengo'}</button>`;
  else if(!mine&&S.write&&S.me&&!x.yaLoTengo&&addOk(st))acts+=`<button class="b sm${again(st)?'':' p'}" data-act="alCarrito" data-b="${bid}" data-i="${iid}">${ico('ti-shopping-cart-plus')} ${again(st)?'Agregar otro':'Al carrito'}</button>`;}
 return `<article class="wc" data-ank="i:${bid}|${iid}" ${ed?`draggable="true" data-dnd="${bid}|${iid}" data-act="item" data-b="${bid}" data-i="${iid}" role="button" tabindex="0"`:''}><div class="wi">${pic(x.img,x.nombre,x.imgPos)}${st?`<span class="pill st-${st[0]}">${ico(st[2])} ${st[1]}</span>`:''}</div><div class="wb"><b>${esc(x.nombre||'Sin nombre')}</b>${preciosOf(x).some(q=>q.tienda||q.desc)||preciosOf(x).length>1?preciosHTML(x):fmtPrecio(x)?`<span class="pr">${esc(fmtPrecio(x))}</span>`:''}${tagsHTML(x)}${PRIN[x.prioridad]||descTxt(x)?`<span class="pris">${PRIN[x.prioridad]?`<span class="pri p-${x.prioridad}">${PRIN[x.prioridad]}</span>`:''}${descPill(x)}</span>`:''}${x.nota?`<p>${esc(x.nota)}</p>`:''}${dondeHTML(dondeOf(x,'deseos'))}${acts?`<div class="wa">${acts}</div>`:''}</div></article>`;}
/* ---------- suggestions ----------
   Cada sugerencia es un documento aparte (sugerencias/<id>), no parte de la sección: así no choca con el
   borrador del modo edición. Campos: pid (perfil), sec ('general' o id de sección), secT (título de la
   sección al crearla), tipo ('ficha' o 'texto'), por / porN (quién la dejó), t (creada), te (editada),
   visto (cuándo la abrió el dueño; 0 = nueva), conoce (el dueño ya lo conoce), y el contenido. */
const SGF=6;
const sugDe=(pid,tab)=>[...S.sug.values()].filter(s=>s.pid===pid&&(s.sec||'general')===tab).sort((a,b)=>(b.t||0)-(a.t||0));
const sugPor=s=>(S.perf.get(s.por)||{}).nombre||s.porN||'Alguien';
const sugSecN=s=>s.sec==='general'?'General':((S.secs[s.pid]&&S.secs[s.pid].get(s.sec))||{}).titulo||s.secT||'una sección';
/* the form follows the section: fichas where there are galleries, tier lists or wish lists; text where there are only text blocks */
function sugTipo(sec){if(!sec)return 'texto';const bl=sec.bloques||[];return bl.some(b=>b.tipo==='galeria'||b.tipo==='tier'||b.tipo==='deseos')||!bl.some(b=>b.tipo==='texto')?'ficha':'texto';}
const sugSq=sec=>{const g=((sec&&sec.bloques)||[]).find(b=>b.tipo==='galeria');return g?sqOf(g):true;};
function fechaC(t){if(!t)return '';const d=new Date(t),h=new Date();h.setHours(0,0,0,0);const d0=new Date(d);d0.setHours(0,0,0,0);const n=Math.round((h-d0)/864e5);
 if(n<=0)return 'hoy';if(n===1)return 'ayer';if(n<7)return `hace ${n} días`;return `${d.getDate()} de ${MES[d.getMonth()]}${d.getFullYear()!==h.getFullYear()?' de '+d.getFullYear():''}`;}
const sugPuede=p=>!!p&&S.write&&p.id!==S.me&&!S.edit;
const sugBtn=()=>`<button class="b sgb" data-act="sugNueva">${ico('ti-mailbox')} Dejar sugerencia</button>`;
function sugPills(s){return `${s.pid===S.me&&!s.visto?`<span class="pill sgn">${ico('ti-sparkles')} Nueva</span>`:''}${s.conoce?`<span class="pill sgk">${ico('ti-eye-check')} Sí lo conoce</span>`:''}${calOk(s.cal)?`<span class="pill sgy">${ico('ti-check')} ${esc(calVerbo(s.pid,s.sec,s.secT))}</span>`:''}`;}
const sugMeta=s=>`<p class="sgm">${ico('ti-mailbox')} Sugerido por <b>${esc(sugPor(s))}</b> · ${esc(fechaC(s.t))}${s.te?' · editada':''}</p>`;
function sugLinks(s){const ls=linksOf(s);return ls.length?`<div class="fq"><span>Para conocerlo</span><div class="fl">${ls.map(l=>{const pl=plat(l.url);return `<a class="lk" href="${esc(url(l.url))}" target="_blank" rel="noopener noreferrer">${ico(pl.i)} ${esc(l.nombre||pl.n)}</a>`;}).join('')}</div></div>`:'';}
/* the whole suggestion, as in an open ficha (also used by the quick view on hover) */
function sugFull(s,inModal){
 if(s.tipo==='texto'){const f=txFo(s);return `${f.length?slidesHTML({nombre:s.titulo||'',fotos:f},!!inModal):''}<div class="fxh"><span class="fxn"><b>${esc(s.titulo||'Sugerencia')}</b></span>${sugPills(s)}</div>${sugMeta(s)}${sugCalHTML(s)}${String(s.texto||'').trim()?`<div class="txt">${txtHTML(s.texto)}</div>`:''}${sugLinks(s)}`;}
 return `${slidesHTML(s,!!inModal)}<div class="fxh"><span class="fxn"><b>${esc(s.nombre||'Sin nombre')}</b>${s.de?`<small>${esc(s.de)}</small>`:''}</span>${sugPills(s)}</div>${sugMeta(s)}${sugCalHTML(s)}${s.nota?`<div class="fq"><span>Por qué lo recomienda</span><p>${esc(s.nota)}</p></div>`:''}${sugLinks(s)}`;}
/* pseudo block 's' so the hover quick view (showPop → getB) works with suggestions */
function sugB(){const p=PF(S.v.id);if(!p)return null;const tab=S.v.tab||'general';return {id:'s',tipo:'galeria',items:sugDe(p.id,tab)};}
/* "Sugerencias" block at the end of a section (or of the general tab) */
function sugBlk(p,sec){if(S.edit)return '';const tab=sec?sec.id:'general',L=sugDe(p.id,tab);if(!L.length)return '';
 const own=p.id===S.me,nn=own?L.filter(s=>!s.visto).length:0,fi=L.filter(s=>s.tipo!=='texto'),tx=L.filter(s=>s.tipo==='texto');
 const b={id:'s',tipo:'galeria',vista:'mosaico'},vis=vistaOf(p.id,b),sq=sugSq(sec),g=!sq;
 const at=s=>`data-act="sugVer" data-i="${esc(s.id)}" role="button" tabindex="0"`;
 const cb=s=>calOk(s.cal)?calMini(s.cal):'',pf=s=>calKind(s.cal)==='top'?' perf':'';
 const bad=s=>cb(s)+((s.pid===S.me&&!s.visto)||s.conoce?`<span class="sgbd">${s.pid===S.me&&!s.visto?`<span class="sgnw">Nueva</span>`:''}${s.conoce?`<span class="sgey" title="Sí lo conoce" aria-label="Sí lo conoce">${ico('ti-eye-check')}</span>`:''}</span>`:'');
 const by=s=>`<small class="sgby">${ico('ti-mailbox')} ${esc(sugPor(s))}</small>`;
 let body='';
 if(fi.length){
  if(vis==='lista')body+=`<div class="lst">${fi.map(s=>{const ls=linksOf(s).slice(0,3),more=linksOf(s).length-ls.length;return `<div class="lr sgr" data-ank="i:s|${esc(s.id)}" ${at(s)}><span class="lri${g?' g':''}">${src(s.img)?imgTag(s.img,s.imgPos):ico('ti-photo')}</span><span class="lrt"><b>${esc(s.nombre||'Sin nombre')}</b>${s.de?`<small>${esc(s.de)}</small>`:''}${by(s)}</span>${cb(s)}${sugPills(s)}${ls.length?`<span class="lra">${ls.map(l=>linkBtn(l,s)).join('')}${more>0?`<span class="lrm">+${more}</span>`:''}</span>`:''}</div>`;}).join('')}</div>`;
  else if(vis==='fichas')body+=`<div class="fxg">${fi.map(s=>`<article class="fx sgx" data-ank="i:s|${esc(s.id)}" ${at(s)}><div class="fxi${g?' g':''}">${src(s.img)?imgTag(s.img,s.imgPos):(g?ico('ti-photo'):`<b>${ini(s.nombre)}</b>`)}</div><div><div class="fxh"><span class="fxn"><b>${esc(s.nombre||'Sin nombre')}</b>${s.de?`<small>${esc(s.de)}</small>`:''}</span>${sugPills(s)}</div>${sugMeta(s)}${sugCalHTML(s)}${s.nota?`<div class="fq"><span>Por qué lo recomienda</span><p>${esc(s.nota)}</p></div>`:''}</div></article>`).join('')}</div>`;
  else body+=`<div class="gal${sq?' sq':''}">${fi.map(s=>`<figure class="pt sgt${pf(s)}" data-ank="i:s|${esc(s.id)}" ${at(s)} data-pop data-b="s"><div class="pi">${pic(s.img,s.nombre,s.imgPos)}${bad(s)}</div><figcaption>${esc(s.nombre||'Sin nombre')}${s.de?`<small>${esc(s.de)}</small>`:''}${by(s)}</figcaption></figure>`).join('')}</div>`;}
 if(tx.length)body+=`<div class="txg">${tx.map(s=>`<article class="txe card sgx${pf(s)}" data-ank="i:s|${esc(s.id)}" ${at(s)}><h4>${esc(s.titulo||'Sugerencia')}</h4>${sugPills(s)?`<div class="sgpl">${sugPills(s)}</div>`:''}${String(s.texto||'').trim()?`<div class="txt">${txtHTML(s.texto)}</div>`:''}${txFotos({fotos:'grid'},s,'s',true)}${sugCalHTML(s)}${by(s)}</article>`).join('')}</div>`;
 const h=`${ico('ti-mailbox')} Sugerencias <span class="sgc">${L.length}</span>${nn?`<span class="pill sgn">${nn===1?'1 nueva':nn+' nuevas'}</span>`:''}`,sw=fi.length?vistaSw(b,vis,false):'';
 return sec?`<section class="blk sgblk" data-ank="b:s"><div class="bh"><h3>${h}</h3>${sw}</div>${body}</section>`
  :`<article class="gc full sgblk" data-ank="g:Sugerencias"><div class="gh"><h2>${h}</h2>${sw}</div>${body}</article>`;}

/* leave or edit a suggestion */
function sugModal(sid,dd){const pid=S.v.id,p=PF(pid);if(!p||S.v.v!=='perfil')return;
 const old=sid?S.sug.get(sid):null;if(sid&&(!old||old.por!==S.me))return;
 if(!old){if(!S.me||!S.perf.has(S.me)){quienModal();return;}if(!sugPuede(p))return;}
 const tab=old?old.sec:(S.v.tab||'general'),sec=tab==='general'?null:((SM(pid)&&SM(pid).get(tab))||null);
 if(tab!=='general'&&!sec&&!old){toast('Espera a que cargue la sección.');return;}
 const tipo=old?old.tipo:sugTipo(sec),x=old||{},xv=dd?{...x,...dd}:x,ls=xv._lRaw||linksOf(xv),fi=tipo!=='texto';
 const dond=sec?`la sección "${esc(sec.titulo||'Sin título')}"`:'su pestaña General';
 let body=old?'':`<p class="hint" style="margin:0">Se verá al final de ${dond}, con tu nombre. Todo el grupo puede verla.</p>`;
 if(fi)body+=fImg('sgImg','Portada o foto (opcional)',xv.img,xv.imgPos,sugSq(sec)?'1/1':'2/3')+fText('sgNom','Nombre',xv.nombre||'','Ej. el nombre de la película, canción, libro o juego')+fText('sgDe','Hecho por / Pertenece a (opcional)',xv.de||'','Ej. autor, artista, director o saga')+fArea('sgNota','¿Por qué se lo recomiendas? (opcional)',xv.nota||'','Ej. tiene la misma vibra que su serie favorita',3);
 else body+=fText('sgTit','Título (opcional)',xv.titulo||'','Ej. Un lugar que creo que te encantaría')+`<label class="f"><span>Texto</span><small class="hint">Para hacer una lista, empieza cada renglón con un guion (-). Deja un renglón vacío para separar párrafos.</small><textarea id="sgTxt" rows="6" maxlength="4000" placeholder="Escribe aquí…">${esc(xv.texto||'')}</textarea></label>`;
 body+=`<${fi?'details':'div'} class="f"${fi&&(xv.fotos||[]).length?' open':''}>${fi?'<summary>Más fotos (opcional)</summary>':`<span>Fotos (opcional, hasta ${SGF})</span>`}<small class="hint">Hasta ${SGF}. Súbelas, arrástralas aquí, o haz clic en el recuadro y pégalas con Ctrl+V.</small><div class="glr" id="fGal" tabindex="0" aria-label="Fotos"></div></${fi?'details':'div'}>`;
 body+=`<details class="f"${ls.length?' open':''}><summary>Links (opcional)</summary><small class="hint">Para que pueda conocerlo: un tráiler, una canción, una página…</small>${rowsBox('rL',LCOLS,ls.length?ls:[{}],'Agregar link')}</details>`;
 const rd=w=>fi?{nombre:val(w,'sgNom').slice(0,160),img:imgVal(w,'sgImg'),imgPos:posVal(w,'sgImg'),de:val(w,'sgDe').slice(0,160),nota:val(w,'sgNota').slice(0,2000)}:{titulo:val(w,'sgTit').slice(0,120),texto:$('#sgTxt',w).value.replace(/\s+$/,'').slice(0,4000)};
 modal({t:old?'Editar sugerencia':`Sugerencia para ${p.nombre||'…'}`,body,ok:old?'Guardar':'Dejar sugerencia',
  draft:{meta:{k:'sug',pid,tab,sid:sid||null},get:w=>({...rd(w),fotos:(w._gal||[]).map(f=>({img:f.img})),_lRaw:rawRows(w,'rL')})},
  mount:w=>{wireRows(w,{rL:LCOLS});wireGal(w,xv.fotos||[],SGF);},
  onOk:w=>{const r=readRows(w,'rL','url');if(r.bad){err(w,'Los links deben empezar con https://');return false;}
   const c=rd(w),fo=(w._gal||[]).map(f=>({img:f.img}));
   if(fi?!c.nombre&&!c.img:!c.titulo&&!c.texto.trim()&&!fo.length){err(w,fi?'Escribe un nombre o agrega una foto.':'Escribe un título o un texto.');return false;}
   const id=old?old.id:nid(),me=PF(S.me),n={...(old?strip(old):{}),...c,fotos:fo,links:r.rows,pid,sec:tab,tipo,por:old?old.por:S.me,porN:(me&&me.nombre)||(old&&old.porN)||'',t:old?old.t:Date.now(),visto:0};
   if(sec)n.secT=sec.titulo||'';if(old)n.te=Date.now();else n.conoce=false;
   S.sug.set(id,{...n,id});save('sugerencias/'+id,n);render();toast(old?'Sugerencia guardada':`Listo, ${p.nombre||'tu amigo'} verá tu sugerencia`);}});}

/* open a suggestion: everyone can read it; the owner marks it as seen by opening it */
function sugVer(id){const s0=S.sug.get(id);if(!s0)return;
 if(s0.pid===S.me&&!s0.visto)sugPut({...s0,visto:Date.now()});
 const s=()=>S.sug.get(id)||s0,own=s0.pid===S.me,mine=s0.por===S.me;
 const row=()=>`<div class="sga">${own?`<button type="button" class="b sm${calOk(s().cal)?'':' p'}" data-sg="calif">${ico('ti-star')} ${calOk(s().cal)?'Cambiar calificación':'Calificar'}</button><button type="button" class="b sm${s().conoce?' on':''}" data-sg="conoce" aria-pressed="${!!s().conoce}">${ico('ti-eye-check')} Sí lo conozco</button>${S.edit?'':`<button type="button" class="b sm p" data-sg="pasar">${ico('ti-arrow-right')} Pasar a un bloque</button>`}`:''}${mine?`<button type="button" class="b sm" data-sg="editar">${ico('ti-pencil')} Editar</button>`:''}</div>`;
 modal({t:s0.tipo==='texto'?(s0.titulo||'Sugerencia'):(s0.nombre||'Sugerencia'),noOk:true,del:own||mine?'Borrar':'',foot:row(),body:`<div class="pop in" id="sgV">${sugFull(s(),true)}</div>`,
  onDel:()=>confirmar('¿Borrar esta sugerencia?',own&&!mine?`Se quita de tu perfil. ${esc(sugPor(s0))} no recibe ningún aviso.`:'Se quita del perfil. No se puede deshacer.','Borrar',()=>{S.sug.delete(id);remove('sugerencias/'+id);render();toast('Sugerencia borrada');}),
  mount:w=>{wireSlides(w);celebrar($('.md',w));const redo=()=>{$('#sgV',w).innerHTML=sugFull(s(),true);wireSlides(w);const r=$('.mfx',w);if(r)r.innerHTML=row();};
   w.addEventListener('click',e=>{const b=e.target.closest('[data-sg]');if(!b)return;e.stopPropagation();const k=b.dataset.sg;
   if(k==='calif'){const nm=s0.tipo==='texto'?(s0.titulo||'esta sugerencia'):(s0.nombre||'esta sugerencia');calModal(s().cal,`Calificar "${nm}"`,c=>{const n={...s()};if(c)n.cal=c;else delete n.cal;sugPut(n);redo();toast(c?'Calificación guardada':'Quitaste la calificación');if(c)celebrar($('.md',w));});return;}
   if(k==='editar'){w._close();sugModal(id);}
   else if(k==='pasar'){w._close();pasarModal(id);}
   else if(k==='conoce'){const n={...s(),conoce:!s().conoce};sugPut(n);redo();toast(n.conoce?'Marcada: sí lo conoces':'Quitaste la marca');}});}});}
function sugPut(n){S.sug.set(n.id,n);save('sugerencias/'+n.id,strip(n));render();}
/* the owner copies it into one of their blocks, keeping "Sugerido por", and it leaves the mailbox */
function sugItem(s,b,lv,mx){const sg={por:s.por,porN:sugPor(s),t:s.t};if(s.nota)sg.nota=s.nota;if(calOk(s.cal))sg.cal=clone(s.cal);
 if(b.tipo==='texto')return {id:nid(),titulo:s.titulo||'',texto:s.texto||'',fotos:clone(s.fotos||[]),links:clone(s.links||[]),sug:sg};
 const it={id:nid(),nombre:s.nombre||s.titulo||'',img:s.img||'',imgPos:s.imgPos,de:s.de||'',fotos:clone(s.fotos||[]),links:clone(s.links||[]),sug:sg};
 if(b.tipo==='tier'){if(b.modo==='ranking'){it.nivel='sinpref';it.rank=mx+1;}else it.nivel=LV.includes(lv)?lv:'encanta';}
 if(!it.imgPos)delete it.imgPos;return it;}
function pasarModal(id){const s=S.sug.get(id);if(!s||s.pid!==S.me)return;if(S.edit){toast('Primero guarda o cancela tu edición.');return;}
 if(S.v.v!=='perfil'||S.v.id!==s.pid||(S.v.tab||'general')!==s.sec)go({v:'perfil',id:s.pid,tab:s.sec});
 const tx=s.tipo==='texto';let opts;
 if(s.sec==='general')opts=tx?[['q','Curiosidades','texto']]:[];
 else{const sec=curSec();if(!sec){toast('Espera a que cargue la sección.');return;}opts=(sec.bloques||[]).filter(b=>tx?b.tipo==='texto':b.tipo==='galeria'||b.tipo==='tier'||b.tipo==='deseos').map(b=>[b.id,b.titulo||BL[b.tipo][0],b.tipo,b.modo]);}
 if(!opts.length){modal({t:'Pasar a un bloque',noOk:true,body:`<p style="margin:0">Esta sección no tiene un bloque donde ponerla. Agrega ${tx?'un bloque de texto':'una galería, una tier list o una lista de deseos'} en el modo edición y vuelve a intentarlo.</p>`});return;}
 const nivelOn=v=>{const o=opts.find(x=>x[0]===v);return !!o&&o[2]==='tier'&&o[3]!=='ranking';};
 modal({t:'Pasar a un bloque',ok:'Pasar',strict:false,body:`<p class="hint" style="margin:0">"${esc(tx?s.titulo||'Sugerencia':s.nombre||'Sugerencia')}" se copia como ${tx?'una entrada':'una ficha'} con la nota "Sugerido por ${esc(sugPor(s))}", y sale del buzón.</p>${fSel('psB','Bloque',opts.map(o=>[o[0],o[1]]),opts[0][0])}<div id="psLvW"${nivelOn(opts[0][0])?'':' hidden'}>${fSel('psLv','Nivel',NIV.filter(n=>n[0]!=='nomegusta'),'encanta')}</div>`,
  mount:w=>{$('#psB',w).addEventListener('change',e=>{$('#psLvW',w).hidden=!nivelOn(e.target.value);});},
  onOk:w=>{const s2=S.sug.get(id);if(!s2)return;const bid=val(w,'psB'),L=listFor(bid);if(!L){err(w,'No se encontró ese bloque.');return false;}
   const it=sugItem(s2,L.b,val(w,'psLv'),L.b.tipo==='tier'?maxRank(L.items):0);L.items.push(it);if(L.b.tipo!=='texto')S.hl=bid+'|'+it.id;L.commit();
   S.sug.delete(id);remove('sugerencias/'+id);render();toast(`Listo: se agregó a "${(opts.find(o=>o[0]===bid)||[])[1]||'el bloque'}"`);}});}
/* "Sugerido por" on a ficha or entry that came from the mailbox */
const sugDeHTML=x=>x&&x.sug?`<div class="fq sgq"><span>${ico('ti-mailbox')} Sugerido por ${esc((S.perf.get(x.sug.por)||{}).nombre||x.sug.porN||'alguien')}</span>${x.sug.nota?`<p>${esc(x.sug.nota)}</p>`:''}</div>${calHTML(x.sug.cal,(PF(S.v.id)||{}).nombre,calVerbo(S.v.id,S.v.tab))}`:'';

/* ---------- bell: notices for the profile owner ----------
   Una lista calculada de lo que ya hay (por ahora, sugerencias; después, comentarios). Cada aviso:
   {id, t, nueva, por, porN, txt, sub, go}. "Nueva" se apaga al abrir lo que avisa. */
function avisos(){if(!S.me)return [];const L=[];
 S.sug.forEach(s=>{if(s.pid!==S.me||s.por===S.me)return;L.push({id:'s:'+s.id,t:s.te||s.t||0,nueva:!s.visto,por:s.por,porN:s.porN,txt:`${sugPor(s)} ${s.te?'editó su':'dejó una'} sugerencia en ${sugSecN(s)}`,sub:s.tipo==='texto'?(s.titulo||String(s.texto||'').slice(0,80)):s.nombre,go:()=>sugIr(s.id)});});
 return L.sort((a,b)=>b.t-a.t);}
function sugIr(id){const s=S.sug.get(id);if(!s)return;const v={v:'perfil',id:s.pid,tab:s.sec||'general'},open=()=>setTimeout(()=>sugVer(id),0);
 if(S.edit&&S.d&&dChanged()&&s.pid!==S.v.id){leaveGuard(()=>{go(v,true);open();});return;}go(v);open();}
function avisosModal(){const L=avisos().slice(0,40);
 const row=a=>`<button type="button" class="avr${a.nueva?' nv':''}" data-av="${esc(a.id)}">${avatar(S.perf.get(a.por)||{nombre:a.porN||'?'},'avav')}<span class="avt"><b>${esc(a.txt)}</b>${a.sub?`<small>${esc(a.sub)}</small>`:''}<small class="avd">${esc(fechaC(a.t))}</small></span>${a.nueva?'<span class="avn">Nueva</span>':''}</button>`;
 modal({t:'Avisos',noOk:true,body:L.length?`<div class="avl">${L.map(row).join('')}</div>`:`<p class="mu" style="margin:0">Aquí verás cuando alguien te deje una sugerencia.</p>`,
  mount:w=>{w.addEventListener('click',e=>{const b=e.target.closest('[data-av]');if(!b)return;const a=L.find(x=>x.id===b.dataset.av);w._close();if(a)a.go();});}});}
function syncBell(){const bl=$('#navBell');if(!bl)return;const ok=!!(S.me&&S.perf.has(S.me));bl.hidden=!ok;if(!ok)return;
 const n=avisos().filter(a=>a.nueva).length,bd=$('.bdg',bl),t=n?`Avisos: ${n} ${n===1?'nuevo':'nuevos'}`:'Avisos';bd.hidden=!n;bd.textContent=n>9?'9+':String(n);bl.title=t;bl.setAttribute('aria-label',t);}
/* ---------- ratings ----------
   cal = {tipo:'e' (estrellas 0–5, con medias) | 'n' (número 0–10), v, op (opinión), t}. Sólo la pone el
   dueño del perfil; la ve todo el grupo. Vive en la sugerencia y, si pasa a un bloque, en ficha.sug.cal. */
/* juegos va primero: "Videojuegos" también dice "video" */
const CALV=[[/ti-device-gamepad|ti-dice|ti-puzzle/,/juego|gam(e|ing)|consola/i,'Ya lo jugó'],
 [/ti-movie|ti-device-tv|ti-video/,/cine|pel[ií]cula|serie|anime|dorama|televisi|\btv\b|video/i,'Ya lo vio'],
 [/ti-music|ti-microphone|ti-headphones|ti-vinyl|ti-disc|ti-playlist/,/m[uú]sica|canci[oó]n|banda|[aá]lbum|artista|cantante|podcast|playlist|disco/i,'Ya la escuchó'],
 [/ti-book/,/libro|lectura|leer|manga|c[oó]mic|novela|autor/i,'Ya lo leyó']];
/* the pill's verb follows the section (title first, then icon); anything else, "Ya lo probó" */
function calVerbo(pid,sid,secT){if(!sid||sid==='general')return 'Ya lo probó';const sec=(S.secs[pid]&&S.secs[pid].get(sid))||null,ti=(sec&&sec.titulo)||secT||'',ic=(sec&&sec.icono)||'';
 for(const [ri,rt,v] of CALV)if(rt.test(ti))return v;for(const [ri,rt,v] of CALV)if(ri.test(ic))return v;return 'Ya lo probó';}
const calOk=c=>!!c&&((c.tipo==='e'&&c.v>=0&&c.v<=5&&c.v*2===Math.round(c.v*2))||(c.tipo==='n'&&Number.isInteger(c.v)&&c.v>=0&&c.v<=10));
const calKind=c=>!calOk(c)?'':(c.tipo==='e'&&c.v===5)||(c.tipo==='n'&&c.v===10)?'top':(c.tipo==='e'&&c.v<=1)||(c.tipo==='n'&&c.v<=3)?'low':'';
const fmtN=v=>String(v);
const calTxt=c=>c.tipo==='e'?`${fmtN(c.v)} de 5 estrellas`:`${c.v} de 10`;
const starsHTML=v=>[1,2,3,4,5].map(i=>ico(v>=i?'ti-star-filled':v>=i-.5?'ti-star-half-filled':'ti-star')).join('');
function calHTML(c,quien,verbo){if(!calOk(c))return '';const k=calKind(c);
 return `<div class="calv${k?' k-'+k:''}"${k?` data-k="${k}"`:''} data-t="${c.tipo}"><div class="calh"><span>Calificación de ${esc(quien||'su dueño')}</span>${verbo?`<span class="pill sgy">${ico('ti-check')} ${esc(verbo)}</span>`:''}</div><div class="calr" role="img" aria-label="${esc(calTxt(c))}">${c.tipo==='e'?`<span class="cst">${starsHTML(c.v)}</span><b>${fmtN(c.v)}</b>`:`<span class="cnm"><b>${c.v}</b>/10</span>`}</div>${c.op?`<p class="calop">${esc(c.op)}</p>`:''}</div>`;}
const calMini=c=>calOk(c)?`<span class="calb${calKind(c)?' k-'+calKind(c):''}" aria-label="${esc(calTxt(c))}">${c.tipo==='e'?ico('ti-star-filled')+' '+fmtN(c.v):c.v+'/10'}</span>`:'';
const sugCalHTML=s=>calHTML(s.cal,(PF(s.pid)||{}).nombre,'');

/* the rating window: stars OR a number; using one dims the other */
function calModal(cur,tit,onSave){const c0=calOk(cur)?cur:null,st={tipo:c0?c0.tipo:'',e:c0&&c0.tipo==='e'?c0.v:null,n:c0&&c0.tipo==='n'?c0.v:null};
 const body=`<p class="hint" style="margin:0">Elige estrellas <b>o</b> un número del 0 al 10: al usar uno, el otro se apaga. Puedes dar media estrella tocando la mitad izquierda.</p>
<div class="calin"><div class="csc" data-sc="e"><span class="cscT" id="calET">Estrellas</span><div class="cstar" id="calE" role="slider" tabindex="0" aria-labelledby="calET" aria-valuemin="0" aria-valuemax="5">${[1,2,3,4,5].map(i=>`<span class="cs" data-i="${i}">${ico('ti-star')}</span>`).join('')}</div><div class="csb"><button type="button" class="b sm" id="calE0">Cero estrellas</button><output id="calEv"></output></div></div>
<div class="calo" aria-hidden="true">o</div>
<div class="csc" data-sc="n"><span class="cscT" id="calNT">Del 0 al 10</span><div class="cnum" id="calN" role="radiogroup" aria-labelledby="calNT">${[0,1,2,3,4,5,6,7,8,9,10].map(k=>`<button type="button" role="radio" data-n="${k}" aria-checked="false">${k}</button>`).join('')}</div><output id="calNv"></output></div></div>
<label class="f"><span>Tu opinión (opcional)</span><textarea id="calOp" rows="4" maxlength="2000" placeholder="¿Qué te pareció?">${esc(c0?c0.op||'':'')}</textarea></label>`;
 modal({t:tit,body,ok:'Guardar calificación',del:c0?'Quitar calificación':'',delIco:'ti-x',
  mount:w=>{const E=$('#calE',w),N=$('#calN',w);
   const paint=pv=>{const e=pv!=null?pv:st.tipo==='e'?st.e:null;$$('.cs',E).forEach((s,i)=>{s.innerHTML=ico(e!=null&&e>=i+1?'ti-star-filled':e!=null&&e>=i+.5?'ti-star-half-filled':'ti-star');});};
   const draw=()=>{paint();$$('.csc',w).forEach(c=>{c.classList.toggle('on',c.dataset.sc===st.tipo);c.classList.toggle('off',!!st.tipo&&c.dataset.sc!==st.tipo);});
    const ev=st.tipo==='e'?st.e:null;E.setAttribute('aria-valuenow',ev==null?0:ev);E.setAttribute('aria-valuetext',ev==null?'Sin elegir':`${fmtN(ev)} de 5`);$('#calEv',w).textContent=ev==null?'':`${fmtN(ev)} de 5`;
    $$('#calN [data-n]',w).forEach(b=>b.setAttribute('aria-checked',String(st.tipo==='n'&&st.n===+b.dataset.n)));$('#calNv',w).textContent=st.tipo==='n'?`${st.n} de 10`:'';};
   const setE=v=>{st.tipo='e';st.e=Math.max(0,Math.min(5,v));st.n=null;w._dirty=true;draw();};
   const at=e=>{const s=e.target.closest('.cs');if(!s)return null;const r=s.getBoundingClientRect(),i=+s.dataset.i;return e.clientX<r.left+r.width/2?i-.5:i;};
   E.addEventListener('click',e=>{const v=at(e);if(v!=null)setE(v);});
   E.addEventListener('mousemove',e=>{const v=at(e);if(v!=null)paint(v);});E.addEventListener('mouseleave',()=>paint());
   E.addEventListener('keydown',e=>{const cur=st.tipo==='e'?st.e:0,m={ArrowRight:.5,ArrowUp:.5,ArrowLeft:-.5,ArrowDown:-.5}[e.key];if(m!=null){e.preventDefault();setE((st.tipo==='e'?cur:m>0?0:.5)+m);}else if(e.key==='Home'){e.preventDefault();setE(0);}else if(e.key==='End'){e.preventDefault();setE(5);}});
   $('#calE0',w).addEventListener('click',()=>setE(0));
   N.addEventListener('click',e=>{const b=e.target.closest('[data-n]');if(!b)return;st.tipo='n';st.n=+b.dataset.n;st.e=null;w._dirty=true;draw();});
   N.addEventListener('keydown',e=>{const m={ArrowRight:1,ArrowUp:1,ArrowLeft:-1,ArrowDown:-1}[e.key];if(m==null)return;e.preventDefault();st.tipo='n';st.n=Math.max(0,Math.min(10,(st.n==null?(m>0?-1:11):st.n)+m));st.e=null;w._dirty=true;draw();const b=$(`[data-n="${st.n}"]`,N);if(b)b.focus();});
   draw();},
  onOk:w=>{if(!st.tipo){err(w,'Elige estrellas o un número.');return false;}onSave({tipo:st.tipo,v:st.tipo==='e'?st.e:st.n,op:$('#calOp',w).value.trim().slice(0,2000),t:Date.now()});},
  onDel:()=>onSave(null)});}

/* ---------- celebrations: no libraries; they skip themselves with "reduce motion" ---------- */
const fxOff=()=>{try{return matchMedia('(prefers-reduced-motion: reduce)').matches;}catch(e){return false;}};
function fxEl(cls,html){let l=document.getElementById('fxl');if(!l){l=document.createElement('div');l.id='fxl';l.setAttribute('aria-hidden','true');document.body.append(l);}
 const e=document.createElement('div');e.className='fxp '+cls;if(html)e.innerHTML=html;l.append(e);return e;}
const rnd=(a,b)=>a+Math.random()*(b-a);
const at_=(x,y,more='')=>`translate(${x.toFixed(1)}px,${y.toFixed(1)}px) translate(-50%,-50%) ${more}`;
/* 5 stars: sparkles fly out of each star while the stars shake */
function brillos(root){const st=$$('.calv .cst .ti',root);if(!st.length)return;const box=st[0].closest('.cst');box.classList.remove('shk');void box.offsetWidth;box.classList.add('shk');
 st.forEach((s,i)=>{const r=s.getBoundingClientRect(),cx=r.left+r.width/2,cy=r.top+r.height/2;
  for(let k=0;k<7;k++){const a=rnd(0,Math.PI*2),d=rnd(26,70),e=fxEl('spk'),z=rnd(9,18);e.style.width=e.style.height=z+'px';
   e.animate([{transform:at_(cx,cy,'scale(0) rotate(0deg)'),opacity:1},{transform:at_(cx+Math.cos(a)*d*.6,cy+Math.sin(a)*d*.6,'scale(1) rotate(90deg)'),opacity:1,offset:.5},{transform:at_(cx+Math.cos(a)*d,cy+Math.sin(a)*d,'scale(0) rotate(180deg)'),opacity:0}],
    {duration:rnd(700,1050),delay:i*90+k*45,easing:'cubic-bezier(.2,.7,.3,1)',fill:'both'}).onfinish=()=>e.remove();}});}
/* 10/10: confetti bursts out of the card */
function confeti(root){const r=root.getBoundingClientRect(),C=['#ff4d6d','#ffd43b','#51cf66','#339af0','#cc5de8','#ff922b','#22b8cf'];
 for(let i=0;i<90;i++){const x0=rnd(r.left+r.width*.12,r.right-r.width*.12),y0=r.top+rnd(8,Math.min(90,r.height*.3)),e=fxEl('cfi');e.style.width=rnd(6,10)+'px';e.style.height=rnd(9,16)+'px';e.style.background=C[i%C.length];if(i%4===0)e.style.borderRadius='50%';
  const vx=rnd(-280,280),vy=rnd(-640,-300),g=1150,T=rnd(1.5,2.3),rot=rnd(-720,720),kf=[];
  for(let k=0;k<=8;k++){const t=T*k/8;kf.push({transform:at_(x0+vx*t,y0+vy*t+g*t*t/2,`rotate(${(rot*k/8).toFixed(0)}deg) rotateY(${k*140}deg)`),opacity:k>6?1-(k-6)/2:1});}
  e.animate(kf,{duration:T*1000,delay:rnd(0,160),easing:'linear',fill:'both'}).onfinish=()=>e.remove();}}
/* low rating: two tomatoes thrown at the card */
const TOM='<svg viewBox="0 0 64 64" width="64" height="64"><ellipse cx="32" cy="37" rx="26" ry="22" fill="#e03131"/><ellipse cx="34" cy="42" rx="20" ry="14" fill="#a51d1d" opacity=".35"/><ellipse cx="21" cy="29" rx="7" ry="4.5" fill="#fff" opacity=".45"/><path d="M32 13l3.5 7 7.5-2.5-4.5 6 7 3.5-8.5 1-1 7.5-4-6.5-4 6.5-1-7.5-8.5-1 7-3.5-4.5-6 7.5 2.5z" fill="#2b8a3e"/></svg>';
/* an irregular blob (smooth curves through random points), a darker pulp, seeds, loose drops and two drips */
function blobD(cx,cy,r0,r1,n){const P=[],f=p=>p[0].toFixed(1)+' '+p[1].toFixed(1),mid=(a,b)=>[(a[0]+b[0])/2,(a[1]+b[1])/2];
 for(let i=0;i<n;i++){const a=(i+rnd(-.25,.25))/n*Math.PI*2,r=rnd(r0,r1);P.push([cx+Math.cos(a)*r,cy+Math.sin(a)*r]);}
 let d='M'+f(mid(P[0],P[1]));for(let i=1;i<=n;i++){const p=P[i%n],q=P[(i+1)%n];d+=` Q${f(p)} ${f(mid(p,q))}`;}return d+'Z';}
function splatSVG(){const drops=[0,1,2,3,4].map(()=>{const a=rnd(0,Math.PI*2),r=rnd(36,46);return `<circle cx="${(60+Math.cos(a)*r).toFixed(1)}" cy="${(52+Math.sin(a)*r*.8).toFixed(1)}" r="${rnd(2.5,5).toFixed(1)}" fill="#e03131"/>`;}).join('');
 const drips=[[rnd(44,52),rnd(16,24)],[rnd(66,74),rnd(10,18)]].map(([x,h])=>`<path d="M${x-4} 66 Q${x-4} ${66+h} ${x} ${70+h} Q${x+4} ${66+h} ${x+4} 66Z" fill="#e03131"/>`).join('');
 const seeds=[0,1,2,3,4,5].map(()=>`<ellipse cx="${rnd(48,72).toFixed(0)}" cy="${rnd(42,62).toFixed(0)}" rx="2.4" ry="1.5" fill="#ffe8a3" transform="rotate(${rnd(0,180).toFixed(0)} 60 52)"/>`).join('');
 return `<svg viewBox="0 0 120 110" width="150" height="138">${drips}<path d="${blobD(60,52,24,34,9)}" fill="#e03131"/><path d="${blobD(60,52,11,17,7)}" fill="#b02525" opacity=".55"/>${drops}${seeds}<ellipse cx="50" cy="42" rx="7" ry="3.5" fill="#fff" opacity=".25"/></svg>`;}
function aplasta(x,y,root){const e=fxEl('spl',splatSVG());
 e.animate([{transform:at_(x,y,'scale(.2)'),opacity:1},{transform:at_(x,y,'scale(1.08)'),opacity:1,offset:.1},{transform:at_(x,y,'scale(1)'),opacity:1,offset:.18},{transform:at_(x,y+14,'scale(1,1.06)'),opacity:1,offset:.8},{transform:at_(x,y+24,'scale(1,1.12)'),opacity:0}],{duration:1800,easing:'ease-out',fill:'both'}).onfinish=()=>e.remove();
 for(let k=0;k<8;k++){const a=rnd(0,Math.PI*2),d=rnd(40,95),dr=fxEl('drp'),z=rnd(6,12);dr.style.width=dr.style.height=z+'px';
  dr.animate([{transform:at_(x,y),opacity:1},{transform:at_(x+Math.cos(a)*d,y+Math.sin(a)*d+30,'scale(.6)'),opacity:0}],{duration:rnd(500,800),easing:'cubic-bezier(.2,.8,.4,1)',fill:'both'}).onfinish=()=>dr.remove();}
 try{root.animate([{transform:'translateX(0)'},{transform:'translateX(-8px)'},{transform:'translateX(7px)'},{transform:'translateX(-3px)'},{transform:'translateX(0)'}],{duration:320,composite:'add'});}catch(x){}}
function jitomates(root){const r=root.getBoundingClientRect(),H=Math.min(240,innerHeight*.3);
 [[r.left+r.width*rnd(.2,.38),r.top+Math.min(r.height,innerHeight)*rnd(.18,.35),-1],[r.left+r.width*rnd(.62,.8),r.top+Math.min(r.height,innerHeight)*rnd(.45,.65),1]].forEach(([tx,ty,sd],i)=>{
  const sx=sd<0?-50:innerWidth+50,sy=innerHeight+50,e=fxEl('tom',TOM),kf=[];
  for(let k=0;k<=10;k++){const t=k/10;kf.push({transform:at_(sx+(tx-sx)*t,sy+(ty-sy)*t-Math.sin(Math.PI*t)*H,`rotate(${(sd*t*560).toFixed(0)}deg) scale(${(1-.15*t).toFixed(2)})`)});}
  e.animate(kf,{duration:640,delay:i*340,easing:'cubic-bezier(.35,.1,.6,1)',fill:'both'}).onfinish=()=>{e.remove();aplasta(tx,ty,root);};});}
/* run the right celebration for the rating shown inside root (an open ficha or the quick view) */
function celebrar(root){if(!root||fxOff())return;const v=$('.calv[data-k]',root);if(!v)return;const k=v.dataset.k;
 setTimeout(()=>{if(!root.isConnected)return;if(k==='top'){if(v.dataset.t==='e')brillos(root);else confeti(root);}else if(k==='low')jitomates(root);},280);}

/* ---------- groups ---------- */
function vGrupos(){const gs=misGrupos();
 return `<section class="band"><div class="hd"><div><h1 class="vt">Grupos de regalo</h1><p class="mu">Cada grupo tiene su propia contraseña. Sin ella nadie puede ver su carrito, ni siquiera el festejado.</p></div><div class="row"><button class="b" data-act="abrirGrupo">${ico('ti-lock-open')} Abrir un grupo</button>${S.write?`<button class="b p" data-act="nuevoGrupo">${ico('ti-plus')} Nuevo grupo</button>`:''}</div></div>${gs.length?`<div class="gl">${gs.map(gCard).join('')}</div>`:empty('Aquí aparecen los grupos que abras en este dispositivo. Si te invitaron a uno, toca "Abrir un grupo" y escribe su contraseña.')}</section>`;}
function vGrupo(){
 const g=S.grupos.get(S.v.id);
 if(!g||g.festejado===S.me)return `<section class="band">${empty('Este grupo no existe o no lo puedes ver.')}<button class="b" data-act="go" data-v="grupos">Ver grupos</button></section>`;
 const p=S.perf.get(g.festejado)||{nombre:'Perfil borrado',id:''},a=accentOf(p),t=inkOn(a),b=nextB(p.cumple),es=cartOf(g.id);
 const A=es.filter(e=>!e.revelado&&e.estado!=='comprado'),B=es.filter(e=>!e.revelado&&e.estado==='comprado'),C=es.filter(e=>e.revelado);
 const mem=(g.miembros||[]).map(id=>id===S.me?'Tú':(S.perf.get(id)&&S.perf.get(id).nombre)||'Alguien sin perfil');
 const row=e=>{const co=costoOf(e),q=cantOf(e),sub=co?co.monto*q:null,eid=esc(e.id),nm=esc(e.nombre||'esto');
  const money=S.write?`<span class="cmy"><label class="cq"><span>Cantidad</span><input type="number" id="ce-${eid}-q" min="1" max="999" step="1" inputmode="numeric" value="${q}" data-ce="cant" data-id="${eid}" aria-label="Cantidad de ${nm}"></label><label class="cp"><span>Precio por pieza</span><span class="cpi"><input type="number" id="ce-${eid}-m" min="0" step="0.01" inputmode="decimal" value="${co?co.monto:''}" data-ce="monto" data-id="${eid}" aria-label="Precio por pieza de ${nm}"><select id="ce-${eid}-c" data-ce="moneda" data-id="${eid}" aria-label="Moneda de ${nm}">${MON.map(([k])=>`<option${k===monOf(e)?' selected':''}>${k}</option>`).join('')}</select></span></label><span class="csub">${sub!=null?esc(fmtMoney(sub,co.moneda)):'Sin precio'}</span></span>`:`<span class="cmy"><span class="csub">${q>1?q+' × ':''}${co?esc(fmtMoney(co.monto,co.moneda)):'Sin precio'}</span></span>`;
  return `<li class="ce"><span class="cim">${pic(e.img,e.nombre,e.imgPos)}</span><span class="cet"><b>${esc(e.nombre||'Sin nombre')}</b><small>${e.origen?esc(e.origen):e.item?'De su lista':'Sorpresa'}${fmtPrecio(e)?' · En su lista: '+esc(fmtPrecio(e)):''}${url(e.link)?` · <a href="${esc(url(e.link))}" target="_blank" rel="noopener">Ver en tienda</a>`:''}</small>${e.descuento?`<span class="pri p-desc">${ico('ti-discount')} ${esc(e.descuento)}</span>`:''}</span>${money}<span class="cea">${S.write?(e.revelado?`<button class="b sm" data-act="ceRev" data-id="${esc(e.id)}" data-r="0">Ocultar otra vez</button>`:`<label class="chk"><input type="checkbox" data-act="ceBuy" data-id="${esc(e.id)}" ${e.estado==='comprado'?'checked':''}> Comprado</label>${e.estado==='comprado'?`<button class="b sm" data-act="ceRev" data-id="${esc(e.id)}" data-r="1">${ico('ti-eye')} Ya lo vio</button>`:''}`)+`<button class="ib" data-act="ceDel" data-id="${esc(e.id)}" aria-label="Quitar del carrito">${ico('ti-trash')}</button>`:''}</span></li>`;};
 const list=(tt,l,em)=>`<div class="cl"><h3>${tt} <small>${l.length}</small></h3>${l.length?`<ul>${l.map(row).join('')}</ul>`:`<p class="mu">${em}</p>`}</div>`;
 return `<section class="ph" style="--pc:${a};--pt:${t}"><div class="phw">${avatar(p,'pa')}<div class="pht"><h1>${esc(g.nombre||'Grupo')}</h1><p>Para ${esc(p.nombre)}${b?' · '+esc(b.txt+', '+corta(b)):''}</p><p class="mem">${ico('ti-users')} ${esc(mem.join(', '))}</p><div class="row">${S.write?`<button class="b w" data-act="deLista">${ico('ti-list-check')} Agregar de su perfil</button><button class="b wo" data-act="sorpresa">${ico('ti-gift')} Agregar sorpresa</button><button class="b wo" data-act="editGrupo">${ico('ti-pencil')} Editar grupo</button>`:''}${p.id&&S.perf.has(p.id)?`<button class="b wo" data-act="verPerfil" data-id="${esc(p.id)}">Ver su perfil</button>`:''}</div></div></div></section>
<section class="band carts">${cuentasHTML(g,es)}${list('En el carrito',A,'Agrega cosas de su perfil o sorpresas.')}${list('Comprados',B,'Marca aquí lo que ya compraron. El festejado todavía no lo ve.')}${B.length&&S.write?`<div><button class="b p" data-act="revTodo">${ico('ti-confetti')} Ya vio todos sus regalos</button></div>`:''}${list('Ya los vio',C,'Cuando el festejado vea sus regalos, aparecerán aquí y en su perfil como recibidos.')}</section>`;}

function cuentasHTML(g,es){if(!es.length)return '';const ids=[...new Set([...(g.miembros||[]),g.creador].filter(Boolean))],n=ids.length,tot={},buy={};let sin=0;
 es.forEach(e=>{const co=costoOf(e);if(!co){sin++;return;}const v=co.monto*cantOf(e);tot[co.moneda]=(tot[co.moneda]||0)+v;if(e.estado==='comprado'||e.revelado)buy[co.moneda]=(buy[co.moneda]||0)+v;});
 const fm=o=>Object.keys(o).length?Object.entries(o).map(([m,v])=>esc(fmtMoney(v,m))).join(' + '):esc(fmtMoney(0,'MXN')),each={};Object.entries(tot).forEach(([m,v])=>{each[m]=v/(n||1);});
 const who=id=>id===S.me?'A ti te tocan':`A ${esc((S.perf.get(id)&&S.perf.get(id).nombre)||'alguien sin perfil')} le tocan`;
 return `<article class="gc cuentas"><h2>Cuentas del grupo</h2><p class="ctot"><span>Total</span><b>${fm(tot)}</b></p>${Object.keys(buy).length?`<p class="mu" style="margin:4px 0 0">Ya comprado: ${fm(buy)}</p>`:''}${n&&Object.keys(tot).length?`<p style="margin:14px 0 6px">Dividido entre ${n} ${n===1?'integrante':'integrantes'}:</p><ul class="cpp">${ids.map(id=>`<li>${who(id)} <b>${fm(each)}</b></li>`).join('')}</ul>`:''}${sin?`<p class="mu" style="margin:12px 0 0">${sin===1?'1 cosa todavía no tiene precio.':sin+' cosas todavía no tienen precio.'} Escríbelo en cada una para que cuente.</p>`:''}</article>`;}

function abrirGrupoModal(){modal({t:'Abrir un grupo',ok:'Abrir',body:`${fText('agPw','Contraseña del grupo','','','password','La que inventaron los integrantes del grupo.')}`,
 onOk:async w=>{const pw=$('#agPw',w).value;if(!pw.trim()){err(w,'Escribe la contraseña.');return false;}err(w,'Buscando…');
  try{const r=await RT.abrirGrupos(pw);if(!r.length){err(w,'Ningún grupo tiene esa contraseña. Revisa mayúsculas y espacios.');return false;}
   toast(r.length===1?`Se abrió "${r[0].nombre||'el grupo'}"`:`Se abrieron ${r.length} grupos`);setTimeout(()=>{if(r.length===1)go({v:'grupo',id:r[0].id});else go({v:'grupos'});},200);}
  catch(e){err(w,e&&e.code==='offline'?'Necesitas conexión para abrir un grupo.':(e&&e.message)||'No se pudo abrir.');return false;}}});}
function claveGrupoModal(gid){modal({t:'Cambiar contraseña del grupo',ok:'Cambiar',body:`<p style="margin:0">Los demás integrantes tendrán que escribir la nueva para volver a abrirlo.</p><div class="two">${fText('cgPw','Nueva contraseña','','','password')}${fText('cgPw2','Repítela','','','password')}</div>`,
 onOk:async w=>{const a=$('#cgPw',w).value,b=$('#cgPw2',w).value;if(a.trim().length<8){err(w,'Debe tener al menos 8 caracteres.');return false;}if(a!==b){err(w,'Las dos contraseñas no son iguales.');return false;}
  err(w,'Cambiando…');try{await RT.cambiarClaveGrupo(gid,a);toast('Contraseña cambiada. Avísales a los demás.',5000);}catch(e){err(w,e&&e.code==='offline'?'Necesitas conexión para cambiarla.':'No se pudo cambiar. Inténtalo otra vez.');return false;}}});}
function diagModal(){const m=modal({t:'Diagnóstico de conexión',noOk:true,wide:true,body:`<p style="margin:0">Revisa qué llega desde GitHub. No incluye contraseñas, permisos ni datos de los perfiles.</p><textarea id="dgT" readonly rows="12" style="font:13px/1.45 ui-monospace,Menlo,monospace;width:100%">Revisando…</textarea><div class="row"><button type="button" class="b p" id="dgC">${ico('ti-copy')} Copiar</button></div>`,
 mount:w=>{RT.diagnostico().then(x=>{const ta=$('#dgT',w);if(ta)ta.value=x;});$('#dgC',w).addEventListener('click',e=>{e.stopPropagation();const ta=$('#dgT',w);ta.select();try{navigator.clipboard.writeText(ta.value).then(()=>toast('Copiado'),()=>{document.execCommand('copy');toast('Copiado');});}catch(x){document.execCommand('copy');toast('Copiado');}});}});return m;}
function bloquearModal(){confirmar('¿Cerrar sesión en este dispositivo?','Se olvidan la contraseña, los grupos abiertos y los datos guardados en este dispositivo. En GitHub no se borra nada.','Cerrar sesión',async()=>{const p=RT.status().pendientes;if(p){toast('Espera a que se guarden tus cambios.');return;}await RT.bloquear();location.reload();});}
function adminModal(){modal({t:'Contraseña y permiso',ok:'Crear config.json',wide:true,body:`<p style="margin:0">Esto es para quien administra la página en GitHub. Se crea un archivo <b>config.json</b> nuevo que tendrás que subir al repositorio de la página, reemplazando el anterior.</p>
 <div class="two">${fText('adPw','Contraseña del grupo (nueva o la misma)','','','password')}${fText('adPw2','Repítela','','','password')}</div>
 ${fText('adTok','Permiso nuevo de GitHub (opcional)','','Déjalo vacío para conservar el actual','password','Si la contraseña se filtró, crea también un permiso nuevo y borra el anterior en GitHub.')}`,
 onOk:async w=>{const a=$('#adPw',w).value,b=$('#adPw2',w).value,t=$('#adTok',w).value.trim();if(a.trim().length<12){err(w,'Usa al menos 12 caracteres. Una frase de 4 o 5 palabras es ideal.');return false;}if(a!==b){err(w,'Las dos contraseñas no son iguales.');return false;}
  err(w,'Preparando…');let cfg;try{cfg=await RT.nuevaConfig({pw:a,token:t});}catch(e){err(w,(e&&e.message)||'No se pudo preparar.');return false;}
  await RT.aplicarConfig(cfg,a);RT.descargar(new Blob([JSON.stringify(cfg,null,1)],{type:'application/json'}),'config.json');
  modal({t:'Sube el archivo nuevo',noOk:true,body:`<ol style="margin:0;padding-left:20px;display:grid;gap:6px"><li>Se descargó <b>config.json</b>.</li><li>En GitHub, abre el repositorio de la página y toca "Add file" → "Upload files".</li><li>Sube config.json y confirma con "Commit changes". Reemplaza al anterior.</li><li>Si cambiaste la contraseña, díselas a tus amigos en persona.</li></ol>`});}});}

/* ---------- settings ---------- */
/* the group's name and favicon live with the encrypted data, so they show only after the group password */
const grupoAj=()=>(S.aj&&S.aj.get('grupo'))||{};
const grupoNom=()=>String(grupoAj().nombre||'').trim()||'Regalos';
let favK=null;
function favDraw(u,pos,cb){const im=new Image();im.onload=()=>{try{const Z=64,c=document.createElement('canvas');c.width=c.height=Z;const x=c.getContext('2d'),q=posOf(pos),w0=im.naturalWidth,h0=im.naturalHeight,s0=Math.max(Z/w0,Z/h0),W=w0*s0,H=h0*s0,Ox=Z*q.x/100,Oy=Z*q.y/100,ox=(Z-W)*q.x/100,oy=(Z-H)*q.y/100;x.imageSmoothingQuality='high';x.drawImage(im,Ox+(ox-Ox)*q.z,Oy+(oy-Oy)*q.z,W*q.z,H*q.z);cb(c.toDataURL('image/png'));}catch(e){cb(u);}};im.onerror=()=>cb(null);im.src=u;}
function applyBrand(){const nm=grupoNom();if(document.title!==nm)document.title=nm;const bt=$('.brand .bt');if(bt&&bt.textContent!==nm)bt.textContent=nm;
 const ln=$('link[rel="icon"]');if(!ln)return;if(!ln.dataset.def)ln.dataset.def=ln.getAttribute('href');
 const g=grupoAj(),u=g.favicon&&src(g.favicon),k=u?g.favicon+'|'+JSON.stringify(posOf(g.faviconPos)):'';if(k===favK)return;favK=k;
 if(!u){ln.setAttribute('href',ln.dataset.def);return;}favDraw(u,g.faviconPos,d=>{if(favK===k)ln.setAttribute('href',d||ln.dataset.def);});}
function grupoIdModal(){const g=grupoAj();
 modal({t:'Nombre y favicon del grupo',ok:'Guardar',body:`${fText('gNom','Nombre del grupo',g.nombre||'','Regalos','text','Se ve en la pestaña del navegador y junto al botón de inicio, solo después de poner la contraseña. Si lo dejas vacío, se usa "Regalos".')}${fImg('gFav','Favicon (el ícono de la pestaña)',g.favicon||'',g.faviconPos,'1/1')}<small class="hint" style="margin-top:-6px">Usa una imagen cuadrada de al menos 32×32 px. Si es más grande o no es cuadrada, eliges la parte con "Ajustar encuadre" y la página la reduce sola. Los diseños sencillos se ven mejor, porque el ícono se muestra muy pequeño. Sin imagen, se usa el regalo de siempre.</small>`,
  mount:w=>{$('#gNom',w).maxLength=40;},
  onOk:w=>{const ref=imgVal(w,'gFav'),im=$('.imf[data-img="gFav"] .imp img',w);
   if(ref&&im&&im.naturalWidth&&Math.min(im.naturalWidth,im.naturalHeight)<32){err(w,`Esa imagen mide ${im.naturalWidth}×${im.naturalHeight} px. El favicon debe medir al menos 32×32 px.`);return false;}
   const d={...g,nombre:val(w,'gNom').slice(0,40),favicon:ref,faviconPos:posVal(w,'gFav')};delete d.id;if(!ref)delete d.faviconPos;
   S.aj.set('grupo',{...d,id:'grupo'});save('ajustes/grupo',d);applyBrand();render();toast('Listo.');}});}
function vAjustes(){const yoP=S.me&&S.perf.get(S.me);
 return `<section class="band"><h1 class="vt" style="margin-bottom:22px">Ajustes</h1><div class="aj">
<article class="gc"><h2>Este dispositivo</h2><p style="margin:0">${yoP?`Estás como <b>${esc(yoP.nombre||'Sin nombre')}</b>.`:'Todavía no eliges quién eres.'} Así la página no te enseña sorpresas de tus propios regalos.</p><div class="row"><button class="b" data-act="quien">${ico('ti-user')} ${yoP?'Cambiar':'Elegir'} quién soy</button><button class="b neg" data-act="bloquear">${ico('ti-logout')} Cerrar sesión aquí</button></div></article>
<article class="gc"><h2>Nombre y favicon del grupo</h2><div class="gid"><span class="gfv">${(()=>{const g=grupoAj(),u=g.favicon&&src(g.favicon);return u?`<img src="${esc(u)}" alt="" style="${imgSty(g.faviconPos)}">`:ico('ti-gift');})()}</span><div><b>${esc(grupoNom())}</b><p class="mu" style="margin:2px 0 0">Se ven en la pestaña del navegador y junto al botón de inicio, solo después de poner la contraseña. Antes, la página se llama "Regalos".</p></div></div><div class="row"><button class="b" data-act="grupoId">${ico('ti-pencil')} Cambiar nombre o favicon</button></div></article>
<article class="gc"><h2>Cómo invitar amigos</h2><ol><li>Mándales el link de la página.</li><li>Diles la contraseña del grupo en persona o por otro medio, no en el mismo mensaje.</li><li>En iPhone: ábrela en Safari, toca Compartir y luego "Agregar a pantalla de inicio".</li></ol><p class="mu" style="margin:12px 0 0">Todos pueden editar todos los perfiles. Los carritos de cada grupo tienen su propia contraseña.</p></article>
<article class="gc"><h2>Respaldo</h2><p style="margin:0">Descarga un archivo con todos los perfiles, secciones y los grupos que tengas abiertos. <b>Este archivo no va cifrado:</b> guárdalo en un lugar seguro.</p><label class="chk"><input type="checkbox" id="bkImg" checked> Incluir las fotos (archivo más pesado)</label><div class="row" style="margin-top:6px"><button class="b p" data-act="respaldo">${ico('ti-download')} Descargar respaldo</button><label class="b">${ico('ti-upload')} Restaurar un respaldo<input type="file" id="rsFile" accept=".json,application/json" hidden></label></div></article>
${palAjustes()}
<article class="gc"><h2>Administración</h2><p style="margin:0">Para quien administra la página en GitHub: cambiar la contraseña del grupo o renovar el permiso.</p><div class="row"><button class="b" data-act="adminCfg">${ico('ti-key')} Contraseña y permiso</button><button class="b" data-act="diag">${ico('ti-stethoscope')} Diagnóstico de conexión</button></div></article>
${S.owner&&S.assets?`<article class="gc"><h2>Espacio de fotos</h2><p id="stUse" class="mu" style="margin:0">Revisa cuánto espacio usan las fotos.</p><div class="row"><button class="b" data-act="espacio">Revisar espacio</button><button class="b neg" data-act="limpiar">${ico('ti-trash')} Borrar fotos sin usar</button></div></article>`:''}
</div></section>`;}

function palAjustes(){const l=[...S.pal.values()].filter(c=>hexOk(c.hex)).sort((a,b)=>(a.t||0)-(b.t||0));
 return `<article class="gc"><h2>Colores de la paleta compartida</h2><p style="margin:0">Cuando alguien agrega un color personalizado, se guarda aquí para que todos lo puedan elegir. Cualquiera puede quitarlos.</p>${l.length?`<div class="chips" style="margin-top:14px">${l.map(c=>`<span class="chip"><i class="dot" style="background:${esc(c.hex)}"></i>${esc(c.nombre||c.hex)}${S.write&&(S.owner||c.autor===S.me)?`<button class="x" data-act="palDel" data-id="${esc(c.id)}" aria-label="Quitar ${esc(c.nombre||c.hex)} de la paleta">${ico('ti-x')}</button>`:''}</span>`).join('')}</div>`:'<p class="mu" style="margin:12px 0 0">Todavía nadie agrega colores personalizados.</p>'}<p class="mu" style="margin:12px 0 0;font-size:14px">Quitarlo de la paleta no lo borra de los perfiles que ya lo usan.</p></article>`;}

/* ---------- actions ---------- */
function setModo(k,m){const L=listFor(k);if(!L)return;const hd=k==='c'?L.col:L.b;if(modeOf(k,L)===m)return;
 if(m==='ranking'){L.items.forEach(x=>{if(x.nivel!=='nomegusta')x.rank=LV.indexOf(lvOf(x))+1;});normRanks(L.items);}
 else{const mm=ranked(L.items);L.items.forEach(x=>{if(x.nivel==='nomegusta')return;const r=mm.get(x.id);x.nivel=r?RKC(r):lvOf(x);delete x.rank;});}
 hd.modo=m;L.commit();}
function moveItem(k,id,lvl,bid){if(k.startsWith('P:')){if(id.startsWith('cat:')){if(lvl!=='trash')catAll(k.slice(2),+id.slice(4),lvl);return;}setProd(k.slice(2),id,lvl==='trash'?null:lvl);return;}
 const L=listFor(k);if(!L)return;const rk=modeOf(k,L)==='ranking',a=L.items;if(rk)normRanks(a);const i=a.findIndex(x=>x.id===id);if(i<0)return;const [it]=a.splice(i,1);
 if(/^r\d+$/.test(lvl)){it.rank=+lvl.slice(1);if(it.nivel==='nomegusta')it.nivel='sinpref';}
 else if(lvl==='nomegusta')it.nivel='nomegusta';else if(lvl!=='g'&&LV.includes(lvl))it.nivel=lvl;
 let j=bid?a.findIndex(x=>x.id===bid):-1;if(j<0)j=a.length;a.splice(j,0,it);if(rk)normRanks(a);S.hl=k+'|'+id;L.commit();}
function blkMove(bid,d){const p=PF(S.v.id),sec=clone(curSec());if(!sec)return;const a=sec.bloques||[],ix=a.map((b,i)=>b.tipo!=='links'?i:-1).filter(i=>i>=0),pos=ix.findIndex(i=>a[i].id===bid),to=ix[pos+d];if(pos<0||to==null)return;const i=ix[pos];[a[i],a[to]]=[a[to],a[i]];putSec(p.id,sec);}
function secMove(pid,sid,d){const l=secList(pid).map(clone),i=l.findIndex(s=>s.id===sid),j=i+d;if(i<0||j<0||j>=l.length)return;[l[i],l[j]]=[l[j],l[i]];l.forEach((s,k)=>{if(s.orden!==k+1){s.orden=k+1;putSec(pid,s);}});}
function yaLo(bid,iid){const L=listFor(bid);if(!L)return;const x=L.items.find(i=>i.id===iid);if(!x)return;x.yaLoTengo=!x.yaLoTengo;L.commit();}
function addEntry(gid,pid,key,snap){const g=S.grupos.get(gid);if(!g)return false;const pr=precioOf({precio:snap.precio});
 const id=nid(),d={grupo:gid,festejado:pid,item:key||'',nombre:snap.nombre||'',img:snap.img||'',imgPos:snap.imgPos||null,link:snap.link||'',precio:snap.precio||'',descuento:snap.descuento||'',origen:snap.origen||'',cant:1,costo:pr&&pr.monto!=null?{monto:pr.monto,moneda:pr.moneda}:null,estado:'carrito',revelado:false,t:Date.now()};
 S.cart.set(id,{...d,id});save('carrito/'+id,d);render();
 const n=key?[...S.cart.values()].filter(c=>c.grupo===gid&&c.item===key&&!c.revelado).length:1;
 toast(n>1?`Agregado otra vez al carrito de "${g.nombre}" (ya van ${n})`:`Agregado al carrito de "${g.nombre}"`);return true;}
function elegirGrupo(pid,cb){const gs=misGrupos().filter(g=>g.festejado===pid);if(gs.length===1)return cb(gs[0].id);if(!gs.length)return grupoModal(null,pid,cb);
 modal({t:'¿A qué grupo?',body:`<div class="opts">${gs.map((g,i)=>`<label class="opt"><input type="radio" name="gsel" value="${esc(g.id)}" ${i===0?'checked':''}> ${esc(g.nombre)}</label>`).join('')}</div>`,ok:'Agregar',onOk:w=>{const v=$('input[name=gsel]:checked',w);if(!v){err(w,'Elige un grupo.');return false;}cb(v.value);}});}
function alCarrito(bid,iid,done){const p=PF(S.v.id),L=listFor(bid);if(!p||!L)return;const x=L.items.find(i=>i.id===iid);if(!x)return;const gen=bid==='m',sec=gen?null:curSec(),tab=gen?'general':(S.v.tab||'general');
 const origen=L.b.tipo==='deseos'?'Lista de deseos':blkName(L.b);
 elegirGrupo(p.id,gid=>{if(addEntry(gid,p.id,tab+':'+x.id,{nombre:x.nombre,img:x.img,imgPos:x.imgPos,link:x.link||fichaLink(x),precio:x.precio||'',descuento:descTxt(x),origen:origen+(sec?' · '+sec.titulo:'')})&&done)done();});}
function prodCart(key,k){const p=PF(S.v.id);if(!canPlan(p))return;const sec=key==='s'?curSec():null,it=pInfo(p,k);if(!it)return;const lv=effProd(p,sec)[k];if(!lv||lv==='nomegusta')return;
 const ck=`prod:${sec?sec.id:'g'}:${k}`,st=estadoItem(p.id,ck,{});
 modal({t:it.n,noOk:!addOk(st),ok:again(st)?'Agregar otro':'Agregar al carrito',body:`<p style="margin:0">${esc(p.nombre)} lo tiene en <span class="tvl t-${lv}">${NIVN[lv]}</span>${sec?` dentro de ${esc(sec.titulo)}`:''}. Es una idea general: tú eliges cuál comprar.</p>${st?`<p style="margin:0"><span class="pill st-${st[0]}">${ico(st[2])} ${st[1]}</span></p>`:''}`,
  onOk:()=>{elegirGrupo(p.id,gid=>addEntry(gid,p.id,ck,{nombre:it.n+(sec?' · '+sec.titulo:''),img:'',link:'',precio:'',origen:'Producto que le gusta'+(sec?' · '+sec.titulo:'')}));}});}
function planear(pid){const gs=misGrupos().filter(g=>g.festejado===pid);if(gs.length===1)return go({v:'grupo',id:gs[0].id});if(gs.length)return go({v:'grupos'});grupoModal(null,pid);}
function ce(id,patch){const c=S.cart.get(id);if(!c)return;const n={...c,...patch};S.cart.set(id,n);save('carrito/'+id,strip(n));render();}
function verItem(bid,iid){const b=getB(bid),x=b&&(b.items||[]).find(i=>i.id===iid);if(!x)return;const p=PF(S.v.id),key=(bid==='m'?'general':(S.v.tab||'general'))+':'+x.id,can=!S.edit&&canPlan(p)&&cartOk(b,x)&&!x.yaLoTengo;
 const cOn=()=>!!(p&&p.id===S.me&&!S.edit&&x.sug&&bid!=='s'),actH=()=>{const st=p?estadoItem(p.id,key,x):null,xc=(getB(bid)?.items||[]).find(i=>i.id===iid)||x;return `${cOn()?`<button type="button" class="b sm" data-cal>${ico('ti-star')} ${calOk(xc.sug&&xc.sug.cal)?'Cambiar calificación':'Calificar'}</button>`:''}${st?`<span class="pill st-${st[0]}">${ico(st[2])} ${st[1]}</span>`:''}${can&&addOk(st)?`<button type="button" class="b${again(st)?'':' p'}" data-cart>${ico('ti-shopping-cart-plus')} ${again(st)?'Agregar otro':'Al carrito'}</button>`:''}`;};
 const a0=actH()||(cOn()?' ':'');
 modal({t:x.nombre||'Detalle',noOk:true,noFoot:true,body:`<div class="pop in">${fichaFull(b,x,true)}</div>${a0?`<div class="wa" id="vAct">${a0}</div>`:''}`,mount:w=>{wireSlides(w);celebrar($('.md',w));w.addEventListener('click',e=>{const cb=e.target.closest('[data-cal]');if(cb){e.stopPropagation();const L0=listFor(bid),it0=L0&&L0.items.find(i=>i.id===iid);if(!it0)return;
   calModal(it0.sug&&it0.sug.cal,`Calificar "${it0.nombre||'esto'}"`,c=>{const L=listFor(bid),it=L&&L.items.find(i=>i.id===iid);if(!it)return;it.sug={...(it.sug||{})};if(c)it.sug.cal=c;else delete it.sug.cal;L.commit();
    const nb=getB(bid),nx=nb&&(nb.items||[]).find(i=>i.id===iid);if(nx){$('.pop.in',w).innerHTML=fichaFull(nb,nx,true);wireSlides(w);}const el=$('#vAct',w);if(el)el.innerHTML=actH();toast(c?'Calificación guardada':'Quitaste la calificación');if(c)celebrar($('.md',w));});return;}
   const bt=e.target.closest('[data-cart]');if(!bt)return;e.stopPropagation();alCarrito(bid,iid,()=>{const el=$('#vAct',w);if(el)el.innerHTML=actH();});});}});}
function setVista(bid,v){const p=PF(S.v.id);if(!p)return;
 if(S.edit&&canEdit(p)){const L=listFor(bid);if(!L)return;L.b.vista=v;try{localStorage.removeItem(`regalos.vista.${p.id}.${bid}`);}catch(e){}L.commit();return;}
 try{localStorage.setItem(`regalos.vista.${p.id}.${bid}`,v);}catch(e){}draw();}
async function copiar(t){try{await navigator.clipboard.writeText(t);toast('Copiado');}catch(e){modal({t:'Copia este texto',noOk:true,body:`<input id="cpT" value="${esc(t)}" readonly>`,mount:w=>{const i=$('#cpT',w);i.focus();i.select();}});}}
function prodChipModal(key,k){const p=PF(S.v.id);if(!p)return;const sec=key==='s'?curSec():null,it=pInfo(p,k);if(!it)return;const eff=effProd(p,sec),g=prodOf(p)[k],ov=sec?ovOf(sec)[k]:null,custom=k.startsWith('x-');
 const body=`<div class="f"><span>Nivel</span>${lvPick('pcL',eff[k]||'encanta')}</div>${sec&&ov?`<p class="mu" style="margin:0">En General: ${g?NIVN[g]:'no está en la lista'}.</p><button type="button" class="b sm" id="pcG" style="justify-self:start">${ico('ti-arrow-back-up')} Usar lo de General para este producto</button>`:''}${custom?`<button type="button" class="b sm" id="pcX" style="justify-self:start">${ico('ti-trash')} Borrar "${esc(it.n)}" de tu catálogo</button>`:''}`;
 modal({t:it.n,body,del:'Quitar de la lista',
  mount:(w,close)=>{const G=$('#pcG',w);if(G)G.onclick=()=>{close();const s=clone(curSec());const o={...ovOf(s)};delete o[k];s.prodOv=o;delete s.tiposOv;putSec(p.id,s);};
   const X=$('#pcX',w);if(X)X.onclick=()=>{close();confirmar(`¿Borrar "${it.n}" de tu catálogo?`,'Se quita de todas tus listas.','Borrar',()=>{const n=cleanPerfil(clone(PF(p.id)));n.prodExtra=n.prodExtra.filter(e=>e.k!==k);delete n.prod[k];putPerfil(n);});};},
  onOk:w=>{setProd(key,k,$('#pcL',w).dataset.v);},onDel:()=>setProd(key,k,null)});}
function prodExtraModal(key){const lvl=S.cat.lvl;
 modal({t:'Agregar otro producto',ok:'Agregar',body:`${fText('peN','Producto',S.cat.q||'','Ej. Tapetes de baño, figuras de papel')}<p class="mu" style="margin:0">Se agrega a tu catálogo y queda en "${NIVN[lvl]}".</p>`,
  onOk:w=>{const n=val(w,'peN');if(!n){err(w,'Escribe el producto.');return false;}const p=cleanPerfil(clone(PF(S.v.id))),k='x-'+nid();p.prodExtra.push({k,n});if(key==='g')p.prod[k]=lvl;S.cat.q='';putPerfil(p);if(key==='s')setProd('s',k,lvl);else S.hl=`P:g|${k}`;}});}
function prodClear(key){confirmar(key==='g'?'¿Borrar toda la lista de productos?':'¿Dejar vacía la lista de este tema?',key==='g'?'Se quitan todos los productos de tu lista general. Las secciones que no tengan ajustes propios también quedarán vacías.':'Solo se vacía en esta sección; tu lista general no cambia.','Borrar todo',()=>{const p0=PF(S.v.id);if(!p0)return;
 if(key==='g'){const p=cleanPerfil(clone(p0));p.prod={};putPerfil(p);return;}
 const s=clone(curSec());if(!s)return;const o={};Object.keys(prodOf(p0)).forEach(k=>{o[k]='x';});s.prodOv=o;delete s.tiposOv;putSec(p0.id,s);});}
async function heroUpload(which,file){if(!file)return;const pid=S.v.id,sid=S.v.tab,t=toast('Subiendo imagen…',0);
 try{const r=await toRef(file);t.close();
  if(which==='foto'){const p=clone(PF(pid));if(!p)return;p.foto=r;p.fotoPos=posOf();putPerfil(p);}
  else if(which==='pfondo'){const p=clone(PF(pid));if(!p)return;p.portada=r;p.portadaPos=posOf();putPerfil(p);}
  else{const m=SM(pid),s0=m&&m.get(sid);if(!s0)return;const s=clone(s0);s.portada=r;s.portadaPos=posOf();putSec(pid,s);}}
 catch(e){t.close();upErr(e);}}
function heroCrop(which){const pid=S.v.id;
 if(which==='foto'){const p=PF(pid);if(!p)return;cropModal(p.foto,p.fotoPos,'1/1',true,np=>{const n=clone(PF(pid));if(!n)return;n.fotoPos=np;putPerfil(n);});}
 else if(which==='pfondo'){const p=PF(pid);if(!p)return;cropModal(p.portada,p.portadaPos,'16/7',false,np=>{const n=clone(PF(pid));if(!n)return;n.portadaPos=np;putPerfil(n);},true);}
 else{const s=curSec();if(!s)return;const sid=s.id;cropModal(s.portada,s.portadaPos,'16/7',false,np=>{const m=SM(pid),s0=m&&m.get(sid);if(!s0)return;const n=clone(s0);n.portadaPos=np;putSec(pid,n);},true);}}
function heroImgDel(which){if(which==='foto'){const p=clone(PF(S.v.id));if(!p)return;p.foto='';delete p.fotoPos;putPerfil(p);}else if(which==='pfondo'){const p=clone(PF(S.v.id));if(!p)return;p.portada='';delete p.portadaPos;putPerfil(p);}else{const s=clone(curSec());if(!s)return;s.portada='';delete s.portadaPos;putSec(S.v.id,s);}}

/* ---------- modals: profile ---------- */
function perfilModal(id,manual){
 const body=`${fImg('pFoto','Foto','',null,'1/1')}${fText('pNom','Nombre','','Como te dicen tus amigos')}<div class="two">${fSel('pDia','Día de cumpleaños',[['','Día'],...Array.from({length:31},(_,i)=>[String(i+1).padStart(2,'0'),String(i+1)])],'')}${fSel('pMes','Mes',[['','Mes'],...MES.map((m,i)=>[String(i+1).padStart(2,'0'),m[0].toUpperCase()+m.slice(1)])],'')}</div>`;
 modal({t:manual?'Agregar a alguien':'Crear mi perfil',body,ok:'Crear perfil',
  onOk:w=>{const nom=val(w,'pNom');if(!nom){err(w,'Escribe un nombre.');return false;}const d=val(w,'pDia'),m=val(w,'pMes');if(!!d!==!!m){err(w,'Elige día y mes, o deja los dos vacíos.');return false;}
   if(d&&new Date(2024,+m-1,+d).getMonth()!==+m-1){err(w,'Esa fecha no existe.');return false;}const cumple=d&&m?`${m}-${d}`:'';
   const pid=manual?'m-'+nid():S.me;if(!pid)return;
   putPerfil({id:pid,nombre:nom,cumple,foto:imgVal(w,'pFoto'),fotoPos:posVal(w,'pFoto'),prod:{},prodExtra:[],colores:{modo:'niveles',items:[]},motivos:{modo:'niveles',items:[]},tallas:[],alergias:[],wishlists:[],notas:'',manual:!!manual,creado:Date.now()});
   go({v:'perfil',id:pid,tab:'general'});startEdit();toast(manual?'Perfil creado. Ahora llena sus gustos.':'¡Listo! Ahora llena tus gustos');}});}
async function borrarPerfil(pid){const t=toast('Borrando…',0);
 try{const s=await S.db.collection(`perfiles/${pid}/secciones`).get();for(const d of s.docs)await S.db.doc(`perfiles/${pid}/secciones/${d.id}`).delete();
  for(const g of [...S.grupos.values()].filter(g=>g.festejado===pid)){for(const c of cartOf(g.id)){await S.db.doc('carrito/'+c.id).delete();S.cart.delete(c.id);}await S.db.doc('grupos/'+g.id).delete();S.grupos.delete(g.id);}
  for(const s of [...S.sug.values()].filter(s=>s.pid===pid)){await S.db.doc('sugerencias/'+s.id).delete();S.sug.delete(s.id);}
  await S.db.doc('perfiles/'+pid).delete();S.perf.delete(pid);if(drafting(pid))endEdit();dropDraft(pid);t.done('Perfil borrado');go({v:'home'});}
 catch(e){t.close();fail(e);}}
function vincular(old){
 modal({t:'Vincular a una cuenta',body:`<p style="margin:0">Pídele a la persona su código de cuenta. Lo encuentra en Ajustes, dentro de esta página.</p>${fText('vCod','Código de cuenta','','Pega aquí el código')}`,ok:'Vincular',
  onOk:async w=>{const c=val(w,'vCod');if(!c){err(w,'Pega el código.');return false;}if(c===old){err(w,'Ese ya es el código de este perfil.');return false;}if(S.perf.has(c)){err(w,'Esa cuenta ya tiene un perfil. Bórralo primero si quieres usar este.');return false;}
   try{S.db.doc('perfiles/'+c);}catch(e){err(w,'Ese código no es válido.');return false;}
   await migrar(old,c);}});}
async function migrar(a,b){const t=toast('Moviendo perfil…',0);
 try{const p=S.perf.get(a),s=await S.db.collection(`perfiles/${a}/secciones`).get(),d=strip(p);d.manual=false;
  await S.db.doc('perfiles/'+b).set(d);for(const x of s.docs)await S.db.doc(`perfiles/${b}/secciones/${x.id}`).set(clone(x.data()));
  for(const g of S.grupos.values())if(g.festejado===a||(g.miembros||[]).includes(a)){const n=strip(g);if(n.festejado===a)n.festejado=b;n.miembros=(n.miembros||[]).map(m=>m===a?b:m);await S.db.doc('grupos/'+g.id).set(n);}
  for(const c of S.cart.values())if(c.festejado===a){const n=strip(c);n.festejado=b;n.item=n.item||'';await S.db.doc('carrito/'+c.id).set(n);}
  for(const x of s.docs)await S.db.doc(`perfiles/${a}/secciones/${x.id}`).delete();await S.db.doc('perfiles/'+a).delete();
  t.done('Perfil vinculado');go({v:'perfil',id:b,tab:'general'});}
 catch(e){t.close();fail(e);}}
const PALC=()=>{const seen=new Set(PAL.map(x=>x[1]));const ex=[...S.pal.values()].filter(c=>hexOk(c.hex)&&!seen.has(String(c.hex).toLowerCase())).sort((a,b)=>(a.t||0)-(b.t||0));return [...PAL.map(([n,h])=>({n,h})),...ex.map(c=>({n:c.nombre||c.hex,h:String(c.hex).toLowerCase(),x:1}))];};
const swBtn=c=>`<button type="button" class="pc${c.x?' cx':''}" data-h="${c.h}" data-n="${esc(c.n)}" aria-pressed="false" title="${esc(c.n)}"><i style="background:${c.h}"></i><span>${esc(c.n)}</span></button>`;
function palAdd(h,n){if(!S.write||!S.db)return;const id=h.slice(1);if(S.pal.has(id))return;const d={hex:h,nombre:String(n||h).slice(0,30),autor:S.me||'',t:Date.now()};S.pal.set(id,{...d,id});save('paleta/'+id,d);}
function colorModal(iid,pre){const L=listFor('c');if(!L)return;const old=iid?L.items.find(x=>x.id===iid):null,rk=L.col.modo==='ranking';if(rk)normRanks(L.items);
 const mx=rk?maxRank(L.items):0;let cur;
 if(old)cur=rk?(old.nivel==='nomegusta'?'no':String(old.rank||'new')):lvOf(old);
 else if(rk){const m=/^r(\d+)$/.exec(pre||'');cur=pre==='nomegusta'?'no':m&&+m[1]<=mx?m[1]:'new';}
 else cur=LV.includes(pre)?pre:'encanta';
 const prevH=x=>x&&partes(x).length?`<span class="sw xl" style="background:${bgOf(x)}"></span><b>${esc(cName(x))}</b>`:'<span class="sw xl vac"></span><b class="mu">Elige un color</b>';
 const lvF=`<div class="f c-lv"><span>${rk?'Lugar':'Nivel'}</span>${rk?'<small class="hint">Varios colores pueden compartir el mismo lugar.</small>':''}${rk?rankPick('cLv',mx,cur):lvPick('cLv',cur)}</div>`;
 const cus=`<div class="f c-cus"><span>Color personalizado</span><small class="hint">Elige cualquier tono y ponle nombre. Se guarda en la paleta para que todos lo puedan usar.</small><div class="cus"><input type="color" id="cPk" value="#7f77dd" aria-label="Elegir tono"><input id="cPn" placeholder="Nombre, ej. Verde agua" aria-label="Nombre del color" maxlength="30"><button type="button" class="b sm" id="cAdd">Agregar</button></div></div>`;
 const left=`<div class="ccol"><div class="cprev c-prev" id="cPrev">${prevH(old)}</div>${lvF}${old?`<div class="row" style="margin:0"><button type="button" class="b sm" data-mv="-1">${ico('ti-arrow-left')} Mover antes</button><button type="button" class="b sm" data-mv="1">Mover después ${ico('ti-arrow-right')}</button></div>`:cus}</div>`;
 const right=old?`<div class="ccol">${fText('cNom','Nombre',cName(old))}</div>`:`<div class="f c-pal"><span>Colores</span><small class="hint">Toca uno, o hasta 3 para formar una combinación. Tócalo otra vez para quitarlo.</small><div class="palw"><div class="pal" id="cPal">${PALC().map(swBtn).join('')}</div></div></div>`;
 const body=`<div class="cgrid">${left}${right}</div>${fArea('cNota','Nota (opcional)',old?old.nota:'','Ej. solo tonos pastel',2)}`;
 modal({t:old?'Editar color':'Agregar color',body,wide:true,del:old?'Eliminar':'',ok:old?'Guardar':'Agregar',focus:old?'#cNom':'.pc',
  mount:w=>{if(old){$$('[data-mv]',w).forEach(b=>b.onclick=()=>{const i=L.items.indexOf(old),j=i+ +b.dataset.mv;if(i<0||j<0||j>=L.items.length)return;[L.items[i],L.items[j]]=[L.items[j],L.items[i]];L.commit();toast('Movido');});return;}
   const sel=w._sel=[];
   const drawSel=()=>{$('#cPrev',w).innerHTML=prevH({partes:sel});$$('.pc',w).forEach(b=>b.setAttribute('aria-pressed',sel.some(c=>c.hex===b.dataset.h)?'true':'false'));};
   const addC=(hex,nombre,keep)=>{hex=String(hex).toLowerCase();if(!hexOk(hex))return;const i=sel.findIndex(c=>c.hex===hex);if(i>=0){if(!keep)sel.splice(i,1);}else{if(sel.length>=3){toast('Máximo 3 colores por combinación');return;}sel.push({hex,nombre});}drawSel();};
   $('#cPal',w).addEventListener('click',e=>{const b=e.target.closest('.pc');if(b)addC(b.dataset.h,b.dataset.n);});
   $('#cAdd',w).onclick=()=>{const h=String($('#cPk',w).value).toLowerCase();if(!hexOk(h))return;const known=PALC().find(c=>c.h===h),n=val(w,'cPn')||(known?known.n:h);
    if(!known){palAdd(h,n);if(!$(`.pc[data-h="${h}"]`,w))$('#cPal',w).insertAdjacentHTML('beforeend',swBtn({n,h,x:1}));}
    addC(h,n,true);$('#cPn',w).value='';const nb=$(`.pc[data-h="${h}"]`,w);if(nb)nb.scrollIntoView({block:'nearest'});};},
  onOk:w=>{const v=$('#cLv',w).dataset.v;let niv,rank;
   if(rk){if(v==='no')niv='nomegusta';else{niv=old&&old.nivel!=='nomegusta'?lvOf(old):'sinpref';rank=v==='new'?mx+1:+v;}}else niv=v;
   let id;
   if(old){const nm=val(w,'cNom'),pp=partes(old),n={...old,nivel:niv,nota:val(w,'cNota')};if(rank)n.rank=rank;else delete n.rank;
    if(pp.length===1){n.partes=[{...pp[0],nombre:nm||pp[0].nombre}];n.nombre='';}else n.nombre=nm===pp.map(q=>q.nombre||q.hex).join(' + ')?'':nm;
    L.items[L.items.indexOf(old)]=n;id=old.id;}
   else{if(!w._sel.length){err(w,'Elige al menos un color.');return false;}id=nid();L.items.push({id,partes:w._sel.map(c=>({hex:c.hex,nombre:c.nombre})),nombre:'',nivel:niv,nota:val(w,'cNota'),...(rank?{rank}:{})});}
   if(rk)normRanks(L.items);S.hl='c|'+id;L.commit();},
  onDel:()=>confirmar(`¿Quitar ${cName(old)}?`,'Se quita de tus colores.','Quitar',()=>{L.items.splice(L.items.indexOf(old),1);if(rk)normRanks(L.items);L.commit();})});}

/* ---------- tutorials linked to store / theme links ---------- */
function tutModal(bind,i,dd){const T=bindTarget(bind);if(!T)return;const row=T.arr()[i];if(!row)return;
 const old=tutOf(row),nm=row.nombre||(url(row.url)?plat(row.url).n:'este link');let sq=0;
 const mk=x=>({sub:(x&&x.sub)||'',desc:(x&&x.desc)||'',imgs:(x&&Array.isArray(x.imgs)?x.imgs:[]).filter(m=>m&&m.r).map(m=>({...m})),_id:++sq,_up:0});
 const st={pasos:dd&&Array.isArray(dd.pasos)&&dd.pasos.length?dd.pasos.map(mk):old?old.pasos.map(mk):[mk()]};
 const imH=(x,k)=>`${x.imgs.map((m,j)=>`<span class="tuth"><img src="${esc(src(m.r))}" alt="Imagen ${j+1} del paso ${k+1}"><button type="button" class="x" data-timx="${j}" aria-label="Quitar imagen ${j+1} del paso ${k+1}">${ico('ti-x')}</button></span>`).join('')}${'<span class="tuth ld">Subiendo…</span>'.repeat(x._up)}${S.assets?`<label class="b sm">${ico('ti-photo-plus')} Agregar imagen<input type="file" accept="image/*" multiple hidden data-tfile></label>`:''}`;
 const stepH=(x,k,n)=>`<section class="tus1" data-k="${k}" aria-label="Paso ${k+1}"><div class="tush"><b>Paso ${k+1}</b><span class="sp"></span><button type="button" class="ib" data-tmv="-1" aria-label="Subir el paso ${k+1}"${k===0?' disabled':''}>${ico('ti-arrow-up')}</button><button type="button" class="ib" data-tmv="1" aria-label="Bajar el paso ${k+1}"${k===n-1?' disabled':''}>${ico('ti-arrow-down')}</button><button type="button" class="ib" data-tdel aria-label="Borrar el paso ${k+1}"${n===1?' disabled':''}>${ico('ti-trash')}</button></div><label class="f"><span>Subtítulo (opcional)</span><input data-tf="sub" value="${esc(x.sub)}" maxlength="90" placeholder="Ej. Busca el juego en la tienda"></label><label class="f"><span>Descripción del paso</span><textarea data-tf="desc" rows="3" placeholder="Explica qué hay que hacer en este paso.">${esc(x.desc)}</textarea></label><div class="f"><span>Imágenes (opcional)</span><small class="hint">Por ejemplo, capturas de pantalla. También puedes pegarlas con Ctrl+V mientras escribes en este paso, o arrastrarlas aquí. Tus amigos las verán de su tamaño real.</small><div class="tuim">${imH(x,k)}</div></div></section>`;
 modal({t:old?'Editar tutorial':'Nuevo tutorial',wide:true,ok:'Guardar tutorial',del:old?'Borrar tutorial':'',focus:'#tuTit',
  body:`<p class="hint" style="margin:0 0 14px">Explica paso a paso cómo comprar o regalar en <b>${esc(nm)}</b>. Tus amigos lo abrirán con el ícono <b>?</b> que aparece junto al link.</p><label class="f"><span>Título del tutorial</span><input id="tuTit" maxlength="90" value="${esc(dd?dd.titulo||'':old?old.titulo:'')}" placeholder="Ej. Cómo regalarme un juego en Steam sin crear cuenta"></label><div class="tus" id="tuSteps"></div><button type="button" class="b addb tuadd" data-tadd>${ico('ti-plus')} Agregar paso</button>`,
  draft:{meta:{k:'tut',pid:S.v.id,tab:S.v.tab||'general',bind,i},get:w=>{if(w._tsync)w._tsync();return {titulo:val(w,'tuTit'),pasos:st.pasos.map(x=>({sub:x.sub,desc:x.desc,imgs:x.imgs.map(m=>({...m}))}))};}},
  mount:w=>{const box=$('#tuSteps',w);
   const sync=()=>$$('.tus1',box).forEach(el=>{const x=st.pasos[+el.dataset.k];if(!x)return;x.sub=$('[data-tf=sub]',el).value;x.desc=$('[data-tf=desc]',el).value;});
   const all=()=>{box.innerHTML=st.pasos.map((x,k)=>stepH(x,k,st.pasos.length)).join('');};
   const imgs=x=>{const k=st.pasos.indexOf(x),el=k<0?null:$(`.tus1[data-k="${k}"] .tuim`,box);if(el)el.innerHTML=imH(x,k);};
   w._tsync=sync;all();
   w.addEventListener('click',e=>{const t=e.target;if(t.closest('[data-tadd],[data-tmv],[data-tdel],[data-timx]'))e.stopPropagation();
    if(t.closest('[data-tadd]')){sync();st.pasos.push(mk());all();const l=$$('.tus1',box).at(-1);if(l){l.scrollIntoView({block:'nearest',behavior:'smooth'});$('[data-tf=sub]',l).focus({preventScroll:true});}return;}
    const el=t.closest('.tus1');if(!el)return;const k=+el.dataset.k;
    const mv=t.closest('[data-tmv]');if(mv){sync();const j=k+ +mv.dataset.tmv;if(j<0||j>=st.pasos.length)return;[st.pasos[k],st.pasos[j]]=[st.pasos[j],st.pasos[k]];all();const f=$(`.tus1[data-k="${j}"] [data-tmv="${mv.dataset.tmv}"]`,box);(f&&!f.disabled?f:$(`.tus1[data-k="${j}"] [data-tf=sub]`,box)).focus();return;}
    if(t.closest('[data-tdel]')){if(st.pasos.length<2)return;sync();st.pasos.splice(k,1);all();return;}
    const ix=t.closest('[data-timx]');if(ix){const x=st.pasos[k];x.imgs.splice(+ix.dataset.timx,1);imgs(x);}});
   const addF=(x,fl)=>{fl.forEach(q=>{x._up++;const pr=toRefD(q).then(m=>{x.imgs.push(m);}).catch(upErr).finally(()=>{x._up--;w._ups.delete(pr);imgs(x);});w._ups.add(pr);});imgs(x);};
   const imgFiles=l=>[...(l||[])].filter(q=>q.type&&q.type.startsWith('image/'));
   let lastId=0;w.addEventListener('focusin',e=>{const el=e.target.closest&&e.target.closest('.tus1');if(el&&st.pasos[+el.dataset.k])lastId=st.pasos[+el.dataset.k]._id;});
   w.addEventListener('change',e=>{const f=e.target.closest('[data-tfile]');if(!f)return;const x=st.pasos[+f.closest('.tus1').dataset.k],fl=imgFiles(f.files);f.value='';if(x&&fl.length)addF(x,fl);});
   w.addEventListener('paste',e=>{if(!S.assets)return;const fl=imgFiles(e.clipboardData&&e.clipboardData.files);if(!fl.length)return;e.preventDefault();const a=document.activeElement,el=a&&a.closest&&a.closest('.tus1'),x=(el&&st.pasos[+el.dataset.k])||st.pasos.find(q=>q._id===lastId)||st.pasos[st.pasos.length-1];if(!x)return;addF(x,fl);const k=st.pasos.indexOf(x),im=$(`.tus1[data-k="${k}"] .tuim`,box);if(im)im.scrollIntoView({block:'nearest'});});
   box.addEventListener('dragover',e=>{const el=e.target.closest('.tus1');if(!el||!e.dataTransfer||![...e.dataTransfer.types].includes('Files'))return;e.preventDefault();$$('.tus1.drop',box).forEach(q=>q!==el&&q.classList.remove('drop'));el.classList.add('drop');});
   box.addEventListener('dragleave',e=>{const el=e.target.closest('.tus1');if(el&&!(e.relatedTarget&&el.contains(e.relatedTarget)))el.classList.remove('drop');});
   box.addEventListener('drop',e=>{const el=e.target.closest('.tus1');if(!el)return;el.classList.remove('drop');const fl=imgFiles(e.dataTransfer&&e.dataTransfer.files);if(!fl.length||!S.assets)return;e.preventDefault();const x=st.pasos[+el.dataset.k];if(x)addF(x,fl);});},
  onOk:w=>{w._tsync();const tit=val(w,'tuTit');if(!tit){err(w,'Ponle un título al tutorial.');$('#tuTit',w).focus();return false;}
   const pasos=st.pasos.map(x=>({sub:x.sub.trim(),desc:x.desc.trim(),imgs:x.imgs.map(m=>({r:m.r,w:m.w||0,h:m.h||0}))})).filter(x=>x.sub||x.desc||x.imgs.length);
   if(!pasos.length){err(w,'Agrega al menos un paso con descripción o imagen.');return false;}
   const T2=bindTarget(bind);if(!T2)return;const a=T2.arr();if(!a[i])return;a[i].tut={titulo:tit,pasos};T2.save(false);toast('Tutorial listo. Se guarda al tocar "Guardar cambios".',3800);},
  onDel:()=>confirmar('¿Borrar este tutorial?','Tus amigos ya no lo verán junto al link.','Borrar tutorial',()=>{const T2=bindTarget(bind);if(!T2)return;const a=T2.arr();if(a[i]){delete a[i].tut;T2.save(false);}})});}
function tutView(x){const t=tutOf(x);if(!t)return;const pl=plat(x.url),u=url(x.url),nm=x.nombre||pl.n;
 modal({t:t.titulo||'Tutorial',wide:true,noOk:true,noFoot:true,body:`<div class="tuv"><p class="hint" style="margin:0">${ico(pl.i)} Tutorial para ${esc(nm)}</p>${t.pasos.map((q,k)=>`<section class="tuvs"><div class="tuvh"><span class="tun">Paso ${k+1}</span>${q.sub?`<h4>${esc(q.sub)}</h4>`:''}</div>${q.desc?`<p class="pre">${esc(q.desc)}</p>`:''}${(q.imgs||[]).filter(m=>m&&src(m.r)).map((m,j)=>`<img src="${esc(src(m.r))}" alt="Imagen ${j+1} del paso ${k+1}" loading="lazy"${m.w&&m.h?` width="${+m.w}" height="${+m.h}"`:''}>`).join('')}</section>`).join('')}${u?`<a class="b p tugo" href="${esc(u)}" target="_blank" rel="noopener">${ico('ti-external-link')} Ir a ${esc(nm)}</a>`:''}</div>`});}

/* ---------- modals: sections & blocks ---------- */
const mkBlock=(tp,ti,ex)=>({id:nid(),tipo:tp,titulo:ti,items:[],...(tp==='tier'?{modo:'niveles'}:{}),...(tp==='notas'?{texto:''}:{}),...(tp==='texto'?{estilo:'tarjetas',fotos:'grid'}:{}),...(ex||{})});
function secModal(){const p=PF(S.v.id);if(!p)return;
 const body=`<div class="f"><span>Elige una plantilla</span><small class="hint">Puedes cambiar todo después: título, fondo, bloques y datos.</small><div class="tpl">${PLANT.map((t,i)=>`<label class="opt tp"><input type="radio" name="tpl" value="${t.k}" ${i===0?'checked':''}>${ico(t.i)}<b>${t.n}</b><small>${t.b.map(x=>BL[x[0]][0]).join(' · ')||'Sin bloques'}</small></label>`).join('')}</div></div>`;
 modal({t:'Nueva sección',body,ok:'Crear sección',wide:true,focus:'#sTit',footRow:`<label class="f"><span>Título de la sección</span><input id="sTit" placeholder="Ej. Stranger Things, BTS, Pokémon…" value=""></label>`,
  mount:w=>{const s=$('#sTit',w);s.addEventListener('input',()=>{s.dataset.t=1;err(w,'');});w.addEventListener('change',e=>{if(e.target.name!=='tpl')return;const t=PLANT.find(x=>x.k===e.target.value);if(!s.dataset.t)s.value=t&&!['fan','blanco'].includes(t.k)?t.n:'';if(!s.value)s.focus({preventScroll:true});});},
  onOk:w=>{const t=PLANT.find(x=>x.k===($('input[name=tpl]:checked',w)||{}).value)||PLANT[0],tit=val(w,'sTit');if(!tit){err(w,'Escribe el título de la sección.');$('#sTit',w).focus();return false;}
   const l=secList(p.id),id=nid();
   putSec(p.id,{id,titulo:tit,icono:t.i,orden:(l.length?(l[l.length-1].orden||l.length):0)+1,prodOv:{},portada:'',color:'',desc:'',etiquetas:[],links:[],...(t.x||{}),bloques:t.b.map(([tp,ti,ex])=>mkBlock(tp,ti,ex))});
   S.v={...S.v,tab:id};hPush();draw();scrollTo(0,0);}});}
function blkModal(){const p=PF(S.v.id),sec=clone(curSec());if(!p||!sec)return;sec.bloques=sec.bloques||[];
 const body=`<div class="f"><span>Tipo de bloque</span><div class="tpl">${Object.entries(BL).map(([k,[n,i,d]],j)=>`<label class="opt tp"><input type="radio" name="bTip" value="${k}" ${j===0?'checked':''}>${ico(i)}<b>${n}</b><small>${d}</small></label>`).join('')}</div></div>`;
 modal({t:'Agregar bloque',body,ok:'Agregar',wide:true,focus:'#bTit',footRow:`<label class="f"><span>Título del bloque (opcional)</span><input id="bTit" placeholder="Ej. Personajes favoritos"></label>`,
  onOk:w=>{const t=($('input[name=bTip]:checked',w)||{}).value||'galeria';const nb=mkBlock(t,val(w,'bTit')||BL[t][0]);sec.bloques.push(nb);putSec(p.id,sec);}});}
function fPrecio(id,x,noLbl){const p=precioOf(x)||{};let m=p.monto!=null?p.monto:(p.txt?parseFloat(p.txt.replace(/[^\d.]/g,'')):'');if(m!==''&&!Number.isFinite(m))m='';const mon=p.moneda||lastMon();
 return `<div class="f">${noLbl?'':'<span>Precio (opcional)</span>'}<small class="hint">En cualquier moneda; no se convierte.</small><div class="prow"><input id="${id}M" type="number" inputmode="decimal" min="0" step="any" value="${esc(m)}" placeholder="Ej. 250" aria-label="Precio"><select id="${id}C" aria-label="Moneda">${MON.map(([c,n])=>`<option value="${c}" ${c===mon?'selected':''}>${c} · ${n}</option>`).join('')}</select></div><div class="prow2"><label class="chk"><input type="checkbox" id="${id}A" ${p.aprox?'checked':''}> Aproximado (~)</label><label class="chk"><input type="checkbox" id="${id}E" ${p.envio?'checked':''}> + envío</label></div></div>`;}
const prRow=p=>{p=p||{};const mon=p.moneda||lastMon();return `<div class="prw"><div class="prow"><input type="number" inputmode="decimal" min="0" step="any" data-pk="monto" value="${esc(p.monto!=null?p.monto:'')}" placeholder="Ej. 250" aria-label="Precio"><select data-pk="moneda" aria-label="Moneda">${MON.map(([c,n])=>`<option value="${c}" ${c===mon?'selected':''}>${c} · ${n}</option>`).join('')}</select><button type="button" class="ib" data-prx aria-label="Quitar este precio">${ico('ti-x')}</button></div><div class="prow3"><input data-pk="tienda" value="${esc(p.tienda||'')}" placeholder="Tienda (opcional)" aria-label="Tienda (opcional)" maxlength="60"><label class="pdi"><input type="number" inputmode="numeric" min="1" max="99" step="1" data-pk="desc" value="${p.desc?p.desc:''}" placeholder="0" aria-label="Descuento en porcentaje (opcional)"><span>% de descuento</span></label></div><div class="prow2"><label class="chk"><input type="checkbox" data-pk="aprox" ${p.aprox?'checked':''}> Aproximado (~)</label><label class="chk"><input type="checkbox" data-pk="envio" ${p.envio?'checked':''}> + envío</label></div></div>`;};
function fPrecios(x,lbl){const l=Array.isArray(x._prRaw)?x._prRaw:preciosOf(x).map(p=>p.txt?{monto:parseFloat(p.txt.replace(/[^\d.]/g,''))||''}:p);
 return `<div class="f">${lbl?'<span>Precio (opcional)</span>':''}<small class="hint">Puedes poner varios: de distintas tiendas, o el normal y el de oferta. En cualquier moneda; no se convierte.</small><div class="prl2" id="prL">${(l.length?l:[{}]).map(prRow).join('')}</div><button type="button" class="b sm" id="prAdd" style="justify-self:start">${ico('ti-plus')} Agregar otro precio</button></div>
 <label class="f"><span>Etiqueta de descuento (opcional)</span><small class="hint">Para que tus amigos sepan que conviene buscarlo en oferta. Ej. 40% o "En las rebajas de Steam".</small><input id="fDesc" value="${esc(x.descuento||'')}" placeholder="Ej. 40%" maxlength="60"></label>`;}
function wirePrecios(w){const L=$('#prL',w);if(!L)return;$('#prAdd',w).onclick=()=>{L.insertAdjacentHTML('beforeend',prRow({}));const r=$$('.prw',L).at(-1);$('[data-pk=monto]',r).focus();};
 L.addEventListener('click',e=>{const x=e.target.closest('[data-prx]');if(!x)return;e.stopPropagation();const r=x.closest('.prw');if($$('.prw',L).length>1)r.remove();else $$('input',r).forEach(i=>{if(i.type==='checkbox')i.checked=false;else i.value='';});});}
function readPrecios(w){const out=[];for(const r of $$('#prL .prw',w)){const g=k=>$(`[data-pk="${k}"]`,r),v=g('monto').value.trim(),t=g('tienda').value.trim(),dv=g('desc').value.trim();
  if(g('monto').validity&&g('monto').validity.badInput)return {err:'Escribe los precios solo con números.'};
  if(!v&&!t&&!dv)continue;if(!v)return {err:'A un precio le falta el monto. Escríbelo o quita esa fila.'};const m=Number(v);if(!Number.isFinite(m)||m<0)return {err:'Escribe los precios solo con números.'};
  let d=0;if(dv){d=Math.round(Number(dv));if(!(d>0&&d<100))return {err:'El descuento va de 1 a 99 %.'};}
  const moneda=g('moneda').value||'MXN';try{localStorage.setItem('regalos.moneda',moneda);}catch(e){}
  out.push({monto:m,moneda,aprox:g('aprox').checked,envio:g('envio').checked,...(t?{tienda:t}:{}),...(d?{desc:d}:{})});}
 return {list:out};}
function readPrecio(w,id){const el=$('#'+id+'M',w);if(!el)return undefined;const v=el.value.trim();if(!v)return el.validity&&el.validity.badInput?null:'';const m=Number(v);if(!Number.isFinite(m)||m<0)return null;const moneda=val(w,id+'C')||'MXN';try{localStorage.setItem('regalos.moneda',moneda);}catch(e){}return {monto:m,moneda,aprox:$('#'+id+'A',w).checked,envio:$('#'+id+'E',w).checked};}
const fTags=()=>`<div class="f"><span>Categorías</span><small class="hint">¿Qué tipo de producto es? Así tus amigos lo relacionan con tus gustos de productos.</small><div class="tagbox"><span class="tagl" id="tgL"></span><button type="button" class="tagadd" id="tgAdd" aria-label="Agregar categoría" aria-expanded="false">${ico('ti-plus')}</button></div><div class="tagmenu" id="tgM" hidden><input id="tgQ" type="search" placeholder="Buscar o crear una categoría…" aria-label="Buscar categoría" autocomplete="off"><div class="tagopts" id="tgO"></div></div></div>`;
function wireTags(w,p,cur,nw){const L=$('#tgL',w),M=$('#tgM',w),Qi=$('#tgQ',w),O=$('#tgO',w),B=$('#tgAdd',w);if(!L||!p)return;w._tags=[...cur];w._new=Array.isArray(nw)?nw.filter(e=>e&&e.k).map(e=>({...e})):[];
 const all=()=>[...prodAll(p),...w._new.map(e=>({k:e.k,n:e.n,i:'ti-sparkles'}))],info=k=>all().find(e=>e.k===k);
 const drawL=()=>{L.innerHTML=w._tags.map(k=>{const it=info(k);return it?`<span class="tag">${ico(it.i)} ${esc(it.n)}<button type="button" class="x" data-tx="${esc(k)}" aria-label="Quitar ${esc(it.n)}">${ico('ti-x')}</button></span>`:'';}).join('')||'<span class="mu" style="font-size:14px">Sin categorías</span>';};
 const drawO=()=>{const raw=Qi.value.trim(),q=norm(raw),l=all().filter(x=>!w._tags.includes(x.k)&&(!q||norm(x.n).includes(q))).slice(0,40),exact=all().some(x=>norm(x.n)===q);
  O.innerHTML=(l.map(x=>`<button type="button" class="topt" data-tk="${esc(x.k)}">${ico(x.i)} ${esc(x.n)}</button>`).join('')+(q&&!exact?`<button type="button" class="topt new" data-tn="1">${ico('ti-plus')} Crear "${esc(raw)}"</button>`:''))||'<p class="mu" style="margin:6px;font-size:14px">No hay más categorías.</p>';};
 const open=v=>{M.hidden=!v;B.setAttribute('aria-expanded',String(v));if(v){Qi.value='';drawO();Qi.focus({preventScroll:true});}};
 B.onclick=()=>open(M.hidden);Qi.addEventListener('input',drawO);
 Qi.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();e.stopPropagation();open(false);B.focus();}else if(e.key==='Enter'){e.preventDefault();const f=$('.topt',O);if(f)f.click();}});
 O.addEventListener('click',e=>{const t=e.target.closest('[data-tk]'),n=e.target.closest('[data-tn]');if(t)w._tags.push(t.dataset.tk);else if(n){const name=Qi.value.trim();if(!name)return;const k='x-'+nid();w._new.push({k,n:name});w._tags.push(k);}else return;Qi.value='';drawL();drawO();Qi.focus({preventScroll:true});});
 L.addEventListener('click',e=>{const x=e.target.closest('[data-tx]');if(x){w._tags=w._tags.filter(k=>k!==x.dataset.tx);drawL();if(!M.hidden)drawO();}});
 w.addEventListener('click',e=>{if(M.hidden)return;const path=e.composedPath();if(path.includes(M)||path.includes(B))return;open(false);});
 drawL();}
function varModal(v,cb){const x=v||{};
 modal({t:v?'Editar versión específica':'Agregar versión específica',ok:v?'Guardar':'Agregar',body:`<p class="hint">Una marca, sabor, forma o edición exacta que prefieres.</p>${fImg('vImg','Foto (opcional)',x.img,x.imgPos,'1/1')}${fText('vNom','¿Qué es?',x.nombre,'Ej. Ositos sabor mango')}${fText('vDet','Detalles (opcional)',x.detalle,'Marca, sabor, forma, tamaño…')}${fPrecio('vPr',x)}${fText('vLug','Dónde lo encuentran (opcional)',x.lugar,'Ej. La dulcería del centro')}${fText('vUrl','Link (opcional)',x.url,'https://…','url')}`,
  onOk:w=>{const n=val(w,'vNom'),img=imgVal(w,'vImg'),u=fixUrl(val(w,'vUrl'));if(!n&&!img){err(w,'Escribe qué es o agrega una foto.');return false;}if(u&&!url(u)){err(w,'El link debe empezar con https://');return false;}const pr=readPrecio(w,'vPr');if(pr===null){err(w,'Escribe el precio solo con números.');return false;}cb({id:x.id||nid(),nombre:n,img,imgPos:posVal(w,'vImg'),detalle:val(w,'vDet'),lugar:val(w,'vLug'),url:u,precio:pr||''});}});}
function itemModal(bid,iid,pre,dd){const L=listFor(bid);if(!L)return;const b=L.b,old=iid?L.items.find(x=>x.id===iid):null;if(iid&&!old)return;const x=old||{},xv=dd?{...x,...dd}:x;
 const T=b.tipo,tier=T==='tier',rk=tier&&b.modo==='ranking',ficha=tier||T==='galeria',mot=bid==='m';if(rk)normRanks(L.items);
 const mx=rk?maxRank(L.items):0,ph=mot?'Ej. Zorros, fresas, estrellas…':T==='galeria'?'Título de la película, serie, álbum o playlist…':tier?'Personaje, artista, sabor, aroma…':'Ej. Llavero de su personaje favorito';
 const no0=tier&&xv.nivel==='nomegusta',asp=T==='galeria'&&!sqOf(b)?'2/3':'1/1';
 let body=fImg('fImg',T==='galeria'?'Portada o foto':'Foto',xv.img,xv.imgPos,asp)+fText('fNom','Nombre',xv.nombre,ph);
 if(ficha){body+=fText('fDe','Hecho por / Pertenece a (opcional)',xv.de,T==='galeria'?'Ej. autor, artista, director, estudio o saga':'Ej. artista, serie, película o videojuego','text','Por ejemplo, el artista de una canción, el autor de un libro o la serie de un personaje. Se ve en gris debajo del nombre.');
  body+=`<details class="f"${xv.imgH||(xv.fotos||[]).length?' open':''}><summary>Más imágenes</summary><section class="subb" aria-labelledby="hImgH"><h4 id="hImgH">${ico('ti-rectangle')} Imagen horizontal <small>(opcional)</small></h4><small class="hint">Se ve al abrir la ficha y en la vista rápida. Si no pones una, se usa la principal.</small>${fImg('fImgH','',xv.imgH,xv.imgHPos,'16/9')}<label class="chk hfull"><input type="checkbox" id="fImgHFull"${xv.imgHFull?' checked':''}> Mostrar la imagen completa, sin recortar</label><small class="hint hfull">Si no lo marcas, se muestra recortada a horizontal, como la ajustes con "Ajustar encuadre".</small></section><section class="subb" aria-labelledby="hGal"><h4 id="hGal">${ico('ti-slideshow')} Más imágenes para el slideshow</h4><small class="hint">Capturas, escenas o fotos extra (hasta 8). Se muestran completas, después de la imagen principal y en el orden de los números. Súbelas, arrástralas aquí, o haz clic en el recuadro y pégalas con Ctrl+V. Para cambiar el orden, arrastra una imagen (en celular, mantenla presionada y luego arrástrala).</small><div class="glr" id="fGal" tabindex="0" aria-label="Más imágenes para el slideshow"></div></section></details>`;}
 let pr0=/^r(\d+)$/.exec(pre||''),rk0=old?(no0?'no':String(xv.rank||'new')):pre==='nomegusta'?'no':pr0&&+pr0[1]<=mx?pr0[1]:'new',lv0=old?lvOf(xv):LV.includes(pre)?pre:'encanta';
 if(tier)body+=rk?`<div class="f"><span>Lugar</span><small class="hint">Varios pueden compartir el mismo lugar.</small>${rankPick('fLv',mx,rk0)}</div>`:`<div class="f"><span>Nivel</span>${lvPick('fLv',lv0)}</div>`;
 if(!mot)body+=fTags();
 if(T==='deseos')body+=fText('fUrl','Link de la tienda (opcional)',xv.link,'https://…','url','La página donde se puede comprar.')+fPrecios(xv,true)+fSel('fPri','Prioridad',[['','Sin prioridad'],...PRI],xv.prioridad||'')+fArea('fNota','Nota (opcional)',xv.nota,'Color, modelo, talla…',2);
 if(ficha){body+=`<label class="f"><span id="fPorL">${no0||(!old&&pre==='nomegusta')?'¿Por qué no me gusta?':'¿Por qué me gusta?'}</span><textarea id="fNota" rows="2" placeholder="Opcional">${esc(xv.nota)}</textarea></label><label class="f" id="fPerW"${no0||(!old&&pre==='nomegusta')?' hidden':''}><span>¿Hay algo que no me convence?</span><small class="hint">Si hay algo, escríbelo; si no, déjalo vacío.</small><textarea id="fPer" rows="2" placeholder="Opcional">${esc(xv.peros)}</textarea></label>`;
  if(!mot)body+=`<details class="f"${(xv._prRaw||[]).length||preciosOf(xv).length||xv.descuento?' open':''}><summary>Precio y descuento</summary>${fPrecios(xv)}</details>`;
  const ls=xv._lRaw||linksOf(xv);body+=`<details class="f"${ls.length?' open':''}><summary>Para conocerlo mejor</summary><p class="hint" style="margin:0">Links a su canal, música, redes o videos (Spotify, YouTube, Instagram…). No son para comprar: sirven para que tus amigos conozcan lo que te gusta.</p>${rowsBox('rL',LCOLS,ls.length?ls:[{}],'Agregar link')}</details>`;}
 {const dn=xv._dRaw||dondeOf(xv,T);body+=`<details class="f"${dn.length?' open':''}><summary>Dónde comprarlo</summary><p class="hint" style="margin:0">Tiendas en línea o físicas. Pon el link, o describe el lugar si no tiene página.</p>${rowsBox('rD',DCOLS,dn.length?dn:[{}],'Agregar lugar')}</details>`;}
 if(ficha)body+=`<details class="f"${(xv.vars||[]).length?' open':''}><summary>Versiones específicas</summary><p class="hint" style="margin:0">Si prefieres una marca, sabor, forma o edición exacta, agrégala aquí. Ej. en "Gomitas": ositos sabor mango de la marca X.</p><div class="vlist" id="vL"></div><button type="button" class="b sm" id="vAdd" style="justify-self:start">${ico('ti-plus')} Agregar versión</button></details>`;
 if(old)body+=`<div class="row" style="margin:0"><button type="button" class="b sm" data-mv="-1">${ico('ti-arrow-left')} Mover antes</button><button type="button" class="b sm" data-mv="1">Mover después ${ico('ti-arrow-right')}</button></div>`;
 modal({t:old?'Editar':'Agregar a '+(b.titulo||BL[T][0]),body,del:old?'Eliminar':'',ok:old?'Guardar':'Agregar',
  draft:{meta:{k:'item',pid:S.v.id,tab:S.v.tab||'general',bid,iid:iid||null},get:w=>{const d={nombre:val(w,'fNom'),img:imgVal(w,'fImg'),imgPos:posVal(w,'fImg')};
   if(tier){const v=$('#fLv',w).dataset.v;if(rk){if(v==='no'){d.nivel='nomegusta';d.rank=0;}else{d.nivel=x.nivel&&x.nivel!=='nomegusta'?x.nivel:'sinpref';d.rank=v==='new'?0:+v;}d._pre=v==='no'?'nomegusta':v==='new'?'':'r'+v;}else{d.nivel=v;d._pre=v;}}
   if(T==='deseos'){d.link=val(w,'fUrl');d.prioridad=val(w,'fPri');d.nota=val(w,'fNota');}
   if($('#prL',w)){d._prRaw=$$('#prL .prw',w).map(r=>{const g=k=>$(`[data-pk="${k}"]`,r);return {monto:g('monto').value.trim(),moneda:g('moneda').value,tienda:g('tienda').value,desc:g('desc').value,aprox:g('aprox').checked,envio:g('envio').checked};}).filter(p=>p.monto||String(p.tienda).trim()||String(p.desc).trim());d.descuento=val(w,'fDesc');}
   if(w._tags){d.cats=[...w._tags];d._new=w._new||[];}
   if(ficha){d.de=val(w,'fDe');d.imgH=imgVal(w,'fImgH');d.imgHPos=posVal(w,'fImgH');d.imgHFull=!!$('#fImgHFull',w)?.checked;d.fotos=(w._gal||[]).map(f=>({img:f.img}));d.nota=val(w,'fNota');d.peros=val(w,'fPer');d._lRaw=rawRows(w,'rL');d.vars=w._vars||[];}
   d._dRaw=rawRows(w,'rD');return d;}},
  mount:w=>{wireRows(w,{rL:LCOLS,rD:DCOLS});if(!mot)wireTags(w,PF(S.v.id),xv.cats||[],xv._new);wirePrecios(w);if(ficha){wireGal(w,xv.fotos||[]);const hf=$('#fImgHFull',w),fh=$('.imf[data-img="fImgH"]',w);if(hf&&fh){const t=()=>fh.classList.toggle('whole',hf.checked);hf.addEventListener('change',t);t();}}
   $$('[data-mv]',w).forEach(bt=>bt.onclick=()=>{const i=L.items.indexOf(old),j=i+ +bt.dataset.mv;if(i<0||j<0||j>=L.items.length)return;[L.items[i],L.items[j]]=[L.items[j],L.items[i]];L.commit();toast('Movido');});
   const lv=$('#fLv',w);if(lv)lv.addEventListener('change',()=>{const no=lv.dataset.v==='no'||lv.dataset.v==='nomegusta';const l=$('#fPorL',w);if(l)l.textContent=no?'¿Por qué no me gusta?':'¿Por qué me gusta?';const pw=$('#fPerW',w);if(pw)pw.hidden=no;});
   if(ficha){w._vars=clone(xv.vars||[]);const vl=$('#vL',w);
    const dv=()=>{vl.innerHTML=w._vars.map((v,i)=>`<div class="vrow"><span class="vim">${src(v.img)?imgTag(v.img,v.imgPos):ico('ti-photo')}</span><span style="flex:1"><b>${esc(v.nombre||'Sin nombre')}</b>${v.detalle||fmtPrecio(v)?`<small class="mu" style="display:block">${esc([v.detalle,fmtPrecio(v)].filter(Boolean).join(' · '))}</small>`:''}</span><button type="button" class="ib" data-ve="${i}" aria-label="Editar">${ico('ti-pencil')}</button><button type="button" class="ib" data-vd="${i}" aria-label="Quitar">${ico('ti-x')}</button></div>`).join('');};
    dv();$('#vAdd',w).onclick=()=>varModal(null,v=>{w._vars.push(v);dv();});
    vl.addEventListener('click',e=>{const ed=e.target.closest('[data-ve]'),dl=e.target.closest('[data-vd]');if(ed){const i=+ed.dataset.ve;varModal(w._vars[i],v=>{w._vars[i]=v;dv();});}if(dl){w._vars.splice(+dl.dataset.vd,1);dv();}});}},
  onOk:w=>{const n={...x,id:x.id||nid(),nombre:val(w,'fNom'),img:imgVal(w,'fImg'),imgPos:posVal(w,'fImg')};
   if(!n.nombre&&!n.img){err(w,'Escribe un nombre o agrega una foto.');return false;}
   if(T==='deseos'){const u=fixUrl(val(w,'fUrl'));if(u&&!url(u)){err(w,'El link de la tienda debe empezar con https://');return false;}n.link=u;n.prioridad=val(w,'fPri');n.nota=val(w,'fNota');}
   if(tier){const v=$('#fLv',w).dataset.v;if(rk){if(v==='no'){n.nivel='nomegusta';delete n.rank;}else{n.nivel=x.nivel&&x.nivel!=='nomegusta'?lvOf(x):'sinpref';n.rank=v==='new'?mx+1:+v;}}else n.nivel=v;}
   if($('#prL',w)){const r=readPrecios(w);if(r.err){err(w,r.err);return false;}n.precios=r.list;const lo=precioOf({precios:r.list});n.precio=lo?{monto:lo.monto,moneda:lo.moneda,aprox:lo.aprox,envio:lo.envio}:'';n.descuento=val(w,'fDesc');}
   if(w._tags)n.cats=w._tags.filter(k=>pInfo(PF(S.v.id),k)||w._new.some(e=>e.k===k));
   if(ficha){n.de=val(w,'fDe');n.imgH=imgVal(w,'fImgH');n.imgHPos=posVal(w,'fImgH');if($('#fImgHFull',w)?.checked)n.imgHFull=true;else delete n.imgHFull;n.fotos=(w._gal||[]).map(f=>({img:f.img}));n.nota=val(w,'fNota');n.peros=tier&&n.nivel==='nomegusta'?'':val(w,'fPer');const r=readRows(w,'rL','url');if(r.bad){err(w,'Los links de "Para conocerlo mejor" deben empezar con https://');return false;}n.links=r.rows;n.vars=w._vars||[];delete n.link;}
   {const r=readRows(w,'rD','url');if(r.bad){err(w,'Los links de "Dónde comprarlo" deben empezar con https://');return false;}n.donde=r.rows;}
   if(old)L.items[L.items.indexOf(old)]=n;else L.items.push(n);if(rk)normRanks(L.items);S.hl=bid+'|'+n.id;L.commit();
   const nw=(w._new||[]).filter(e=>(n.cats||[]).includes(e.k));if(nw.length){const pp=cleanPerfil(clone(PF(S.v.id)));pp.prodExtra.push(...nw);putPerfil(pp);}},
  onDel:()=>confirmar(`¿Eliminar "${x.nombre||'este elemento'}"?`,'No se puede deshacer.','Eliminar',()=>{L.items.splice(L.items.indexOf(old),1);if(rk)normRanks(L.items);L.commit();})});}

function wireGal(w,fotos,mx=8){w._gal=fotos.filter(f=>f&&typeof f.img==='string'&&f.img.startsWith('a:')).map(f=>({img:f.img}));const gl=$('#fGal',w);if(!gl)return;
 const dg=()=>{gl.innerHTML=w._gal.map((f,i)=>{const u=src(f.img);return `<span class="gli" tabindex="0" aria-label="Imagen ${i+1} de ${w._gal.length}. Para cambiar el orden, arrástrala o usa las flechas del teclado."><img data-ref="${esc(f.img)}"${u?` src="${esc(u)}"`:''} alt="" draggable="false"><span class="gln" aria-hidden="true">${i+1}</span><button type="button" class="ib" data-gx="${i}" aria-label="Quitar imagen ${i+1}">${ico('ti-x')}</button></span>`;}).join('')+(w._gal.length<mx&&S.assets?`<label class="gla">${ico('ti-photo-plus')}<span>Agregar</span><input type="file" accept="image/*" multiple hidden></label>`:'');};
 const addG=async fl=>{const fs=[...fl].filter(f=>f.type&&f.type.startsWith('image/')).slice(0,mx-w._gal.length);if(!fs.length){if(w._gal.length>=mx)toast(`Ya hay ${mx} imágenes, el máximo.`);return;}const t=toast('Subiendo imagen…',0);
  try{for(const f of fs){const r=await toRef(f);w._gal.push({img:r});dg();}}catch(e){upErr(e);}finally{t.close();}};
 dg();gl.addEventListener('click',e=>{const x=e.target.closest('[data-gx]');if(x){e.stopPropagation();w._gal.splice(+x.dataset.gx,1);dg();gl.focus();}});
 gl.addEventListener('change',e=>{if(e.target.matches('input[type=file]')){e.stopPropagation();addG(e.target.files);e.target.value='';}});
 gl.addEventListener('paste',e=>{if(!S.assets)return;const fl=[...((e.clipboardData&&e.clipboardData.files)||[])];if(!fl.length)return;e.preventDefault();e.stopPropagation();addG(fl);});
 gl.addEventListener('dragover',e=>{if(S.assets&&e.dataTransfer&&[...e.dataTransfer.types].includes('Files')){e.preventDefault();gl.classList.add('drop');}});
 gl.addEventListener('dragleave',e=>{if(!gl.contains(e.relatedTarget))gl.classList.remove('drop');});
 gl.addEventListener('drop',e=>{gl.classList.remove('drop');const fl=e.dataTransfer&&e.dataTransfer.files;if(S.assets&&fl&&fl.length){e.preventDefault();e.stopPropagation();addG(fl);}});
 /* change the order: drag with the mouse, press and hold then drag with a finger, or arrow keys */
 gl.addEventListener('dragstart',e=>{if(e.target.closest('.gli'))e.preventDefault();});
 gl.addEventListener('contextmenu',e=>{if(D&&D.touch)e.preventDefault();});
 const items=()=>$$('.gli',gl);
 const mv=(a,b)=>{if(a===b||a<0||b<0||a>=w._gal.length||b>w._gal.length)return;const [f]=w._gal.splice(a,1);w._gal.splice(b,0,f);dg();gl.dispatchEvent(new Event('change',{bubbles:true}));};
 let D=null;
 const target=(x,y)=>{const its=items().filter(e=>e!==D.el);for(let k=0;k<its.length;k++){const r=its[k].getBoundingClientRect();if(y<r.top-4)return k;if(y<=r.bottom+4&&x<r.left+r.width/2)return k;}return its.length;};
 const mark=k=>{let m=$('.gmk',gl);if(!m){m=document.createElement('i');m.className='gmk';gl.append(m);}const its=items().filter(e=>e!==D.el),g=gl.getBoundingClientRect();if(!its.length){m.hidden=true;return;}m.hidden=false;
  const r=k<its.length?its[k].getBoundingClientRect():its.at(-1).getBoundingClientRect(),x=k<its.length?r.left-5:r.right+3;m.style.left=(x-g.left)+'px';m.style.top=(r.top-g.top)+'px';m.style.height=r.height+'px';};
 const begin=(x,y)=>{D.on=true;const r=D.el.getBoundingClientRect();D.dx=x-r.left;D.dy=y-r.top;const gh=D.el.cloneNode(true);gh.removeAttribute('tabindex');gh.classList.add('ghost');gh.style.width=r.width+'px';gh.style.height=r.height+'px';document.body.append(gh);D.gh=gh;D.el.classList.add('drg');if(D.touch&&navigator.vibrate)try{navigator.vibrate(15);}catch(e){}moveTo(x,y);};
 const moveTo=(x,y)=>{D.gh.style.left=(x-D.dx)+'px';D.gh.style.top=(y-D.dy)+'px';D.k=target(x,y);mark(D.k);};
 const finish=ok=>{const d=D;D=null;if(!d)return;clearTimeout(d.tm);removeEventListener('pointermove',pm);removeEventListener('pointerup',pu);if(!d.on)return;d.gh.remove();d.el.classList.remove('drg');const m=$('.gmk',gl);if(m)m.remove();if(ok&&d.k!=null){mv(d.a,d.k);const n=items()[Math.min(d.k,w._gal.length-1)];if(n)n.focus({preventScroll:true});}};
 const pm=e=>{if(!D||D.touch)return;if(!D.on){if(Math.hypot(e.clientX-D.x0,e.clientY-D.y0)>5)begin(e.clientX,e.clientY);return;}moveTo(e.clientX,e.clientY);};
 const pu=()=>finish(true);
 gl.addEventListener('pointerdown',e=>{if(e.pointerType!=='mouse'||e.button!==0||D)return;const el=e.target.closest('.gli');if(!el||e.target.closest('[data-gx]'))return;D={el,a:items().indexOf(el),x0:e.clientX,y0:e.clientY,on:false};addEventListener('pointermove',pm);addEventListener('pointerup',pu);});
 gl.addEventListener('touchstart',e=>{if(D||e.touches.length>1)return;const el=e.target.closest('.gli');if(!el||e.target.closest('[data-gx]'))return;const t=e.touches[0];D={el,a:items().indexOf(el),x0:t.clientX,y0:t.clientY,lx:t.clientX,ly:t.clientY,on:false,touch:true};D.tm=setTimeout(()=>{if(D&&!D.on){D.el.classList.add('lift');begin(D.lx,D.ly);}},350);},{passive:true});
 gl.addEventListener('touchmove',e=>{if(!D||!D.touch)return;const t=e.touches[0];D.lx=t.clientX;D.ly=t.clientY;if(!D.on){if(Math.hypot(t.clientX-D.x0,t.clientY-D.y0)>10){clearTimeout(D.tm);D=null;}return;}e.preventDefault();moveTo(t.clientX,t.clientY);},{passive:false});
 gl.addEventListener('touchend',e=>{if(!D||!D.touch)return;if(D.on)e.preventDefault();D.el.classList.remove('lift');finish(true);});
 gl.addEventListener('touchcancel',()=>{if(D&&D.touch){D.el.classList.remove('lift');finish(false);}});
 gl.addEventListener('keydown',e=>{const el=e.target.closest('.gli');if(!el||e.altKey||e.ctrlKey||e.metaKey)return;const a=items().indexOf(el);let b=null;if(e.key==='ArrowLeft')b=a-1;else if(e.key==='ArrowRight')b=a+1;if(b==null)return;e.preventDefault();e.stopPropagation();if(b<0||b>=w._gal.length)return;mv(a,b);items()[b].focus();});}

/* ---------- modals: groups ---------- */
function grupoModal(gid,pid,cb){const g=gid?S.grupos.get(gid):null,fest0=(g&&g.festejado)||pid||'';const memSel=new Set(g?g.miembros||[]:[S.me]);
 const others=[...S.perf.values()].filter(p=>p.id!==S.me).sort(byName);
 const body=`${g||pid?'':fSel('gFest','¿Para quién es?',[['','Elige a alguien'],...others.map(p=>[p.id,p.nombre||'Sin nombre'])],'')}${fText('gNom','Nombre del grupo',g?g.nombre:(fest0?defName(fest0):''),'Ej. Cumple de Valeria 2027')}<div class="f"><span>Integrantes</span><div class="opts" id="gMem"></div><small class="mu">El festejado no aparece aquí.</small></div>${g?`<div class="f"><span>Contraseña del grupo</span><div class="row"><button type="button" class="b sm" data-gk="clave">${ico('ti-key')} Cambiar contraseña</button><button type="button" class="b sm" data-gk="cerrar">${ico('ti-lock')} Cerrar en este dispositivo</button></div></div>`:`<div class="two">${fText('gPw','Contraseña del grupo','','','password','Invéntenla entre los integrantes. Una frase divertida funciona muy bien.')}${fText('gPw2','Repítela','','','password')}</div><small class="mu">Compártanla en persona o por otro medio. Sin ella no se puede abrir el grupo, y no se puede recuperar.</small>`}`;
 modal({t:g?'Editar grupo':'Nuevo grupo de regalo',body,del:g?'Borrar grupo':'',ok:g?'Guardar':'Crear grupo',
  mount:w=>{const fs=$('#gFest',w),nm=$('#gNom',w);const dr=()=>{const f=fs?fs.value:fest0;$('#gMem',w).innerHTML=[...S.perf.values()].filter(p=>p.id!==f).sort(byName).map(p=>`<label class="opt"><input type="checkbox" value="${esc(p.id)}" ${memSel.has(p.id)||p.id===S.me?'checked':''} ${p.id===S.me?'disabled':''}> ${esc(p.nombre||'Sin nombre')}${p.id===S.me?' (tú)':''}</label>`).join('')||'<p class="mu" style="margin:0">Todavía no hay más perfiles.</p>';};
   dr();nm.addEventListener('input',()=>{nm.dataset.t=1;});if(fs)fs.onchange=()=>{if(!nm.dataset.t)nm.value=fs.value?defName(fs.value):'';dr();};
   $('#gMem',w).addEventListener('change',e=>{if(e.target.checked)memSel.add(e.target.value);else memSel.delete(e.target.value);});
   w.addEventListener('click',e=>{const k=e.target.closest('[data-gk]');if(!k)return;e.stopPropagation();if(w._close)w._close();setTimeout(()=>(A[k.dataset.gk==='clave'?'claveGrupo':'cerrarGrupo'])(k),0);});},
  onOk:async w=>{const f=g?g.festejado:(($('#gFest',w)||{}).value||fest0);if(!f){err(w,'Elige para quién es el grupo.');return false;}if(f===S.me){err(w,'No puedes planear tu propio regalo.');return false;}
   const mem=[...new Set([S.me,...$$('#gMem input:checked',w).map(i=>i.value)])].filter(id=>id&&id!==f),id=gid||nid();
   if(!g){const pw=$('#gPw',w).value,pw2=$('#gPw2',w).value;if(pw.trim().length<8){err(w,'La contraseña debe tener al menos 8 caracteres.');return false;}if(pw!==pw2){err(w,'Las dos contraseñas no son iguales.');return false;}err(w,'Preparando el grupo…');await RT.claveGrupoNueva(id,pw);}
   const d={...(g?strip(g):{creado:Date.now(),creador:S.me||''}),nombre:val(w,'gNom')||defName(f),festejado:f,miembros:mem};
   S.grupos.set(id,{...d,id});save('grupos/'+id,d);render();if(cb)cb(id);else if(!gid)go({v:'grupo',id});},
  onDel:()=>confirmar('¿Borrar este grupo?','También se borra su carrito. No se puede deshacer.','Borrar grupo',()=>{cartOf(gid).forEach(c=>{S.cart.delete(c.id);remove('carrito/'+c.id);});S.grupos.delete(gid);remove('grupos/'+gid);go({v:'grupos'});})});}
function deLista(){const g=S.grupos.get(S.v.id);if(!g)return;const pid=g.festejado,p=S.perf.get(pid);if(!p)return toast('Ese perfil ya no existe.');
 const G=[],lvL=(b,x)=>b.tipo!=='tier'?'':b.modo==='ranking'?'Lugar '+(ranked(b.items||[]).get(x.id)||1):NIVN[lvOf(x)];
 const fromBlocks=(sid,stit,bl)=>{const r=[];bl.forEach(b=>{if(b.tipo==='deseos')(b.items||[]).forEach(x=>r.push({x,key:sid+':'+x.id,sub:blkName(b),snap:{nombre:x.nombre,img:x.img,imgPos:x.imgPos,link:x.link,precio:x.precio||'',origen:'Lista de deseos'+(stit?' · '+stit:'')}}));
   else if(b.tipo==='tier'||b.tipo==='galeria')(b.items||[]).filter(x=>cartOk(b,x)).forEach(x=>r.push({x,key:sid+':'+x.id,sub:blkName(b)+(lvL(b,x)?' · '+lvL(b,x):''),snap:{nombre:x.nombre,img:x.img,imgPos:x.imgPos,link:fichaLink(x),precio:x.precio||'',origen:blkName(b)+(stit?' · '+stit:'')}}));});return r;};
 const prods=(sec,list)=>list.map(it=>({x:{nombre:it.n,img:''},icon:it.i,key:`prod:${sec?sec.id:'g'}:${it.k}`,sub:'Producto que le gusta · '+NIVN[it.lv],snap:{nombre:it.n+(sec?' · '+sec.titulo:''),img:'',link:'',precio:'',origen:'Producto que le gusta'+(sec?' · '+sec.titulo:'')}}));
 const ge=effProd(p,null),gp=prodAll(p).filter(it=>ge[it.k]&&ge[it.k]!=='nomegusta').map(it=>({...it,lv:ge[it.k]}));
 secList(pid).forEach(s=>{const e=effProd(p,s),ov=ovOf(s),own=s.prodOculto?[]:prodAll(p).filter(it=>ov[it.k]&&ov[it.k]!=='x'&&ov[it.k]!=='nomegusta'&&e[it.k]).map(it=>({...it,lv:e[it.k]}));
  G.push({t:s.titulo||'Sección',i:s.icono||'ti-star',r:[...fromBlocks(s.id,s.titulo,s.bloques||[]),...prods(s,own)]});});
 G.push({t:'General',i:'ti-user',r:[...fromBlocks('general','',[{...(p.motivos||{}),id:'m',tipo:'tier'}]),...prods(null,gp)]});
 const rows=[];G.forEach(q=>q.r.forEach(r=>rows.push(r)));
 const nIn=r=>[...S.cart.values()].filter(c=>c.grupo===g.id&&c.item===r.key&&!c.revelado).length;
 const right=r=>{const n=nIn(r),st=n?null:estadoItem(pid,r.key,r.x);return `${n?`<span class="pill st-cart">En este carrito${n>1?' ×'+n:''}</span>`:st?`<span class="pill">${esc(st[1])}</span>`:''}${n||addOk(st)?`<button type="button" class="b sm${n?'':' p'}" data-add="${rows.indexOf(r)}">${ico('ti-plus')} ${n?'Agregar otro':'Agregar'}</button>`:''}`;};
 const body=rows.length?`<p class="mu" style="margin:0">Todo lo que le gusta: primero sus secciones y al final lo general. Lo que marcó como "No me gusta" no aparece. Puedes agregar algo más de una vez.</p>${G.filter(q=>q.r.length).map(q=>`<section class="dlg"><h4 class="dlh">${ico(q.i)} ${esc(q.t)}</h4><ul class="dll">${q.r.map(r=>`<li class="ce"><span class="cim">${r.icon?`<span class="pic0">${ico(r.icon)}</span>`:pic(r.x.img,r.x.nombre,r.x.imgPos)}</span><span class="cet"><b>${esc(r.x.nombre||'Sin nombre')}</b><small>${esc(r.sub)}${fmtPrecio(r.x)?' · '+esc(fmtPrecio(r.x)):''}${descTxt(r.x)?' · '+esc(descTxt(r.x)):''}</small></span><span class="dlr">${right(r)}</span></li>`).join('')}</ul></section>`).join('')}`:empty(S.sr[pid]?`${p.nombre} todavía no tiene nada en su perfil.`:'Cargando su perfil…');
 modal({t:`Lo que le gusta a ${p.nombre}`,body,noOk:true,wide:true,mount:w=>{w.addEventListener('click',e=>{const bt=e.target.closest('[data-add]');if(!bt)return;e.stopPropagation();const r=rows[+bt.dataset.add],box=bt.closest('.dlr');if(addEntry(g.id,pid,r.key,r.snap)&&box)box.innerHTML=right(r);});}});}
function sorpresa(){const g=S.grupos.get(S.v.id);if(!g)return;
 modal({t:'Agregar sorpresa',body:`<p class="mu" style="margin:0">Algo que no está en su lista.</p>${fImg('zImg','Foto (opcional)','',null,'1/1')}${fText('zNom','¿Qué es?','','Ej. Taza personalizada')}${fPrecio('zPr',{})}${fText('zUrl','Link (opcional)','','https://…','url')}`,ok:'Agregar',
  onOk:w=>{const n=val(w,'zNom'),u=fixUrl(val(w,'zUrl'));if(!n){err(w,'Escribe qué es.');return false;}if(u&&!url(u)){err(w,'El link debe empezar con https://');return false;}const pr=readPrecio(w,'zPr');if(pr===null){err(w,'Escribe el precio solo con números.');return false;}addEntry(g.id,g.festejado,'',{nombre:n,img:imgVal(w,'zImg'),imgPos:posVal(w,'zImg'),link:u,precio:pr||''});}});}

/* ---------- backup ---------- */
async function respaldo(conImg){if(!S.db)return;const t=toast('Preparando respaldo…',0);
 try{const out={app:'regalos-amigos',version:3,fecha:new Date().toLocaleString('es-MX'),perfiles:{},secciones:{},grupos:{},carrito:{},ajustes:{},sugerencias:{},imagenes:{}};S.aj.forEach(a=>{out.ajustes[a.id]=strip(a);});S.sug.forEach(s=>{out.sugerencias[s.id]=strip(s);});
  for(const p of S.perf.values()){out.perfiles[p.id]=strip(p);const s=await S.db.collection(`perfiles/${p.id}/secciones`).get();out.secciones[p.id]=Object.fromEntries(s.docs.map(d=>[d.id,clone(d.data())]));}
  S.grupos.forEach(g=>{out.grupos[g.id]=strip(g);});S.cart.forEach(c=>{out.carrito[c.id]=strip(c);});
  if(conImg){const ids=new Set();JSON.stringify(out,(k,v)=>{if(IMGK.has(k)&&typeof v==='string'&&v.startsWith('a:'))ids.add(v.slice(2));return v;});let i=0;
   for(const id of ids){t.set(`Guardando fotos… ${++i} de ${ids.size}`);try{out.imagenes[id]=await toData(await RT.imgBlob(id));}catch(e){}}}
  const data=JSON.stringify(out),name=`regalos-respaldo-${hoy()}.json`;t.close();
  if(S.dl){try{await S.dl.save({filename:name,data});toast('Respaldo guardado');return;}catch(e){if(e&&e.code==='declined')return;if(e&&e.code==='rate_limited'){toast('Espera un momento y vuelve a intentar.');return;}}}
  modal({t:'Copia tu respaldo',noOk:true,body:`<p style="margin:0">No se pudo descargar el archivo aquí. Copia este texto y guárdalo en un archivo .json.${data.length>400000?' Es muy largo: intenta de nuevo sin incluir las fotos.':''}</p><textarea class="bkt" readonly>${esc(data.slice(0,400000))}</textarea>`});}
 catch(e){t.close();toast('No se pudo preparar el respaldo.');}}
async function restaurar(file){let d;try{d=JSON.parse(await file.text());}catch(e){toast('Ese archivo no es un respaldo válido.');return;}
 if(!d||d.app!=='regalos-amigos'){toast('Ese archivo no es un respaldo de esta página.');return;}
 confirmar('¿Restaurar este respaldo?',`Tiene ${Object.keys(d.perfiles||{}).length} perfiles y ${Object.keys(d.grupos||{}).length} grupos (${d.fecha||'sin fecha'}). Lo que tenga el mismo código se reemplaza; lo demás se queda igual.`,'Restaurar',async()=>{
  const t=toast('Restaurando…',0);
  try{const map={},im=Object.entries(d.imagenes||{});let i=0;
   if(S.assets)for(const [id,du] of im){t.set(`Subiendo fotos… ${++i} de ${im.length}`);try{const bl=dataToBlob(du);if(bl){const r=await S.assets.upload(bl);map[id]=r.id;}}catch(e){}}
   const fix=o=>JSON.parse(JSON.stringify(o||{}),(k,v)=>IMGK.has(k)&&typeof v==='string'&&v.startsWith('a:')&&map[v.slice(2)]?'a:'+map[v.slice(2)]:v);
   const gids=Object.keys(d.grupos||{});if(gids.length){t.close();const pw=await pedirClaveGrupos(gids.length);if(pw)for(const id of gids)await RT.claveGrupoNueva(id,pw);else{d.grupos={};d.carrito={};}t.set('Restaurando…');}
   const W=[];Object.entries(d.perfiles||{}).forEach(([id,p])=>W.push(['perfiles/'+id,fix(p)]));Object.entries(d.secciones||{}).forEach(([pid,ss])=>Object.entries(ss||{}).forEach(([sid,s])=>W.push([`perfiles/${pid}/secciones/${sid}`,fix(s)])));Object.entries(d.grupos||{}).forEach(([id,g])=>W.push(['grupos/'+id,fix(g)]));Object.entries(d.carrito||{}).forEach(([id,c])=>W.push(['carrito/'+id,fix(c)]));Object.entries(d.ajustes||{}).forEach(([id,a])=>W.push(['ajustes/'+id,fix(a)]));Object.entries(d.sugerencias||{}).forEach(([id,s])=>W.push(['sugerencias/'+id,fix(s)]));
   let n=0,bad=0;for(const [path,doc] of W){t.set(`Guardando… ${++n} de ${W.length}`);try{await S.db.doc(path).set(doc);}catch(e){if(e&&e.code==='quota_exceeded')throw e;bad++;}}
   t.done(bad?`Restaurado, con ${bad} elementos que no se pudieron guardar`:'Respaldo restaurado');}
  catch(e){t.close();fail(e);}});}
function pedirClaveGrupos(n){return new Promise(res=>{let done=false;const fin=v=>{if(!done){done=true;res(v);}};
 modal({t:'Contraseña para los grupos',ok:'Usar esta contraseña',cancel:'Restaurar sin grupos',body:`<p style="margin:0">El respaldo trae ${n===1?'1 grupo':n+' grupos'}. Elige una contraseña para ${n===1?'él':'ellos'}; después puedes cambiar la de cada grupo.</p><div class="two">${fText('rgPw','Contraseña','','','password')}${fText('rgPw2','Repítela','','','password')}</div>`,
  onOk:w=>{const a=$('#rgPw',w).value,b=$('#rgPw2',w).value;if(a.trim().length<8){err(w,'Debe tener al menos 8 caracteres.');return false;}if(a!==b){err(w,'Las dos contraseñas no son iguales.');return false;}fin(a);},
  mount:(w,close)=>{const o=new MutationObserver(()=>{if(!w.isConnected){o.disconnect();fin(null);}});o.observe(document.body,{childList:true});}});});}
async function usados(){const ids=new Set(),walk=o=>JSON.stringify(o,(k,v)=>{if(IMGK.has(k)&&typeof v==='string'&&v.startsWith('a:'))ids.add(v.slice(2));return v;});
 for(const p of S.perf.values()){walk(p);const s=await S.db.collection(`perfiles/${p.id}/secciones`).get();s.docs.forEach(d=>walk(d.data()));}S.cart.forEach(walk);S.aj.forEach(walk);S.sug.forEach(walk);return ids;}
async function espacio(){try{const r=await S.assets.list(),u=r.usage,el=$('#stUse');if(el)el.textContent=`${u.files} fotos · ${mb(u.bytes)} de ${mb(u.maxBytes)} usados`;}catch(e){toast('No se pudo revisar el espacio.');}}
async function limpiar(){const t=toast('Buscando fotos sin usar…',0);
 try{const used=await usados(),r=await S.assets.list(),un=r.assets.filter(a=>!used.has(a.id)&&!a.enCarrito);t.close();if(!un.length){toast('No hay fotos sin usar.');return;}
  confirmar(un.length===1?'¿Borrar 1 foto sin usar?':`¿Borrar ${un.length} fotos sin usar?`,`Liberarías ${mb(un.reduce((s,a)=>s+(a.sizeBytes||0),0))}. Son fotos que ya no aparecen en ningún perfil ni carrito. No se puede deshacer.`,'Borrar fotos',async()=>{const t2=toast('Borrando…',0);for(const a of un){try{await S.assets.delete(a.id);}catch(e){}}t2.done('Listo');espacio();});}
 catch(e){t.close();toast('No se pudo revisar.');}}

/* ---------- events ---------- */
const A={
 go:e=>{const v=e.dataset.v;if(v==='yo')yo();else go({v});},
 verPerfil:e=>go({v:'perfil',id:e.dataset.id,tab:'general'}),
 verGrupo:e=>go({v:'grupo',id:e.dataset.id}),
 tab:e=>{S.v={...S.v,tab:e.dataset.t};S.hl=null;S.ico=false;S.tagIn=null;try{localStorage.setItem('regalos.v',JSON.stringify(S.v));}catch(x){}hPush();draw();},
 toggleEdit:()=>{if(!S.edit)startEdit();},resume:()=>startEdit(),
 saveEdit:()=>commitDraft(),cancelEdit:()=>cancelEdit(),
 dropPend:()=>confirmar('¿Descartar esos cambios?','Los cambios que no guardaste la última vez se van a perder.','Descartar',()=>{dropDraft(S.v.id);draw();}),
 nuevoPerfil:()=>{if(!S.me||S.perf.has(S.me)){const id='m-'+nid();RT.setYo(id);S.me=id;}perfilModal(null,false);},nuevoManual:()=>perfilModal(null,true),
 planear:e=>planear(e.dataset.id),
 color:e=>colorModal(e.dataset.i,e.dataset.lv),modo:e=>setModo(e.dataset.k,e.dataset.m),
 nuevaSec:()=>secModal(),nuevoBloque:()=>blkModal(),blkMv:e=>blkMove(e.dataset.b,+e.dataset.d),
 blkDel:e=>{const sec=curSec(),b=sec&&(sec.bloques||[]).find(x=>x.id===e.dataset.b);if(!b)return;confirmar(`¿Borrar el bloque "${b.titulo||BL[b.tipo][0]}"?`,'Se borra con todo lo que tiene. No se puede deshacer.','Borrar bloque',()=>{const s=clone(curSec());s.bloques=(s.bloques||[]).filter(x=>x.id!==b.id);putSec(S.v.id,s);});},
 item:e=>itemModal(e.dataset.b,e.dataset.i,e.dataset.lv),ver:e=>verItem(e.dataset.b,e.dataset.i),sugNueva:()=>sugModal(),sugVer:e=>sugVer(e.dataset.i),avisos:()=>avisosModal(),yaLo:e=>yaLo(e.dataset.b,e.dataset.i),alCarrito:e=>alCarrito(e.dataset.b,e.dataset.i),
 grupoId:()=>grupoIdModal(),
 txEd:e=>txModal(e.dataset.b,e.dataset.i),txVer:e=>txVer(e.dataset.b,e.dataset.i,e.dataset.k),txSet:e=>setTx(e.dataset.b,e.dataset.k,e.dataset.v),
 apoAdd:()=>{const p=clone(PF(S.v.id));if(!p||!S.edit)return;const inp=$('#gpApoNew'),v=String(inp&&inp.value||'').trim().slice(0,40);if(!v){if(inp)inp.focus();return;}
  const a=apodosOf(p);if(a.length>=10){toast('Puedes tener hasta 10 apodos además del principal.');return;}
  if([p.nombre||'',...a].some(x=>x.toLowerCase()===v.toLowerCase())){toast('Ese apodo ya está.');return;}
  a.push(v);p.apodos=a;putPerfil(p);setTimeout(()=>{const el=$('#gpApoNew');if(el)el.focus();},60);},
 apoDel:e=>{const p=clone(PF(S.v.id));if(!p||!S.edit)return;const a=apodosOf(p);a.splice(+e.dataset.i,1);p.apodos=a;putPerfil(p);},
 apoMain:e=>{const p=clone(PF(S.v.id));if(!p||!S.edit)return;const a=apodosOf(p),i=+e.dataset.i,n=a[i];if(!n)return;const old=String(p.nombre||'').trim();if(old)a[i]=old;else a.splice(i,1);p.nombre=n;p.apodos=a;putPerfil(p);toast(`Ahora "${n}" es el apodo principal.`);},
 redAdd:()=>{const p=clone(PF(S.v.id));if(!p||!S.edit)return;const a=redesOf(p).map(r=>({...r}));if(a.length>=12)return;const usadas=a.map(r=>r.red);a.push({red:Object.keys(REDES).find(k=>!usadas.includes(k))||'otra',v:''});p.redes=a;if(p.dat&&p.dat.ig){p.dat={...p.dat};delete p.dat.ig;}putPerfil(p);setTimeout(()=>{const el=$('#gpRedV'+(a.length-1));if(el)el.focus();},60);},
 redDel:e=>{const p=clone(PF(S.v.id));if(!p||!S.edit)return;const a=redesOf(p).map(r=>({...r}));a.splice(+e.dataset.i,1);p.redes=a;if(p.dat&&p.dat.ig){p.dat={...p.dat};delete p.dat.ig;}putPerfil(p);},vista:e=>setVista(e.dataset.b,e.dataset.v),forma:e=>setForma(e.dataset.b,e.dataset.v),
 catLvl:e=>{S.cat.lvl=e.dataset.l;draw();},catAdd:e=>setProd(e.dataset.p,e.dataset.k,S.cat.lvl),prodCart:e=>prodCart(e.dataset.p,e.dataset.k),catAll:e=>catAll(e.dataset.p,+e.dataset.c,S.cat.lvl),
 catHide:e=>{S.catHide[e.dataset.p]=true;draw();},catShow:e=>{S.catHide[e.dataset.p]=false;draw();},
 prodChip:e=>prodChipModal(e.dataset.p,e.dataset.k),prodExtra:e=>prodExtraModal(e.dataset.p),prodClear:e=>prodClear(e.dataset.p),
 prodHide:e=>{const s=clone(curSec());if(!s)return;s.prodOculto=!e.checked;putSec(S.v.id,s);},
 prodReset:()=>confirmar('¿Usar lo de General en este tema?','Se quitan los ajustes de productos que hiciste solo para esta sección.','Usar lo de General',()=>{const s=clone(curSec());if(!s)return;s.prodOv={};delete s.tiposOv;putSec(S.v.id,s);}),
 dkTog:e=>{const k=e.dataset.k;if(S.dk.has(k))S.dk.delete(k);else S.dk.add(k);try{localStorage.setItem('regalos.dk',JSON.stringify([...S.dk]));}catch(x){}draw();},
 tut:e=>{const p=PF(S.v.id);if(!p)return;const L=e.dataset.s==='per'?(p.wishlists||[]):(curSec()?heroLinks(curSec()):[]),x=L[+e.dataset.i];if(tutOf(x))tutView(x);},
 tutEd:e=>tutModal(e.dataset.b,+e.dataset.i),
 rowAdd:e=>{const T=bindTarget(e.dataset.b);if(!T)return;const a=T.arr();a.push({});T.save(false);const i=a.length-1;requestAnimationFrame(()=>requestAnimationFrame(()=>{const f=$(`[data-b^="row:${e.dataset.b}:${i}:"]`);f&&f.focus();}));},
 rowDel:e=>{const T=bindTarget(e.dataset.b);if(!T)return;T.arr().splice(+e.dataset.i,1);T.save(false);},
 tagDel:e=>{const [sc,f]=e.dataset.b.split(':');if(sc!=='sec')return;const s=clone(curSec());if(!s)return;(s[f]=s[f]||[]).splice(+e.dataset.i,1);putSec(S.v.id,s);},
 tagOpen:e=>{S.tagIn=e.dataset.b;draw();const i=$('[data-tag]');if(i)i.focus();},
 tagOk:e=>{const i=$(`[data-tag="${e.dataset.b}"]`);if(!i)return;const v=i.value.trim();if(v){i.value='';addTag(e.dataset.b,v);}else{S.tagIn=null;draw();}},
 icoOpen:()=>{S.ico=!S.ico;draw();const f=$(S.ico?'.icoo.on':'.icob')||$('.icoo');if(f)f.focus();},
 icoSet:e=>{S.ico=false;applyBind('sec:icono',e.dataset.v,false);requestAnimationFrame(()=>requestAnimationFrame(()=>{const b=$('.icob');if(b)b.focus();}));},
 palDel:e=>{const c=S.pal.get(e.dataset.id);if(!c)return;confirmar(`¿Quitar "${c.nombre||c.hex}" de la paleta?`,'Ya no aparecerá para elegirlo. Los perfiles que lo usan no cambian.','Quitar',()=>{S.pal.delete(c.id);remove('paleta/'+c.id);render();});},
 colOtro:e=>colOtroModal(e.dataset.b,e.dataset.c),setColor:e=>applyBind(e.dataset.b,e.dataset.c,false),
 crop:e=>heroCrop(e.dataset.w),imgDel:e=>heroImgDel(e.dataset.w),
 secMv:e=>secMove(S.v.id,S.v.tab,+e.dataset.d),
 secDel:()=>{const s=curSec();if(!s)return;confirmar(`¿Borrar la sección "${s.titulo}"?`,'Se borra con todo su contenido cuando guardes los cambios.','Borrar sección',()=>{delSec(S.v.id,s.id);S.v={...S.v,tab:'general'};hRep();render();});},
 vincular:()=>{if(S.d&&dChanged()){toast('Primero guarda tus cambios.');return;}vincular(S.v.id);},
 borrarPerfil:()=>{const p=S.perf.get(S.v.id);if(!p)return;confirmar(`¿Borrar el perfil de ${p.nombre}?`,'Se borran su perfil, sus secciones y los grupos de su cumpleaños. No se puede deshacer.','Borrar perfil',()=>borrarPerfil(p.id));},
 nuevoGrupo:()=>grupoModal(null),editGrupo:()=>grupoModal(S.v.id),abrirGrupo:()=>abrirGrupoModal(),claveGrupo:()=>claveGrupoModal(S.v.id),
 cerrarGrupo:()=>confirmar('¿Cerrar este grupo en este dispositivo?','No se borra nada. Para volver a verlo tendrás que escribir su contraseña.','Cerrar grupo',async()=>{await RT.olvidarGrupo(S.v.id);go({v:'grupos'});},false),
 quien:()=>quienModal(false),diag:()=>diagModal(),syncInfo:e=>{if(e&&e.classList.contains('bad')){diagModal();return;}if(e&&e.title)toast(e.title,8000);RT.sync();},bloquear:()=>bloquearModal(),adminCfg:()=>adminModal(),deLista:()=>deLista(),sorpresa:()=>sorpresa(),
 ceBuy:e=>ce(e.dataset.id,{estado:e.checked?'comprado':'carrito'}),
 ceRev:e=>ce(e.dataset.id,{revelado:e.dataset.r==='1'}),
 ceDel:e=>{const id=e.dataset.id;confirmar('¿Quitar del carrito?','Se quita de la lista de este grupo.','Quitar',()=>{S.cart.delete(id);remove('carrito/'+id);render();});},
 revTodo:()=>confirmar('¿Ya vio todos sus regalos?','Todo lo comprado aparecerá como recibido en su perfil.','Sí, ya los vio',()=>cartOf(S.v.id).filter(c=>c.estado==='comprado'&&!c.revelado).forEach(c=>ce(c.id,{revelado:true})),false),
 respaldo:()=>respaldo(!!($('#bkImg')&&$('#bkImg').checked)),espacio:()=>espacio(),limpiar:()=>limpiar(),copiar:e=>copiar(e.dataset.txt),
 datos:()=>{const p=PF(S.v.id),sec=curSec();if(p)modal({t:'Datos clave',noOk:true,body:`<div class="dkw">${datosHTML(p,sec,'mdk')}</div>`,mount:w=>w.addEventListener('click',e=>{const v=e.target.closest('[data-act=ver]');if(v){e.stopPropagation();verItem(v.dataset.b,v.dataset.i);return;}const t=e.target.closest('[data-act=dkTog]');if(!t)return;e.stopPropagation();A.dkTog(t);$('.dkw',w).innerHTML=datosHTML(PF(S.v.id)||p,curSec(),'mdk');const f=$('#mdk-'+t.dataset.k,w);if(f)f.focus();})});}
};
document.addEventListener('click',e=>{if(e.target.closest('a[href]'))return;const el=e.target.closest('[data-act]');let nd=false;
 if(!e.target.closest('.mo')){if(S.ico&&!e.target.closest('.hico')){S.ico=false;nd=true;}if(S.tagIn&&!e.target.closest('.tgl')){const i=$('[data-tag]');if(!i||!i.value.trim()){S.tagIn=null;nd=true;}}}
 if(!el||el.closest('.mo')){if(nd)draw();return;}const f=A[el.dataset.act];if(!f){if(nd)draw();return;}if(el.tagName!=='INPUT')e.preventDefault();f(el,e);if(nd)render();});
document.addEventListener('mousedown',e=>{if(e.target.closest&&e.target.closest('[data-act=tagOk]'))e.preventDefault();});
document.addEventListener('mouseover',e=>{const t=e.target.closest&&e.target.closest('[data-tip]');if(t)showTip(t);});
document.addEventListener('mouseout',e=>{const t=e.target.closest&&e.target.closest('[data-tip]');if(t&&!(e.relatedTarget&&t.contains(e.relatedTarget)))hideTip();});
document.addEventListener('focusin',e=>{const t=e.target.closest&&e.target.closest('[data-tip]');if(t&&t.matches(':focus-visible'))showTip(t);else hideTip();});
document.addEventListener('click',e=>{const t=e.target.closest&&e.target.closest('.dcc[data-tip]');if(t)showTip(t,2200);},true);
addEventListener('scroll',hideTip,{passive:true,capture:true});
document.addEventListener('keydown',e=>{const t=e.target;
 if(e.key==='Enter'&&t&&t.id==='gpApoNew'){e.preventDefault();A.apoAdd();return;}

 if(t&&t.dataset&&t.dataset.tag&&!t.closest('.mo')){if(e.key==='Enter'||e.key===','){e.preventDefault();const v=t.value.replace(/,$/,'').trim();t.value='';if(v)addTag(t.dataset.tag,v);return;}if(e.key==='Escape'){e.preventDefault();S.tagIn=null;draw();const b=$('[data-act=tagOpen]');if(b)b.focus();return;}if(e.key==='Backspace'&&!t.value){const [sc,f]=t.dataset.tag.split(':'),s=clone(curSec());if(sc==='sec'&&s&&(s[f]||[]).length){s[f].pop();putSec(S.v.id,s);}return;}}
 if(e.key==='Escape'&&S.ico&&!$('.mo')){e.preventDefault();S.ico=false;draw();const b=$('.icob');if(b)b.focus();return;}
 if((e.key==='Enter'||e.key===' ')&&t.matches&&t.matches('[role=button][data-act]')){e.preventDefault();t.click();}});
document.addEventListener('input',e=>{const t=e.target;if(t.closest&&t.closest('.mo'))return;
 if(t.id==='catQ'){S.cat.q=t.value;const el=$('.catl'),p=PF(S.v.id),k=($('.catp [data-p]')||{dataset:{}}).dataset.p||'g';if(el&&p)el.innerHTML=catListHTML(p,k==='s'?curSec():null,k);return;}
 const b=t.dataset&&t.dataset.b;if(!b||t.tagName==='SELECT'||t.type==='color'||t.type==='checkbox')return;applyBind(b,t.value,true);});
document.addEventListener('change',e=>{const t=e.target;if(t.closest&&t.closest('.mo'))return;
 if(t.id==='rsFile'){const f=t.files&&t.files[0];if(f)restaurar(f);t.value='';return;}
 if(t.type==='checkbox'&&t.dataset&&t.dataset.b&&t.dataset.b.startsWith('per:dat:')){applyBind(t.dataset.b,t.checked,false);return;}
 if(t.dataset&&t.dataset.up){const f=t.files&&t.files[0];heroUpload(t.dataset.up,f);t.value='';return;}
 if(t.dataset&&t.dataset.tag){const v=t.value.trim();if(v){t.value='';addTag(t.dataset.tag,v);}return;}
 if(t.dataset&&t.dataset.ce){const c=S.cart.get(t.dataset.id);if(!c||!S.write)return;
  if(t.dataset.ce==='cant'){ce(c.id,{cant:Math.max(1,Math.min(999,Math.round(+t.value||1)))});return;}
  const row=t.closest('.ce'),mi=$('[data-ce=monto]',row),mo=$('[data-ce=moneda]',row).value,raw=String(mi.value).trim().replace(',','.'),v=raw===''?null:Number(raw);
  if(v!==null&&(!Number.isFinite(v)||v<0)){toast('Escribe el precio solo con números.');return;}
  ce(c.id,{costo:{monto:v===null?null:Math.round(v*100)/100,moneda:mo}});return;}
 const b=t.dataset&&t.dataset.b;if(!b)return;
 if(t.tagName==='SELECT'||t.type==='color'){applyBind(b,t.value,false);return;}
 if(t.type==='url'){const f=fixUrl(t.value);if(f!==t.value){t.value=f;applyBind(b,f,true);}}
 render();});
document.addEventListener('error',e=>{if(e.target&&e.target.tagName==='IMG')e.target.classList.add('broken');},true);
let drag=null,dragCat=false;const app=$('#app');
app.addEventListener('dragstart',e=>{const t=e.target.closest&&e.target.closest('[data-dnd]');if(!t)return;hidePop();drag=t.dataset.dnd;dragCat=!!t.closest('.catw');e.dataTransfer.effectAllowed='move';try{e.dataTransfer.setData('text/plain',drag);}catch(x){}t.classList.add('dragging');});
app.addEventListener('dragend',()=>{$$('.dragging,.over').forEach(x=>x.classList.remove('dragging','over'));drag=null;});
app.addEventListener('dragleave',e=>{const z=e.target.closest&&e.target.closest('[data-drop]');if(z&&!(e.relatedTarget&&z.contains(e.relatedTarget)))z.classList.remove('over');});
app.addEventListener('dragover',e=>{if(!drag)return;const z=e.target.closest('[data-drop]');if(!z||z.dataset.drop.split('|')[0]!==drag.split('|')[0])return;if(dragCat&&z.classList.contains('catw'))return;e.preventDefault();$$('.over').forEach(x=>{if(x!==z)x.classList.remove('over');});z.classList.add('over');});
app.addEventListener('drop',e=>{if(!drag)return;const z=e.target.closest('[data-drop]');if(!z||(dragCat&&z.classList.contains('catw')))return;z.classList.remove('over');const [k,id]=drag.split('|'),[zk,lv]=z.dataset.drop.split('|');if(zk!==k)return;e.preventDefault();const bf=e.target.closest('[data-dnd]'),bid=bf&&z.contains(bf)?bf.dataset.dnd.split('|')[1]:null;drag=null;moveItem(k,id,lv,bid!==id?bid:null);});
app.addEventListener('paste',e=>{const a=document.activeElement,z=a&&a.closest&&a.closest('[data-fdz]');if(!z||!S.assets)return;const fl=[...((e.clipboardData&&e.clipboardData.files)||[])].find(f=>f.type&&f.type.startsWith('image/'));if(!fl)return;e.preventDefault();heroUpload(z.dataset.fdz,fl);});
app.addEventListener('dragover',e=>{const z=e.target.closest('[data-fdz]');if(z&&S.assets&&e.dataTransfer&&[...e.dataTransfer.types].includes('Files')){e.preventDefault();z.classList.add('drop');}});
app.addEventListener('dragleave',e=>{const z=e.target.closest('[data-fdz]');if(z&&!z.contains(e.relatedTarget))z.classList.remove('drop');});
app.addEventListener('drop',e=>{const z=e.target.closest('[data-fdz]');if(!z)return;z.classList.remove('drop');const fl=[...((e.dataTransfer&&e.dataTransfer.files)||[])].find(f=>f.type&&f.type.startsWith('image/'));if(fl&&S.assets){e.preventDefault();e.stopPropagation();heroUpload(z.dataset.fdz,fl);}});
if(matchMedia('(hover:hover) and (pointer:fine)').matches){
 app.addEventListener('mouseover',e=>{const t=e.target.closest('[data-pop]');if(!t)return;if(t===popFor){clearTimeout(popT);return;}clearTimeout(popT);popT=setTimeout(()=>showPop(t),260);});
 app.addEventListener('mouseout',e=>{const t=e.target.closest('[data-pop]');if(!t)return;const r=e.relatedTarget;if(r&&(t.contains(r)||(pop&&pop.contains(r))))return;clearTimeout(popT);popT=setTimeout(hidePop,200);});
 addEventListener('scroll',()=>{if(pop)hidePop();},{passive:true});}

/* ---------- boot ---------- */
async function start(){
 const C=window.claude;
 if(!C||typeof C.use!=='function'){S.err='sin';draw();return;}
 const tm=setTimeout(()=>{S.slow=true;render();},10000);
 const use=n=>Promise.resolve().then(()=>C.use(n)).catch(()=>null);
 const [db,user,assets,dl]=await Promise.all([use('db'),use('user'),use('assets'),use('downloads')]);
 Object.assign(S,{db,user,assets,dl});
 if(!db){clearTimeout(tm);S.err='sin';draw();return;}
 if(user){try{S.me=await user.id();}catch(e){}try{S.owner=!!(await user.isOwner());}catch(e){}try{const c=await user.can('data.write');S.write=c!==false;}catch(e){S.write=true;}}else S.write=true;
 const ok=k=>s=>{if(!s.metadata.fromCache&&!S.ready[k]){S.ready[k]=1;if(S.ready.p&&S.ready.g&&S.ready.c){clearTimeout(tm);S.slow=false;}render();}};
 try{const v=JSON.parse(localStorage.getItem('regalos.v')||'null');if(v&&v.v)S.v=v;}catch(e){}
 try{for(let i=0;i<localStorage.length;i++){const k=localStorage.key(i);if(k&&k.startsWith('regalos.borrador.'))S.pend.add(k.slice(17));}}catch(e){}
 try{const d=JSON.parse(localStorage.getItem('regalos.dk')||'[]');if(Array.isArray(d))d.forEach(k=>S.dk.add(String(k)));}catch(e){}
 addEventListener('beforeunload',e=>{if(S.d&&dChanged()){keepDraft(true);e.preventDefault();e.returnValue='';}});
 document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='hidden'&&S.d)keepDraft(dChanged());});
 let first={p:1,g:1,c:1};
 sub('p',db.collection('perfiles'),s=>{S.perf=mapFrom(s,'perfiles/',S.perf);ok('p')(s);if(S.perf.changed||first.p){first.p=0;render();}});
 sub('g',db.collection('grupos'),s=>{S.grupos=mapFrom(s,'grupos/',S.grupos);ok('g')(s);syncSubs();if(S.grupos.changed||first.g){first.g=0;render();}});
 sub('c',db.collection('carrito'),s=>{S.cart=mapFrom(s,'carrito/',S.cart);ok('c')(s);if(S.cart.changed||first.c){first.c=0;render();}});
 sub('pal',db.collection('paleta'),s=>{S.pal=mapFrom(s,'paleta/',S.pal);if(S.pal.changed&&S.v.v==='ajustes')render();});
 sub('m',db.collection('marcas'),s=>{S.marcas=mapFrom(s,'marcas/',S.marcas);if(S.marcas.changed)render();});
 sub('sg',db.collection('sugerencias'),s=>{S.sug=mapFrom(s,'sugerencias/',S.sug);if(S.sug.changed)render();});
 sub('aj',db.collection('ajustes'),s=>{S.aj=mapFrom(s,'ajustes/',S.aj);applyBrand();if(S.aj.changed&&S.v.v==='ajustes')render();});
 RT.onImg=()=>{render();$$('img[data-ref]:not([src])').forEach(im=>{const u=src(im.dataset.ref);if(u)im.src=u;});applyBrand();};RT.onStatus=syncChip;RT.onGone=(gid,why)=>{if(S.v.v==='grupo'&&S.v.id===gid)go({v:'grupos'});toast(why==='clave'?'Cambiaron la contraseña de un grupo. Pídela para volver a abrirlo.':'Un grupo que tenías abierto ya no existe.',6000);};
 syncChip(RT.status());syncSubs();render();applyBrand();setTimeout(quienAuto,1200);
 try{history.scrollRestoration='manual';history.replaceState({rv:S.v,y:0},'');}catch(e){}addEventListener('popstate',onPop);setTimeout(ventanaRestore,600);}
window.__regalosStart=start;
})();

/* Pantallas de entrada: contraseña del grupo y configuración inicial. */
(()=>{'use strict';
const $=s=>document.querySelector(s),app=$('#app');
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const ico=n=>`<i class="ti ${n}" aria-hidden="true"></i>`;
const head=`<div class="gh0"><span class="logo">${ico('ti-gift')}</span><h1>Regalos</h1></div>`;
const show=h=>{app.innerHTML=`<section class="band gate"><div class="gc gw">${h}</div></section>`;};
const field=(id,l,type='text',hint='',ac='off',v='')=>{const inp=`<input id="${id}" type="${type}" autocomplete="${ac}" autocapitalize="off" spellcheck="false" value="${esc(v)}">`;return `<label class="f"><span>${l}</span>${hint?`<small class="hint">${hint}</small>`:''}${type==='password'?`<span class="pwf">${inp}<button type="button" class="pweye" aria-label="Mostrar contraseña" title="Mostrar contraseña" aria-pressed="false"><i class="ti ti-eye" aria-hidden="true"></i></button></span>`:inp}</label>`;};
/* eye button: show or hide what you are typing in a password field */
document.addEventListener('click',e=>{const b=e.target.closest&&e.target.closest('.pweye');if(!b)return;e.preventDefault();const i=b.parentElement.querySelector('input');if(!i)return;
 const show=i.type==='password',t=show?'Ocultar contraseña':'Mostrar contraseña';i.type=show?'text':'password';b.setAttribute('aria-pressed',String(show));b.setAttribute('aria-label',t);b.title=t;b.innerHTML=`<i class="ti ${show?'ti-eye-off':'ti-eye'}" aria-hidden="true"></i>`;
 i.focus({preventScroll:true});try{const n=i.value.length;i.setSelectionRange(n,n);}catch(x){}});
function go(){document.body.classList.remove('gating');RT.arrancar();window.__regalosStart();}
async function main(){document.body.classList.add('gating');show(`${head}<p class="mu" style="margin:0">Abriendo…</p>`);let r;
 try{r=await RT.iniciar();}catch(e){show(`${head}<h2>${e.code==='offline'?'Sin conexión':'No se pudo abrir'}</h2><p class="mu">${e.code==='offline'?'La primera vez necesitas internet para abrir la página.':esc(e.message)}</p><button class="b p" id="gRe">Intentar otra vez</button>`);$('#gRe').onclick=main;return;}
 if(r.paso==='listo')return go();if(r.paso==='clave')return clave(r.cambio);return configurar();}
function clave(cambio){
 show(`${head}<p style="margin:0">${cambio?'La contraseña del grupo cambió. Escribe la nueva.':'Escribe la contraseña del grupo. Solo la tienes que escribir una vez en este dispositivo.'}</p>${field('gPw','Contraseña del grupo','password','','current-password')}<p class="er" role="alert"></p><button class="b p" id="gGo">Entrar</button><p class="mu" style="margin:0;font-size:14px">Si no la sabes, pídesela a quien te mandó el link.</p>`);
 const pw=$('#gPw'),bt=$('#gGo'),er=$('.gate .er');
 const run=async()=>{if(!pw.value){er.textContent='Escribe la contraseña.';return;}bt.disabled=true;er.textContent='Revisando…';
  try{await RT.entrar(pw.value);go();}catch(e){er.textContent=e.code==='pw'?'Esa contraseña no es correcta.':e.code==='offline'?'Necesitas conexión.':(e.message||'No se pudo entrar.');bt.disabled=false;pw.select();}};
 bt.onclick=run;pw.addEventListener('keydown',e=>{if(e.key==='Enter')run();});pw.focus();}
function configurar(){
 show(`${head}<h2 style="margin:0">Configuración inicial</h2><p style="margin:0">Esto lo hace una sola vez quien administra la página. Necesitas el repositorio privado para los datos y el permiso que creaste en GitHub.</p>
 <div class="two">${field('sOw','Tu usuario de GitHub')}${field('sRe','Repositorio privado de datos','text','','off','regalos-datos')}</div>
 ${field('sTo','Permiso de GitHub (token)','password','Empieza con github_pat_. Solo se guarda cifrado.')}
 <div class="two">${field('sPw','Contraseña del grupo','password','Una frase de 4 o 5 palabras.','new-password')}${field('sPw2','Repítela','password','','new-password')}</div>
 <details><summary>Opciones avanzadas</summary>${field('sBr','Rama','text','','off','main')}</details>
 <p class="er" role="alert"></p><button class="b p" id="sGo">Configurar</button>`);
 const er=$('.gate .er'),bt=$('#sGo');
 bt.onclick=async()=>{const v=id=>$('#'+id).value.trim(),pw=$('#sPw').value;
  if(!v('sOw')||!v('sRe')||!v('sTo')){er.textContent='Llena usuario, repositorio y permiso.';return;}
  if(pw.trim().length<12){er.textContent='La contraseña debe tener al menos 12 caracteres.';return;}if(pw!==$('#sPw2').value){er.textContent='Las dos contraseñas no son iguales.';return;}
  bt.disabled=true;er.textContent='Revisando el repositorio…';
  try{const cfg=await RT.configurar({owner:v('sOw'),repo:v('sRe'),branch:v('sBr')||'main',token:v('sTo'),pw});listo(cfg);}
  catch(e){er.textContent=e.code==='offline'?'Necesitas conexión.':e.code==='token'?'GitHub no aceptó ese permiso. Revisa que lo copiaste completo.':(e.message||'No se pudo configurar.');bt.disabled=false;}};}
function listo(cfg){const blob=new Blob([JSON.stringify(cfg,null,1)],{type:'application/json'});RT.descargar(blob,'config.json');
 show(`${head}<h2 style="margin:0">¡Listo!</h2><p style="margin:0">Se descargó <b>config.json</b>. Súbelo al repositorio de la página para que tus amigos puedan entrar:</p>
 <ol style="margin:0;padding-left:20px;display:grid;gap:6px"><li>En GitHub, abre el repositorio de la página.</li><li>Toca "Add file" → "Upload files" y sube config.json.</li><li>Confirma con "Commit changes".</li></ol>
 <div class="row"><button class="b" id="sDl">${ico('ti-download')} Descargar otra vez</button><button class="b p" id="sIn">Entrar a la página</button></div>`);
 $('#sDl').onclick=()=>RT.descargar(blob,'config.json');$('#sIn').onclick=go;}
main();
})();

if('serviceWorker' in navigator&&(location.protocol==='https:'||location.hostname==='localhost'))addEventListener('load',()=>navigator.serviceWorker.register('sw.js').catch(()=>{}));

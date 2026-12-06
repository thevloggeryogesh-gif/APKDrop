const MAX_FILE = 20 * 1024 * 1024;
const RETENTION = { '24h': { label: '24 hours', ms: 24*60*60*1000 }, '7d': { label: '7 days', ms: 7*24*60*60*1000 }, '3m': { label: '3 months', months: 3 }, '12y': { label: '12 years', years: 12 }, 'permanent': { label: 'Permanent', ms: null } };
const headers = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'DENY'
};

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers }
  });
}
function safeName(name) {
  return String(name || 'app.apk').replace(/[\r\n"]/g, '_').replace(/[^\w.\- ()]/g, '_').slice(0, 120) || 'app.apk';
}
function makeId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(7)), b => b.toString(36).padStart(2, '0')).join('').slice(0, 12);
}
async function hash(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}
async function readMeta(env, id) {
  const raw = await env.BUILDS.get('meta:' + id);
  return raw ? JSON.parse(raw) : null;
}
function retentionData(choice, now) {
  const item = RETENTION[choice] || RETENTION['24h'];
  if (choice === 'permanent') return { retention: choice, expiresAt: null, ttl: null };
  const date = new Date(now);
  if (item.months || item.years) {
    const day = date.getUTCDate();
    date.setUTCDate(1);
    if (item.months) date.setUTCMonth(date.getUTCMonth() + item.months);
    else date.setUTCFullYear(date.getUTCFullYear() + item.years);
    const lastDay = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth() + 1, 0)).getUTCDate();
    date.setUTCDate(Math.min(day, lastDay));
  } else date.setTime(date.getTime() + item.ms);
  return { retention: choice, expiresAt: date.toISOString(), ttl: Math.max(60, Math.ceil((date.getTime() - now) / 1000)) };
}
async function saveWithRetention(env, key, value, ttl) {
  if (ttl) return env.BUILDS.put(key, value, { expirationTtl: ttl });
  return env.BUILDS.put(key, value);
}
function publicMeta(meta) {
  return { id: meta.id, name: meta.name, description: meta.description || '', size: meta.size, createdAt: meta.createdAt, downloads: meta.downloads || 0, expiresAt: meta.expiresAt || null, retention: meta.retention || '24h' };
}
async function handleApi(request, env, url) {
  if (request.method === 'GET' && url.pathname === '/api/health') return json({ok:true,service:'APKDrop',storage:'Cloudflare Workers KV'});
  if (request.method === 'POST' && url.pathname === '/api/upload') {
    let form;
    try { form = await request.formData(); } catch { return json({ error: 'Upload form could not be read.' }, 400); }
    const file = form.get('file');
    if (!file || typeof file.arrayBuffer !== 'function') return json({ error: 'Choose an APK file first.' }, 400);
    const name = safeName(file.name);
    if (!name.toLowerCase().endsWith('.apk')) return json({ error: 'Only Android .apk files are supported.' }, 415);
    if (file.size < 4 || file.size > MAX_FILE) return json({ error: 'APK size must be between 4 bytes and 20 MB on the free storage tier.' }, 413);
    const bytes = await file.arrayBuffer();
    if (bytes.byteLength < 4 || new Uint8Array(bytes, 0, 2)[0] !== 0x50 || new Uint8Array(bytes, 0, 2)[1] !== 0x4b) {
      return json({ error: 'This file does not look like a valid APK/ZIP package.' }, 415);
    }
    const id = makeId();
    const secret = crypto.randomUUID() + crypto.randomUUID();
    const now = Date.now();
    const retention = retentionData(String(form.get('retention') || '24h'), now);
    const meta = { id, name, description: '', size: bytes.byteLength, createdAt: new Date(now).toISOString(), expiresAt: retention.expiresAt, retention: retention.retention, downloads: 0, secretHash: await hash(secret) };
    await Promise.all([saveWithRetention(env, 'file:' + id, bytes, retention.ttl), saveWithRetention(env, 'meta:' + id, JSON.stringify(meta), retention.ttl)]);
    return json({ build: publicMeta(meta), secret, shareUrl: new URL('/i/' + id, url.origin).toString() }, 201);
  }

  const buildMatch = url.pathname.match(/^\/api\/build\/([a-z0-9]+)$/i);
  if (request.method === 'GET' && buildMatch) {
    const meta = await readMeta(env, buildMatch[1]);
    return meta ? json({ build: publicMeta(meta), shareUrl: new URL('/i/' + meta.id, url.origin).toString() }) : json({ error: 'This link has expired or does not exist.' }, 404);
  }
  if (request.method === 'PATCH' && buildMatch) {
    const meta = await readMeta(env, buildMatch[1]);
    if (!meta) return json({ error: 'Build not found or expired.' }, 404);
    const supplied = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    if (!supplied || await hash(supplied) !== meta.secretHash) return json({ error: 'Edit permission was not accepted.' }, 403);
    let body; try { body = await request.json(); } catch { return json({ error: 'Invalid edit data.' }, 400); }
    if (typeof body.name === 'string') meta.name = safeName(body.name);
    if (typeof body.description === 'string') meta.description = body.description.slice(0, 300);
    if (body.retention && RETENTION[body.retention]) {
      const retention = retentionData(body.retention, Date.now());
      meta.retention = retention.retention; meta.expiresAt = retention.expiresAt;
      await saveWithRetention(env, 'file:' + meta.id, await env.BUILDS.get('file:' + meta.id, { type: 'arrayBuffer' }), retention.ttl);
      await saveWithRetention(env, 'meta:' + meta.id, JSON.stringify(meta), retention.ttl);
    } else if (!meta.expiresAt) {
      await saveWithRetention(env, 'meta:' + meta.id, JSON.stringify(meta), null);
    } else {
      const remaining = Math.floor((Date.parse(meta.expiresAt) - Date.now()) / 1000);
      if (remaining <= 60) return json({ error: 'This build is about to expire. Choose a new retention period to save edits.' }, 409);
      await saveWithRetention(env, 'meta:' + meta.id, JSON.stringify(meta), remaining);
    }
    return json({ build: publicMeta(meta) });
  }
  if (request.method === 'DELETE' && buildMatch) {
    const meta = await readMeta(env, buildMatch[1]);
    if (!meta) return json({ error: 'Build not found or already expired.' }, 404);
    const supplied = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
    if (!supplied || await hash(supplied) !== meta.secretHash) return json({ error: 'Delete permission was not accepted.' }, 403);
    await Promise.all([env.BUILDS.delete('file:' + meta.id), env.BUILDS.delete('meta:' + meta.id)]);
    return json({ deleted: true });
  }
  const downloadMatch = url.pathname.match(/^\/download\/([a-z0-9]+)$/i);
  if (request.method === 'GET' && downloadMatch) {
    const id = downloadMatch[1];
    const meta = await readMeta(env, id);
    if (!meta) return new Response('This APK link has expired or does not exist.', { status: 404, headers });
    const data = await env.BUILDS.get('file:' + id, { type: 'arrayBuffer' });
    if (!data) return new Response('This APK file is no longer available.', { status: 404, headers });
    meta.downloads = (meta.downloads || 0) + 1;
    if (!meta.expiresAt) {
      await saveWithRetention(env, 'meta:' + id, JSON.stringify(meta), null);
    } else {
      const remaining = Math.floor((Date.parse(meta.expiresAt) - Date.now()) / 1000);
      if (remaining > 60) await saveWithRetention(env, 'meta:' + id, JSON.stringify(meta), remaining);
      // In the final minute, do not rewrite the key: that would remove its original expiry.
    }
    return new Response(data, {
      headers: {
        ...headers,
        'Content-Type': 'application/vnd.android.package-archive',
        'Content-Length': String(data.byteLength),
        'Content-Disposition': 'attachment; filename="' + safeName(meta.name) + '"',
        'Cache-Control': 'private, no-store'
      }
    });
  }
  return json({ error: 'Not found' }, 404);
}

const PAGE = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#101827"><meta name="description" content="APKDrop — upload, share and distribute Android APK builds with simple private links.">
<title>APKDrop — Android App Distribution</title>
<style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#111c2e;--panel2:#17243a;--line:#263750;--muted:#91a2ba;--text:#f4f7fb;--blue:#65a8ff;--cyan:#5ce1d3;--danger:#ff7373}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 15% -10%,#18365c 0,transparent 42%),radial-gradient(ellipse at 100% 10%,#123b45 0,transparent 30%),var(--bg);color:var(--text);font:15px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif;min-height:100vh}
a{color:inherit;text-decoration:none}.wrap{width:min(1080px,calc(100% - 32px));margin:auto}.top{height:72px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #ffffff12}.brand{display:flex;align-items:center;gap:11px;font-size:20px;font-weight:800;letter-spacing:-.6px}.logo{width:38px;height:38px;border-radius:12px;background:linear-gradient(145deg,#71b5ff,#55e0ce);display:grid;place-items:center;color:#071321;font-weight:900;font-size:20px;box-shadow:0 7px 25px #5ce1d333}.pill{border:1px solid #31516c;border-radius:99px;padding:7px 12px;color:#b9cde4;font-size:12px}.hero{text-align:center;padding:58px 0 28px}.eyebrow{color:var(--cyan);font-size:12px;font-weight:800;letter-spacing:2px;text-transform:uppercase}.hero h1{font-size:clamp(34px,6vw,58px);line-height:1.04;letter-spacing:-2.4px;margin:13px 0}.hero p{color:var(--muted);font-size:16px;max-width:610px;margin:0 auto}.accent{background:linear-gradient(90deg,#78baff,#65e5d5);color:transparent;background-clip:text}.main{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(270px,.85fr);gap:18px;padding-bottom:55px}.panel{background:linear-gradient(160deg,#15233aee,#101a2bee);border:1px solid var(--line);border-radius:22px;padding:24px;box-shadow:0 18px 55px #0003}.panel h2{font-size:18px;margin:0 0 5px}.sub{color:var(--muted);font-size:13px;margin:0 0 20px}.drop{border:1.5px dashed #466486;background:#0c1728;border-radius:17px;padding:34px 16px;text-align:center;transition:.2s;cursor:pointer}.drop.over{border-color:var(--cyan);background:#102b35}.upload-icon{width:54px;height:54px;border-radius:17px;margin:0 auto 14px;background:#203b58;display:grid;place-items:center;font-size:25px}.drop strong{display:block;font-size:16px}.drop span{display:block;color:var(--muted);font-size:12px;margin-top:5px}.btn{border:0;border-radius:12px;padding:12px 17px;font-weight:750;cursor:pointer;background:linear-gradient(100deg,#78baff,#5ce1d3);color:#071321;font-size:14px}.btn:disabled{opacity:.5;cursor:wait}.btn.secondary{background:#21334d;color:#e8f2ff;border:1px solid #38516f}.actions{display:flex;gap:9px;flex-wrap:wrap;margin-top:16px}.hint{font-size:11px;color:#8297b1;margin-top:14px}.status{display:none;margin-top:15px;padding:12px;border-radius:12px;background:#1c3048;color:#d9e9fb;font-size:13px}.status.error{background:#3b2029;color:#ffc5c5}.upload-progress{display:none;margin-top:14px;padding:14px;background:#0b1728;border:1px solid #2b4562;border-radius:14px}.progress-head,.progress-foot{display:flex;justify-content:space-between;gap:10px;align-items:center;font-size:12px}.progress-head{font-weight:750;color:#eaf4ff}.progress-foot{color:var(--muted);margin-top:9px;font-variant-numeric:tabular-nums}.progress-track{height:9px;background:#263950;border-radius:99px;overflow:hidden;margin-top:11px}.progress-fill{height:100%;width:0;background:linear-gradient(90deg,#78baff,#5ce1d3);border-radius:99px;transition:width .12s linear}.speed{color:var(--cyan);font-weight:800}.features{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:16px}.feature{background:#0e192a;border:1px solid #22334b;border-radius:13px;padding:12px;font-size:12px;color:#bdcde0}.feature b{display:block;color:#eaf3ff;font-size:13px;margin-bottom:3px}.right .feature{min-height:78px}.section-title{display:flex;justify-content:space-between;align-items:center;margin:28px 0 12px}.section-title h2{font-size:17px;margin:0}.empty{padding:22px;border:1px dashed #30445e;border-radius:14px;color:var(--muted);font-size:13px;text-align:center}.build{display:flex;gap:12px;align-items:center;padding:13px 0;border-bottom:1px solid #ffffff12}.fileicon{width:42px;height:46px;border-radius:11px;background:#203958;display:grid;place-items:center;color:#9bcaff;font-weight:900}.buildinfo{min-width:0;flex:1}.buildinfo b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}.buildinfo small{color:var(--muted);font-size:11px}.mini{border:1px solid #3b5675;background:#172941;color:#dcecff;border-radius:9px;padding:8px 10px;font-size:11px;font-weight:700;cursor:pointer}.mini.del{color:#ffaaaa;border-color:#613744}.footer{border-top:1px solid #ffffff12;padding:20px 0 35px;color:#8293aa;font-size:11px;text-align:center}.install{max-width:560px;margin:52px auto}.install .panel{text-align:center}.appmark{width:74px;height:74px;border-radius:22px;margin:0 auto 17px;background:linear-gradient(145deg,#71b5ff,#55e0ce);color:#071321;display:grid;place-items:center;font-size:31px;font-weight:900}.file-meta{display:flex;justify-content:center;gap:18px;flex-wrap:wrap;color:var(--muted);font-size:12px;margin:17px 0 22px}.download{width:100%;padding:15px;font-size:16px}.qr{background:#fff;padding:10px;border-radius:12px;width:150px;height:150px;object-fit:contain;margin:16px auto}.hidden{display:none!important}.back{display:inline-block;color:#a9c5e4;margin:16px 0;font-size:13px}.toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:#dffcf7;color:#09202b;border-radius:99px;padding:10px 16px;font-weight:700;font-size:12px;display:none;z-index:5}
@media(max-width:760px){.main{grid-template-columns:1fr}.hero{padding-top:43px}.panel{padding:19px}.right{order:2}.top{height:64px}.pill{font-size:10px}.install{margin:26px auto}.wrap{width:min(100% - 24px,600px)}}
</style></head>
<body><div class="wrap"><header class="top"><a class="brand" href="/"><span class="logo">A</span>APKDrop</a><span class="pill">FREE • ANDROID APK SHARING</span></header>
<main id="home"><section class="hero"><div class="eyebrow">BUILD · SHARE · INSTALL</div><h1>Your APKs, <span class="accent">one link away.</span></h1><p>Upload an Android app build and get a private share link in seconds. No tester account required.</p></section>
<section class="main"><div><div class="panel"><h2>Upload your APK</h2><p class="sub">Choose an .apk file from your phone or computer.</p><input id="file" type="file" accept=".apk,application/vnd.android.package-archive" hidden>
<label for="retention" style="display:block;text-align:left;font-size:12px;color:#b9cde4;margin:0 0 8px">Keep this APK for</label><select id="retention" style="width:100%;padding:12px;margin-bottom:14px;background:#0c1728;color:#eaf3ff;border:1px solid #38516f;border-radius:11px"><option value="24h">24 hours</option><option value="7d">7 days</option><option value="3m">3 months</option><option value="12y">12 years</option><option value="permanent">Permanent (no automatic expiry)</option></select><div class="drop" id="drop"><div class="upload-icon">↑</div><strong>Drop your APK here</strong><span>or tap to browse files</span><div class="actions" style="justify-content:center"><button class="btn" id="choose">Choose APK</button></div><span style="margin-top:12px">Maximum file size: 20 MB</span></div>
<div class="status" id="status"></div><div class="upload-progress" id="uploadProgress"><div class="progress-head"><span id="progressLabel">Uploading APK…</span><span id="progressPercent">0%</span></div><div class="progress-track"><div class="progress-fill" id="progressFill"></div></div><div class="progress-foot"><span id="progressBytes">0 B / 0 B</span><span class="speed" id="progressSpeed">0 KB/s</span></div></div><div class="hint">Choose how long each APK stays available. Permanent storage has no automatic expiry; free-tier quotas still apply.</div>
<div class="features"><div class="feature"><b>Instant share link</b>One unique link per build</div><div class="feature"><b>QR code</b>Easy phone-to-phone sharing</div><div class="feature"><b>No account</b>Upload without signing up</div><div class="feature"><b>Direct APK</b>Download the original file</div></div></div>
<div class="section-title"><h2>Your recent uploads</h2><button class="mini" id="refresh">Refresh</button></div><div class="panel" id="history"><div class="empty">Your uploads will appear here on this device.</div></div></div>
<aside class="right"><div class="panel"><h2>Simple app distribution</h2><p class="sub">A lightweight way to share Android test builds.</p><div class="feature"><b>01 · Upload</b>Select your APK file.</div><div class="feature" style="margin-top:9px"><b>02 · Share</b>Copy the link or show its QR code.</div><div class="feature" style="margin-top:9px"><b>03 · Install</b>Open the link on Android and download.</div><div class="hint">Android may ask the recipient to allow installs from their browser. Only install apps from people you trust.</div></div></aside></section></main>
<main id="install" class="install hidden"><a class="back" href="/">← Back to APKDrop</a><div class="panel"><div class="appmark">A</div><div class="eyebrow">APKDROP SHARE</div><h1 id="appname" style="font-size:26px;letter-spacing:-.8px;margin:9px 0">Loading app…</h1><p class="sub" id="shareinfo">Checking this build</p><p class="hint" id="appdesc"></p><div class="file-meta"><span id="filesize">—</span><span id="created">—</span><span id="downloads">— downloads</span></div><a class="btn download" id="download" href="#">↓ Download APK</a><div id="qrbox"><p class="hint">Scan to open this download page on another device</p><img class="qr" id="qr" alt="QR code for APK link"></div><p class="hint">Only download APKs from sources you trust. APKDrop does not verify app safety.</p></div></main>
<footer class="footer">APKDrop · Android build sharing · Choose your own retention</footer></div><div class="toast" id="toast"></div>
<script>
const $=id=>document.getElementById(id);
const fmt=n=>n<1024*1024?(n/1024).toFixed(0)+' KB':(n/1024/1024).toFixed(1)+' MB';
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(t){$('toast').textContent=t;$('toast').style.display='block';setTimeout(()=>$('toast').style.display='none',2400)}
function records(){try{return JSON.parse(localStorage.getItem('apkdrop-builds')||'[]')}catch{return []}}
function saveRecords(a){localStorage.setItem('apkdrop-builds',JSON.stringify(a.slice(0,30)))}
function showStatus(msg,bad){$('status').textContent=msg;$('status').className='status'+(bad?' error':'');$('status').style.display='block'}
function niceDate(s){return new Date(s).toLocaleString()}
function retentionLabel(v){return ({'24h':'24 hours','7d':'7 days','3m':'3 months','12y':'12 years','permanent':'Permanent'})[v]||'24 hours'}
async function renderHistory(){
 const box=$('history'),items=records(); if(!items.length){box.innerHTML='<div class="empty">Your uploads will appear here on this device.</div>';return}
 box.innerHTML='';
 for(const item of items){
  const row=document.createElement('div');row.className='build';
  let info={};try{const r=await fetch('/api/build/'+encodeURIComponent(item.id));if(r.ok)info=(await r.json()).build;else throw 0}catch{info={name:item.name,size:item.size,downloads:0,expired:true}}
  row.innerHTML='<div class="fileicon">APK</div><div class="buildinfo"><b>'+esc(info.name||item.name)+'</b><small>'+(info.expired?'Expired or unavailable':fmt(info.size||item.size)+' · '+(info.downloads||0)+' downloads · '+retentionLabel(info.retention)+' · '+(info.expiresAt?'Until '+niceDate(info.expiresAt):'No expiry'))+'</small></div><button class="mini edit">Edit</button><button class="mini copy">Copy</button><button class="mini del">Delete</button>';
  row.querySelector('.edit').onclick=async()=>{const name=prompt('APK display name:',info.name||item.name);if(name===null)return;const description=prompt('Description (optional):',info.description||'');if(description===null)return;const choices=['24h','7d','3m','12y','permanent'];const current=choices.indexOf(info.retention||'24h');const picked=prompt('Retention: 1=24 hours, 2=7 days, 3=3 months, 4=12 years, 5=Permanent',String(current+1));if(picked===null)return;const retention=choices[Number(picked)-1];if(!retention){toast('Invalid retention choice');return}const res=await fetch('/api/build/'+item.id,{method:'PATCH',headers:{'Content-Type':'application/json',Authorization:'Bearer '+item.secret},body:JSON.stringify((()=>{const changes={name,description};if(retention!==(info.retention||'24h'))changes.retention=retention;return changes})())});const result=await res.json();if(!res.ok){toast(result.error||'Could not edit');return}item.name=result.build.name;item.retention=result.build.retention;saveRecords(records().map(x=>x.id===item.id?item:x));renderHistory();toast('Build details updated')};
  row.querySelector('.copy').onclick=()=>copy(location.origin+'/i/'+item.id);
  row.querySelector('.del').onclick=async()=>{if(!confirm('Delete this uploaded APK?'))return;const r=await fetch('/api/build/'+item.id,{method:'DELETE',headers:{Authorization:'Bearer '+item.secret}});if(r.ok){saveRecords(records().filter(x=>x.id!==item.id));renderHistory();toast('Build deleted')}else toast('Could not delete this build')};
  box.appendChild(row);
 }
}
async function copy(t){try{await navigator.clipboard.writeText(t);toast('Link copied')}catch{prompt('Copy this link:',t)}}
$('choose').onclick=()=>$('file').click();$('drop').onclick=e=>{if(e.target.id!=='choose')$('file').click()};
$('file').onchange=()=>upload($('file').files[0]);
$('drop').ondragover=e=>{e.preventDefault();$('drop').classList.add('over')};$('drop').ondragleave=()=>$('drop').classList.remove('over');
$('drop').ondrop=e=>{e.preventDefault();$('drop').classList.remove('over');upload(e.dataTransfer.files[0])};
$('refresh').onclick=renderHistory;
function humanBytes(n){if(n<1024)return n+' B';if(n<1024*1024)return (n/1024).toFixed(1)+' KB';return (n/1024/1024).toFixed(2)+' MB'}
function uploadWithProgress(file){
 return new Promise((resolve,reject)=>{
  const xhr=new XMLHttpRequest(),fd=new FormData(),started=performance.now();let lastTime=started,lastLoaded=0,speed=0;
  fd.append('file',file);$('uploadProgress').style.display='block';$('progressLabel').textContent='Uploading APK…';$('progressPercent').textContent='0%';$('progressFill').style.width='0%';$('progressBytes').textContent='0 B / '+humanBytes(file.size);$('progressSpeed').textContent='Starting…';
  xhr.open('POST','/api/upload');xhr.responseType='json';
  xhr.upload.onprogress=e=>{
   if(!e.lengthComputable)return;
   const now=performance.now(),dt=(now-lastTime)/1000;
   if(dt>0.15){const instant=(e.loaded-lastLoaded)/dt;speed=speed?speed*.65+instant*.35:instant;lastTime=now;lastLoaded=e.loaded}
   const pct=Math.min(100,Math.round(e.loaded/e.total*100));
   $('progressPercent').textContent=pct+'%';$('progressFill').style.width=pct+'%';$('progressBytes').textContent=humanBytes(e.loaded)+' / '+humanBytes(e.total);$('progressSpeed').textContent=speed>=1024*1024?(speed/1024/1024).toFixed(2)+' MB/s':(speed/1024).toFixed(0)+' KB/s';
  };
  xhr.onload=()=>{const data=xhr.response||{};if(xhr.status>=200&&xhr.status<300){$('progressLabel').textContent='Upload complete';$('progressPercent').textContent='100%';$('progressFill').style.width='100%';$('progressBytes').textContent=humanBytes(file.size)+' / '+humanBytes(file.size);$('progressSpeed').textContent='Completed';resolve(data)}else reject(new Error(data.error||'Upload failed'))};
  xhr.onerror=()=>reject(new Error('Network error. Check your connection and try again.'));
  xhr.onabort=()=>reject(new Error('Upload cancelled.'));
  xhr.send(fd);
 });
}
async function upload(file){
 if(!file)return;if(!file.name.toLowerCase().endsWith('.apk')){showStatus('Please choose an .apk file.',true);return}
 if(file.size>20*1024*1024){showStatus('This free version supports APKs up to 20 MB.',true);return}
 $('choose').disabled=true;$('choose').textContent='Uploading…';showStatus('Uploading your APK securely…');
 try{
  const data=await uploadWithProgress(file);
  const item={id:data.build.id,secret:data.secret,name:data.build.name,size:data.build.size,retention:data.build.retention};
  saveRecords([item,...records().filter(x=>x.id!==item.id)]);
  showStatus('Upload complete! Your share link is ready.');await renderHistory();showShare(data.shareUrl,data.build);
 }catch(e){showStatus(e.message||'Upload failed. Please try again.',true);$('progressLabel').textContent='Upload failed';$('progressSpeed').textContent='—'}
 finally{$('choose').disabled=false;$('choose').textContent='Choose APK';$('file').value=''}
}
function showShare(url,b){
 const dlg=document.createElement('div');dlg.style.cssText='position:fixed;inset:0;background:#050b15dd;display:grid;place-items:center;padding:18px;z-index:10';
 dlg.innerHTML='<div class="panel" style="width:min(100%,460px);text-align:center"><div class="eyebrow">UPLOAD COMPLETE</div><h2 style="font-size:22px;margin:9px 0">Your link is ready</h2><p class="sub">'+esc(b.name)+' · '+fmt(b.size)+'</p><input readonly value="'+esc(url)+'" style="width:100%;padding:13px;background:#091422;border:1px solid #304965;border-radius:10px;color:#dceeff"><div class="actions" style="justify-content:center"><button class="btn copylink">Copy share link</button><button class="btn secondary openlink">Open page</button></div><p class="hint">Retention: '+retentionLabel(b.retention)+'.</p><button class="mini close" style="margin-top:8px">Close</button></div>';
 dlg.querySelector('.copylink').onclick=()=>copy(url);dlg.querySelector('.openlink').onclick=()=>location.href=url;dlg.querySelector('.close').onclick=()=>dlg.remove();document.body.appendChild(dlg);
}
async function loadInstall(id){
 $('home').classList.add('hidden');$('install').classList.remove('hidden');
 try{const r=await fetch('/api/build/'+encodeURIComponent(id));const d=await r.json();if(!r.ok)throw new Error(d.error||'This link has expired.');
 const b=d.build;$('appname').textContent=b.name;$('shareinfo').textContent='Android application package';$('appdesc').textContent=b.description||'';$('filesize').textContent=fmt(b.size);$('created').textContent='Uploaded '+niceDate(b.createdAt);$('downloads').textContent=(b.downloads||0)+' downloads';$('download').href='/download/'+encodeURIComponent(id);$('qr').src='https://api.qrserver.com/v1/create-qr-code/?size=180x180&data='+encodeURIComponent(location.href);
 }catch(e){$('appname').textContent='Link unavailable';$('shareinfo').textContent=e.message;$('download').classList.add('hidden');$('qrbox').classList.add('hidden')}
}
const m=location.pathname.match(/^\/i\/([a-z0-9]+)$/i);if(m)loadInstall(m[1]);else renderHistory();
</script></body></html>`;

export default {
 async fetch(request, env) {
  const url = new URL(request.url);
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/download/')) return handleApi(request, env, url);
  if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', { status: 405, headers });
  return new Response(PAGE, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...headers } });
 }
};
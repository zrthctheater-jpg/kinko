'use strict';
const $ = id => document.getElementById(id);
const CHUNK = 4 * 1024 * 1024, ITER = 600000;
const enc = new TextEncoder(), dec = new TextDecoder();
let db, master = null, urls = [], current = null, busy = false, fails = 0, session = 0;

const req = r => new Promise((ok, ng) => { r.onsuccess = () => ok(r.result); r.onerror = () => ng(r.error); });
const done = t => new Promise((ok, ng) => { t.oncomplete = ok; t.onerror = t.onabort = () => ng(t.error); });
function openDB() {
  const r = indexedDB.open('vault', 1);
  r.onupgradeneeded = () => ['conf', 'meta', 'chunks'].forEach(s => r.result.createObjectStore(s));
  return req(r);
}
const get = (s, k) => req(db.transaction(s).objectStore(s).get(k));
const rand = n => crypto.getRandomValues(new Uint8Array(n));
async function seal(key, data, aad = '') {
  const iv = rand(12);
  return { iv, ct: await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, data) };
}
const unseal = (key, box, aad = '') => crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.iv, additionalData: enc.encode(aad) }, key, box.ct);
async function passKey(pass, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
const masterFrom = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

// 端末鍵は取り出せない形でこの端末にだけ保存する。パスコードと両方ないと開かない
async function create(pass) {
  const device = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const salt = rand(16), raw = rand(32);
  const inner = await seal(await passKey(pass, salt), raw);
  const packed = new Uint8Array(12 + inner.ct.byteLength);
  packed.set(inner.iv); packed.set(new Uint8Array(inner.ct), 12);
  const outer = await seal(device, packed);
  const t = db.transaction('conf', 'readwrite');
  t.objectStore('conf').put({ device, salt, outer }, 'main');
  await done(t);
  master = await masterFrom(raw);
  raw.fill(0);
}
async function unlock(pass) {
  const c = await get('conf', 'main');
  const packed = new Uint8Array(await unseal(c.device, c.outer));
  const raw = await unseal(await passKey(pass, c.salt), { iv: packed.slice(0, 12), ct: packed.slice(12) });
  master = await masterFrom(raw);
}

// 撮影日時：写真はEXIF、動画はmvhd、次にファイル名から読む
function exifDate(u) {
  const v = new DataView(u.buffer, u.byteOffset, u.byteLength);
  for (let i = u.indexOf(0x45); i >= 0 && i + 14 < u.length; i = u.indexOf(0x45, i + 1)) {
    if (u[i + 1] !== 0x78 || u[i + 2] !== 0x69 || u[i + 3] !== 0x66 || u[i + 4] || u[i + 5]) continue;
    const base = i + 6, le = u[base] === 0x49;
    if (!le && u[base] !== 0x4d) continue;
    try {
      const u16 = o => v.getUint16(base + o, le), u32 = o => v.getUint32(base + o, le);
      const ifd = o => { const m = {}; for (let n = 0; n < u16(o); n++) { const e = o + 2 + n * 12; m[u16(e)] = u32(e + 8); } return m; };
      const root = ifd(u32(4)), sub = root[0x8769] ? ifd(root[0x8769]) : {};
      const at = sub[0x9003] || root[0x0132];
      if (!at) continue;
      const t = String.fromCharCode(...u.subarray(base + at, base + at + 19)).match(/^(\d{4}):(\d\d):(\d\d) (\d\d):(\d\d):(\d\d)/);
      if (t && +t[1] > 1970) return new Date(t[1], t[2] - 1, t[3], t[4], t[5], t[6]).getTime();
    } catch {}
  }
  return null;
}
function mvhdDate(u) {
  const v = new DataView(u.buffer, u.byteOffset, u.byteLength);
  const find = (from, to, name) => {
    for (let o = from; o + 8 <= to;) {
      let size = v.getUint32(o), head = 8;
      if (size === 1) { size = Number(v.getBigUint64(o + 8)); head = 16; } else if (size === 0) size = to - o;
      if (size < head) return null;
      if (String.fromCharCode(...u.subarray(o + 4, o + 8)) === name) return [o + head, Math.min(o + size, to)];
      o += size;
    }
    return null;
  };
  try {
    const moov = find(0, u.length, 'moov'), mvhd = moov && find(moov[0], moov[1], 'mvhd');
    if (!mvhd) return null;
    const p = mvhd[0], sec = u[p] === 1 ? Number(v.getBigUint64(p + 4)) : v.getUint32(p + 4);
    const ms = (sec - 2082844800) * 1000;
    return ms > 0 ? ms : null;
  } catch { return null; }
}
function nameDate(name) {
  const t = name.match(/(20\d\d)(\d\d)(\d\d)[_-](\d\d)(\d\d)(\d\d)/);
  if (!t) return null;
  const a = [+t[1], t[2] - 1, +t[3], +t[4], +t[5], +t[6]];
  return name.startsWith('PXL_') ? Date.UTC(...a) : new Date(...a).getTime();
}
async function takenDate(file) {
  let found = null;
  if (/^(image|video)\//.test(file.type)) {
    const u = new Uint8Array(await file.arrayBuffer());
    found = file.type.startsWith('image/') ? exifDate(u) : mvhdDate(u);
  }
  return found || nameDate(file.name);
}
async function videoThumb(file) {
  const url = URL.createObjectURL(file), v = document.createElement('video');
  v.muted = true; v.playsInline = true; v.preload = 'auto';
  v.style.cssText = 'position:fixed;left:-10000px;width:10px';
  const wait = name => new Promise((ok, ng) => {
    const t = setTimeout(ng, 8000);
    v.addEventListener(name, () => { clearTimeout(t); ok(); }, { once: true });
  });
  try {
    const loaded = wait('loadeddata');
    document.body.append(v); v.src = url; v.load();
    v.play().then(() => v.pause()).catch(() => {});
    await loaded;
    v.pause();
    const seeked = wait('seeked');
    v.currentTime = Math.min(0.5, (v.duration || 1) / 2);
    await seeked;
    return square(v, v.videoWidth, v.videoHeight);
  } catch { return null; } finally { v.remove(); URL.revokeObjectURL(url); }
}
function square(src, w, h) {
  if (!w || !h) return null;
  const c = document.createElement('canvas'); c.width = c.height = 240;
  const s = Math.min(w, h);
  c.getContext('2d').drawImage(src, (w - s) / 2, (h - s) / 2, s, s, 0, 0, 240, 240);
  return c.toDataURL('image/jpeg', 0.7);
}
async function thumb(file) {
  if (file.type.startsWith('video/')) return videoThumb(file);
  if (!file.type.startsWith('image/')) return null;
  const url = URL.createObjectURL(file);
  try {
    const img = new Image(); img.src = url; await img.decode();
    return square(img, img.naturalWidth, img.naturalHeight);
  } catch { return null; } finally { URL.revokeObjectURL(url); }
}
async function addFile(key, file) {
  const id = [...rand(16)].map(b => b.toString(16).padStart(2, '0')).join('');
  const count = Math.max(1, Math.ceil(file.size / CHUNK));
  for (let i = 0; i < count; i++) {
    const box = await seal(key, await file.slice(i * CHUNK, (i + 1) * CHUNK).arrayBuffer(), `${id}:${i}:${count}`);
    const t = db.transaction('chunks', 'readwrite'); t.objectStore('chunks').put(box, `${id}:${i}`); await done(t);
  }
  const info = { name: file.name, type: file.type, date: Date.now(), count, v: 2,
    taken: await takenDate(file) || file.lastModified, thumb: await thumb(file) };
  await saveMeta(key, id, info);
}
async function saveMeta(key, id, info) {
  const box = await seal(key, enc.encode(JSON.stringify(info)), id);
  const t = db.transaction('meta', 'readwrite'); t.objectStore('meta').put(box, id); await done(t);
}
async function list() {
  const key = master, s = db.transaction('meta').objectStore('meta');
  const [ids, boxes] = await Promise.all([req(s.getAllKeys()), req(s.getAll())]);
  const items = await Promise.all(ids.map(async (id, i) => ({ id, ...JSON.parse(dec.decode(await unseal(key, boxes[i], id))) })));
  return items.sort((a, b) => (b.taken || b.date) - (a.taken || a.date));
}
async function render() {
  const s = session, items = await list();
  if (s !== session) return;
  $('grid').replaceChildren(...items.map(m => {
    const b = document.createElement('button'); b.className = 'cell';
    if (m.thumb) { const i = new Image(); i.src = m.thumb; i.alt = m.name; b.append(i); }
    else b.textContent = (m.type.startsWith('video') ? '🎬 ' : m.type.startsWith('audio') ? '🎵 ' : m.type.startsWith('image') ? '🖼 ' : '📄 ') + m.name;
    b.onclick = () => view(m).catch(() => { $('status').textContent = '開けませんでした'; });
    return b;
  }));
  $('status').textContent = `${items.length}件`;
}
async function load(key, m) {
  const parts = [];
  for (let i = 0; i < m.count; i++) parts.push(await unseal(key, await get('chunks', `${m.id}:${i}`), `${m.id}:${i}:${m.count}`));
  return new File(parts, m.name, { type: m.type });
}
// 以前に追加した分の撮影日時とサムネイルを埋める
let upgrading = false;
async function upgrade() {
  if (upgrading || !master) return;
  upgrading = true;
  const s = session, key = master;
  try {
    const old = (await list()).filter(m => m.v !== 2);
    for (let n = 0; n < old.length && s === session; n++) {
      $('status').textContent = `日時とサムネイルを読み取り中 ${n + 1}/${old.length}`;
      try {
        const { id, ...info } = old[n], file = await load(key, old[n]);
        info.taken = await takenDate(file);
        info.thumb = info.thumb || await thumb(file);
        if (s !== session) break;
        if (info.thumb || !info.type.startsWith('video/')) info.v = 2;
        await saveMeta(key, id, info);
      } catch (err) { console.warn(err); }
    }
    if (old.length && s === session) await render();
  } finally { upgrading = false; }
  if (s !== session && master) upgrade();
}
async function view(m) {
  const s = session, key = master, file = await load(key, m);
  if (s !== session) return;
  closeViewer();
  const url = URL.createObjectURL(file); urls.push(url);
  const kind = m.type.split('/')[0];
  const el = document.createElement(kind === 'video' ? 'video' : kind === 'audio' ? 'audio' : kind === 'image' ? 'img' : 'p');
  if (el.tagName === 'P') el.textContent = `${m.name}：ここでは表示できません。「書き出す」で開いてください。`;
  if (el.tagName !== 'P') el.src = url; el.controls = true; el.playsInline = true;
  current = { ...m, file };
  $('media').replaceChildren(el); $('viewer').hidden = false;
}
function closeViewer() {
  $('viewer').hidden = true; $('media').replaceChildren();
  urls.forEach(URL.revokeObjectURL); urls = []; current = null;
}
function lock() {
  session++; master = null; closeViewer();
  $('grid').replaceChildren(); $('app').hidden = true; $('gate').hidden = false;
  $('pass').value = $('pass2').value = '';
}
async function gate() {
  const first = !(await get('conf', 'main'));
  $('pass2').hidden = !first;
  $('go').textContent = first ? '作成する' : '開く';
  $('gateNote').textContent = first ? 'iPhoneとは別のパスコードを6文字以上で決めてください。忘れると中身は戻せません。' : '';
}
$('go').onclick = async () => {
  const p = $('pass').value, first = !$('pass2').hidden;
  if (first && (p.length < 6 || p !== $('pass2').value)) { $('msg').textContent = '6文字以上で、2回同じものを入れてください'; return; }
  $('go').disabled = true; $('msg').textContent = '確認中…';
  try {
    await (first ? create(p) : unlock(p));
    fails = 0; $('msg').textContent = ''; $('pass').value = $('pass2').value = '';
    $('gate').hidden = true; $('app').hidden = false;
    navigator.storage?.persist?.();
    await gate(); await render(); upgrade().catch(console.warn);
  } catch (err) {
    console.warn(err);
    fails++; await new Promise(r => setTimeout(r, Math.min(fails * 1000, 15000)));
    $('msg').textContent = `${first ? '作成できませんでした' : '開けませんでした'}（${err.name}）`;
  }
  $('go').disabled = false;
};
$('add').onchange = async e => {
  const files = [...e.target.files], key = master; e.target.value = '';
  if (!key) { $('msg').textContent = 'ロックされました。開いてからもう一度追加してください'; return; }
  busy = true; let n = 0;
  try {
    for (const f of files) { $('status').textContent = `暗号化中 ${++n}/${files.length}`; await addFile(key, f); }
    if (master) await render();
    $('status').textContent += '　追加しました。「写真」の元データは手で削除してください';
  } catch { $('status').textContent = `${n}件目で失敗しました。空き容量を確認してください`; }
  busy = false;
  if (document.hidden) lock();
};
$('lockBtn').onclick = lock;
$('close').onclick = closeViewer;
$('share').onclick = async () => {
  picking = true;
  try { await navigator.share?.({ files: [current.file] }); } catch {}
  picking = false;
};
$('del').onclick = async () => {
  picking = true;
  const yes = confirm('この1件を削除します。元に戻せません。');
  picking = false;
  if (!yes) return;
  const { id, count } = current;
  const t = db.transaction(['meta', 'chunks'], 'readwrite');
  t.objectStore('meta').delete(id);
  for (let i = 0; i < count; i++) t.objectStore('chunks').delete(`${id}:${i}`);
  await done(t); closeViewer(); await render();
};
// 画面を離れたら即ロック（アプリ切り替え画面にも中身を残さない）
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) { document.body.style.visibility = ''; return; }
  document.body.style.visibility = 'hidden';
  if (!busy) lock();
});
// アプリ切り替え画面に入った時点でロックする。ファイル選択・共有・確認の表示中は除く
let picking = false;
document.addEventListener('pointerdown', () => { picking = false; }, true);
$('add').addEventListener('click', () => { picking = true; });
$('add').addEventListener('cancel', () => { picking = false; });
$('add').addEventListener('change', () => { picking = false; });
const leave = () => { if (master && !busy && !picking) lock(); };
window.addEventListener('blur', leave);
window.addEventListener('pagehide', leave);
openDB().then(d => { db = d; return gate(); });
// 新しい版があれば取り込んで読み込み直す（作業中は次の起動まで待つ）
if ('serviceWorker' in navigator) {
  const had = !!navigator.serviceWorker.controller;
  navigator.serviceWorker.addEventListener('controllerchange', () => { if (had && !busy && !picking) location.reload(); });
  navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).then(reg => {
    document.addEventListener('visibilitychange', () => { if (!document.hidden) reg.update().catch(() => {}); });
  });
}

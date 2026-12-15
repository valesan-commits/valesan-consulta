/* Valesan Consulta — app de solo consulta para el móvil.
   Los datos llegan en un archivo .vsc cifrado (AES-256-GCM, clave PBKDF2-SHA256) que genera Valesan Facturación.
   Se guardan cifrados en este móvil (IndexedDB) y solo se descifran en memoria al entrar. */
'use strict';
const APP_VERSION = '1.5';
const AAD = new TextEncoder().encode('valesan-consulta-1');
const LOCK_AFTER_MS = 5 * 60 * 1000;     // se bloquea si pasa 5 minutos en segundo plano
const PAGE = 60;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const eur = (n) => new Intl.NumberFormat('es-ES', {style: 'currency', currency: 'EUR'}).format(+n || 0);
const num = (n) => new Intl.NumberFormat('es-ES', {maximumFractionDigits: 2}).format(+n || 0);
const fdate = (d) => (d && d.length >= 10) ? `${d.slice(8, 10)}/${d.slice(5, 7)}/${d.slice(0, 4)}` : (d || '');
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64e = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fold = (s) => String(s || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
const MONTHS = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre'];

/* ---------- Almacén local (IndexedDB) ---------- */
const kv = {
  db: null,
  open() {
    if (this.db) return Promise.resolve(this.db);
    return new Promise((ok, ko) => {
      const r = indexedDB.open('valesan-consulta', 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => ok(this.db = r.result);
      r.onerror = () => ko(r.error);
    });
  },
  async get(k) { const db = await this.open(); return new Promise((ok, ko) => { const r = db.transaction('kv').objectStore('kv').get(k); r.onsuccess = () => ok(r.result); r.onerror = () => ko(r.error); }); },
  async set(k, v) { const db = await this.open(); return new Promise((ok, ko) => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = () => ok(); t.onerror = () => ko(t.error); }); },
  async del(k) { const db = await this.open(); return new Promise((ok, ko) => { const t = db.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = () => ok(); t.onerror = () => ko(t.error); }); },
};

/* ---------- Cifrado ---------- */
async function decryptFile(text, password) {
  let box;
  try { box = JSON.parse(text); } catch { throw new Error('El archivo no es un archivo de Valesan Consulta.'); }
  if (box.app !== 'valesan-consulta' || box.v !== 1) throw new Error('El archivo no es un archivo de Valesan Consulta.');
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt: b64d(box.salt), iterations: box.iter},
    base, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
  let plain;
  try { plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b64d(box.iv), additionalData: AAD}, key, b64d(box.ct)); }
  catch { throw new Error('Contraseña incorrecta.'); }
  const stream = new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'));
  return JSON.parse(await new Response(stream).text());
}

/* ---------- Huella (llave de acceso con la extensión PRF) ---------- */
const bio = {
  supported: () => !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext),
  async keyFrom(prfBytes) {
    const base = await crypto.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: new TextEncoder().encode('valesan-consulta-bio')},
      base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
  },
  async prf(credId, salt) {
    const res = await navigator.credentials.get({publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)), timeout: 60000, userVerification: 'required',
      allowCredentials: [{type: 'public-key', id: credId}],
      extensions: {prf: {eval: {first: salt}}}}});
    const out = res.getClientExtensionResults().prf;
    if (!out || !out.results || !out.results.first) throw new Error('Este móvil no permite usar la huella en apps web.');
    return new Uint8Array(out.results.first);
  },
  async enable(password) {
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const cred = await navigator.credentials.create({publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)), timeout: 60000,
      rp: {name: 'Valesan Consulta', id: location.hostname},
      user: {id: crypto.getRandomValues(new Uint8Array(16)), name: 'valesan-consulta', displayName: 'Valesan Consulta'},
      pubKeyCredParams: [{type: 'public-key', alg: -7}, {type: 'public-key', alg: -257}],
      authenticatorSelection: {authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred'},
      extensions: {prf: {eval: {first: salt}}}}});
    const ext = cred.getClientExtensionResults().prf;
    if (ext && ext.enabled === false) throw new Error('Este móvil no permite usar la huella en apps web.');
    const credId = new Uint8Array(cred.rawId);
    const prfBytes = (ext && ext.results && ext.results.first) ? new Uint8Array(ext.results.first) : await this.prf(credId, salt);
    const key = await this.keyFrom(prfBytes);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, new TextEncoder().encode(password));
    await kv.set('bio', {credId: b64e(credId), salt: b64e(salt), iv: b64e(iv), wrapped: b64e(wrapped)});
  },
  async password() {
    const b = await kv.get('bio');
    if (!b) throw new Error('La huella no está activada.');
    const key = await this.keyFrom(await this.prf(b64d(b.credId), b64d(b.salt)));
    try {
      const plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b64d(b.iv)}, key, b64d(b.wrapped));
      return new TextDecoder().decode(plain);
    } catch { throw new Error('No se pudo usar la huella. Entra con la contraseña.'); }
  },
};

/* ---------- Estado ---------- */
let D = null;            // datos descifrados (solo en memoria)
let PASS = null;         // contraseña (solo en memoria mientras está desbloqueada)
let pendingText = null;  // archivo nuevo elegido, pendiente de contraseña
let tab = 'home', filter = {}, shown = PAGE, hiddenAt = 0;
let C = new Map();       // clientes por id

function toast(msg) {
  const t = document.createElement('div'); t.className = 'toast'; t.textContent = msg;
  document.body.appendChild(t); setTimeout(() => t.remove(), 2600);
}

/* ---------- Bloqueo ---------- */
async function showLock(msg = '') {
  D = null; PASS = null; C = new Map();
  $('app').classList.add('hidden'); $('sheet').classList.add('hidden'); $('lock').classList.remove('hidden');
  $('lockError').textContent = msg; $('pass').value = '';
  const file = await kv.get('file'), hasBio = !!(await kv.get('bio'));
  $('lockLoad').classList.toggle('hidden', !!file || !!pendingText);
  $('lockBio').classList.toggle('hidden', !file || !hasBio || !!pendingText);
  $('lockPass').classList.toggle('hidden', !(file || pendingText) || (hasBio && !pendingText && !$('lockBio').dataset.usePass));
  const meta = await kv.get('meta');
  $('lockInfo').textContent = pendingText ? 'Escribe la contraseña para abrir los datos nuevos.'
    : file ? `Datos del ${meta ? fdate(meta.generated) + ' ' + (meta.generated || '').slice(11, 16) : ''}` : 'Consulta de presupuestos, facturas y clientes.';
}

async function openWith(password, text) {
  const data = await decryptFile(text, password);
  await kv.set('file', text);
  await kv.set('meta', {generated: data.generated, version: data.version, company: data.company});
  D = data; PASS = password; pendingText = null;
  C = new Map(D.customers.map((c) => [c.id, c]));
  _byNif = null;
  $('lock').classList.add('hidden'); $('app').classList.remove('hidden');
  setTab(tab);
}

async function enterWithPassword() {
  const p = $('pass').value;
  if (!p) return;
  $('lockError').textContent = 'Abriendo…';
  try {
    const text = pendingText || await kv.get('file');
    await openWith(p, text);
    if (bio.supported() && !(await kv.get('bio')) && !(await kv.get('bioAsked'))) offerBio();
  } catch (e) { $('lockError').textContent = e.message; }
}

async function enterWithBio() {
  $('lockError').textContent = '';
  try {
    const p = await bio.password();
    await openWith(p, pendingText || await kv.get('file'));
  } catch (e) {
    $('lockBio').dataset.usePass = '1'; await showLock(e.name === 'NotAllowedError' ? 'Huella cancelada.' : e.message);
  }
}

function offerBio() {
  kv.set('bioAsked', true);
  sheet(`<div class="d-num">Entrar con huella</div>
    <p>¿Quieres entrar a partir de ahora con tu huella (o la cara o el PIN del móvil) en lugar de la contraseña?</p>
    <p class="muted small">La contraseña queda guardada dentro del móvil, cifrada y solo se abre con tu huella.</p>
    <div class="stack"><button class="btn primary big" id="bioYes">Sí, activar huella</button><button class="btn link" id="bioNo">Ahora no</button></div>`);
  $('bioYes').onclick = async () => {
    try { await bio.enable(PASS); closeSheet(); toast('Huella activada'); }
    catch (e) { closeSheet(); toast(e.name === 'NotAllowedError' ? 'Huella cancelada' : e.message); }
  };
  $('bioNo').onclick = closeSheet;
}

async function readFile(input) {
  const f = input.files && input.files[0]; input.value = '';
  if (!f) return;
  const text = await f.text();
  try { const box = JSON.parse(text); if (box.app !== 'valesan-consulta') throw 0; }
  catch { toast('Ese archivo no es de Valesan Consulta'); return; }
  if (PASS) {   // ya desbloqueada: se abre con la misma contraseña
    try { await openWith(PASS, text); toast('Datos actualizados'); return; } catch { /* la contraseña cambió */ }
  }
  pendingText = text;
  if (await kv.get('bio')) {
    try { const p = await bio.password(); await openWith(p, text); toast('Datos actualizados'); return; } catch { /* sigue con contraseña */ }
  }
  await showLock();
}

/* ---------- Cálculos ---------- */
const isRect = (i) => i.kind === 'Rectificativa';
const isPending = (i) => ['Pendiente', 'Devuelta', 'Cobro parcial'].includes(i.coll) && i.status !== 'Rectificada' && !isRect(i);
const owed = (i) => Math.max(0, (i.total || 0) - (i.paid || 0));  // 1.5: lo que falta (cobros parciales)
const custName = (id) => (C.get(id) || {}).name || '';
function allInvoices() {
  const own = D.invoices.map((i) => ({...i, own: true, name: custName(i.c), nif: (C.get(i.c) || {}).nif || ''}));
  const old = D.hist.map((h) => ({...h, own: false, coll: '', status: ''}));
  return own.concat(old).sort((a, b) => (b.date || '').localeCompare(a.date || '') || (b.n || '').localeCompare(a.n || ''));
}
function sums(list) { return list.reduce((s, i) => (s.base += i.base, s.vat += i.vat, s.total += i.total, s), {base: 0, vat: 0, total: 0}); }

/* ---------- Vistas ---------- */
function setTab(t) {
  tab = t; filter = {}; shown = PAGE; $('search').value = '';
  const sub = ['pur', 'sta', 'adm'].includes(t);   // 1.1: pantallas dentro de «Más»
  document.querySelectorAll('.tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === (sub ? 'more' : t)));
  const titles = {home: 'Resumen', inv: 'Facturas', quo: 'Presupuestos', cus: 'Clientes', more: 'Más', pur: 'Compras', sta: 'Estadísticas', adm: 'Administradores'};
  $('topTitle').textContent = titles[t];
  $('btnBack').classList.toggle('hidden', !sub);
  $('topSub').textContent = `${D.company || 'Valesan'} · datos del ${fdate(D.generated)} ${D.generated.slice(11, 16)}`;
  const years = [...new Set(allInvoices().map((i) => (i.date || '').slice(0, 4)).concat(D.purchases.map((p) => (p.date || '').slice(0, 4))))].filter(Boolean).sort().reverse();
  const chips = {inv: [['all', 'Todas'], ['pend', 'Pendientes'], ['month', 'Este mes'], ['year', 'Este año'], ['old', 'Programa anterior']],
    quo: [['all', 'Todos'], ['open', 'Sin facturar'], ['done', 'Facturados']], cus: [['docs', 'Con documentos'], ['all', 'Todos']],
    pur: [['all', 'Todas'], ['month', 'Este mes'], ['quarter', 'Este trimestre'], ['year', 'Este año'], ['sup', 'Por proveedor']],
    sta: years.map((y) => [y, y]),
    adm: [['year', 'Facturado este año'], ['all', 'Todo']]}[t];
  $('searchWrap').classList.toggle('hidden', !chips);
  if (chips) {
    filter.chip = chips[0][0];
    $('search').placeholder = {inv: 'Buscar nº, cliente o concepto…', quo: 'Buscar nº, cliente o concepto…', cus: 'Buscar nombre, NIF, administrador…',
      pur: 'Buscar proveedor o nº de factura…', sta: '', adm: 'Buscar administrador o comunidad…'}[t];
    $('search').classList.toggle('hidden', t === 'sta');
    $('chips').innerHTML = chips.map(([k, l]) => `<button class="chip${k === filter.chip ? ' on' : ''}" data-chip="${k}">${l}</button>`).join('');
  }
  render(); window.scrollTo(0, 0);
}

function render() {
  ({home: renderHome, inv: renderInvoices, quo: renderQuotes, cus: renderCustomers, more: renderMore,
    pur: renderPurchases, sta: renderStats, adm: renderAdmins})[tab]();
}

function renderHome() {
  const now = new Date(), y = String(now.getFullYear()), ym = `${y}-${String(now.getMonth() + 1).padStart(2, '0')}`;
  const inv = allInvoices();
  const month = sums(inv.filter((i) => (i.date || '').startsWith(ym)));
  const year = sums(inv.filter((i) => (i.date || '').startsWith(y)));
  const pend = D.invoices.filter(isPending);
  const pendT = pend.reduce((s, i) => s + owed(i), 0);
  const open = D.quotes.filter((q) => q.status !== 'Facturado');
  const q = [1, 2, 3, 4].map((n) => {
    const inQ = (d) => (d || '').startsWith(y) && Math.ceil(+d.slice(5, 7) / 3) === n;
    const dev = inv.filter((i) => inQ(i.date)).reduce((s, i) => s + i.vat, 0);
    const sop = D.purchases.filter((p) => inQ(p.date)).reduce((s, p) => s + p.vat, 0);
    return [n, dev, sop, dev - sop];
  });
  const cq = Math.ceil((now.getMonth() + 1) / 3);
  $('view').innerHTML = `
    <div class="cards">
      <div class="kpi inv"><div class="v">${eur(month.total)}</div><div class="l">Facturado en ${MONTHS[now.getMonth()]}</div></div>
      <div class="kpi pur"><div class="v">${eur(year.total)}</div><div class="l">Facturado en ${y}</div></div>
      <div class="kpi warn" data-go="pend"><div class="v">${eur(pendT)}</div><div class="l">${pend.length} pendiente${pend.length === 1 ? '' : 's'} de cobro</div></div>
      <div class="kpi quo" data-go="open"><div class="v">${open.length}</div><div class="l">Presupuestos sin facturar</div></div>
    </div>
    <div class="box"><h3>IVA ${y} por trimestres <span class="muted small">(orientativo)</span></h3>
      <div class="grid3"><div></div><div class="h">Devengado</div><div class="h">Soportado</div><div class="h">Resultado</div>
      ${q.map(([n, d, s, r]) => `<div class="${n === cq ? 'b' : ''}">T${n}</div><div class="r">${eur(d)}</div><div class="r">${eur(s)}</div><div class="r ${n === cq ? 'b' : ''}">${eur(r)}</div>`).join('')}
      </div></div>
    <div class="box"><h3>Pendientes de cobro</h3>
      ${pend.length ? `<div class="list">${pend.slice(0, 8).map(invRow).join('')}</div>` : '<div class="muted small">No hay facturas pendientes.</div>'}</div>`;
  $('view').querySelector('[data-go=pend]').onclick = () => { setTab('inv'); pickChip('pend'); };
  $('view').querySelector('[data-go=open]').onclick = () => { setTab('quo'); pickChip('open'); };
}

function collPill(i) {
  if (!i.own) return '<span class="pill p-grey">Programa anterior</span>';
  if (isRect(i)) return '<span class="pill p-bad">Rectificativa</span>';
  if (i.status === 'Rectificada') return '<span class="pill p-bad">Rectificada</span>';
  const map = {Cobrada: 'p-ok', Pendiente: 'p-warn', Devuelta: 'p-bad', 'En remesa': 'p-blue', 'Cobro parcial': 'p-blue', Anulada: 'p-grey'};
  return `<span class="pill ${map[i.coll] || 'p-grey'}">${esc(i.coll)}</span>`;
}
function invRow(i) {
  return `<div class="row" data-inv="${esc(i.n)}"><div class="bar inv"></div>
    <div class="main"><div class="t">${esc(i.n)} · ${esc(i.name || custName(i.c))}</div><div class="s">${fdate(i.date)}${i.lines && i.lines[0] ? ' · ' + esc(i.lines[0][0]) : ''}</div>${collPill(i.own === undefined ? {...i, own: true} : i)}</div>
    <div class="amt">${eur(i.total)}</div></div>`;
}

function renderInvoices() {
  const q = fold($('search').value), y = String(new Date().getFullYear()), ym = new Date().toISOString().slice(0, 7);
  let list = allInvoices();
  const chip = filter.chip;
  if (chip === 'pend') list = list.filter((i) => i.own && isPending(i));
  if (chip === 'month') list = list.filter((i) => (i.date || '').startsWith(ym));
  if (chip === 'year') list = list.filter((i) => (i.date || '').startsWith(y));
  if (chip === 'old') list = list.filter((i) => !i.own);
  if (q) list = list.filter((i) => fold(`${i.n} ${i.name} ${i.nif} ${(i.lines || []).map((l) => l[0]).join(' ')}`).includes(q));
  const t = sums(list);
  $('view').innerHTML = list.length ? `<div class="muted small count">${list.length} factura${list.length === 1 ? '' : 's'} · ${eur(t.total)}</div>
    <div class="list">${list.slice(0, shown).map(invRow).join('')}</div>${list.length > shown ? '<button class="btn more-btn" id="more">Ver más</button>' : ''}`
    : '<div class="empty">No hay facturas con ese filtro.</div>';
  if ($('more')) $('more').onclick = () => { shown += PAGE; render(); };
}

function quoPill(q) { return q.status === 'Facturado' ? '<span class="pill p-ok">Facturado</span>' : `<span class="pill p-warn">${esc(q.status || 'Guardado')}</span>`; }
function quoRow(q) {
  return `<div class="row" data-quo="${esc(q.n)}"><div class="bar quo"></div>
    <div class="main"><div class="t">${esc(q.n)} · ${esc(custName(q.c))}</div><div class="s">${fdate(q.date)}${q.lines[0] ? ' · ' + esc(q.lines[0][0]) : ''}</div>${quoPill(q)}</div>
    <div class="amt">${eur(q.total)}</div></div>`;
}
function renderQuotes() {
  const q = fold($('search').value);
  let list = D.quotes.slice();
  if (filter.chip === 'open') list = list.filter((x) => x.status !== 'Facturado');
  if (filter.chip === 'done') list = list.filter((x) => x.status === 'Facturado');
  if (q) list = list.filter((x) => fold(`${x.n} ${custName(x.c)} ${x.work} ${x.lines.map((l) => l[0]).join(' ')}`).includes(q));
  $('view').innerHTML = list.length ? `<div class="list">${list.slice(0, shown).map(quoRow).join('')}</div>${list.length > shown ? '<button class="btn more-btn" id="more">Ver más</button>' : ''}`
    : '<div class="empty">No hay presupuestos con ese filtro.</div>';
  if ($('more')) $('more').onclick = () => { shown += PAGE; render(); };
}

function customerDocs(c) {
  const nif = fold(c.nif).replace(/\s/g, '');
  const inv = allInvoices().filter((i) => (i.own && i.c === c.id) || (!i.own && nif && fold(i.nif).replace(/\s/g, '') === nif));
  const quo = D.quotes.filter((q) => q.c === c.id);
  return {inv, quo};
}
function renderCustomers() {
  const q = fold($('search').value);
  const withDocs = new Set(D.invoices.map((i) => i.c).concat(D.quotes.map((x) => x.c)));
  const oldNif = new Set(D.hist.map((h) => fold(h.nif).replace(/\s/g, '')));
  let list = D.customers.slice().sort((a, b) => a.name.localeCompare(b.name, 'es'));
  if (filter.chip === 'docs') list = list.filter((c) => withDocs.has(c.id) || (c.nif && oldNif.has(fold(c.nif).replace(/\s/g, ''))));
  if (q) list = list.filter((c) => fold(`${c.name} ${c.nif} ${c.admin} ${c.city} ${c.address}`).includes(q));
  $('view').innerHTML = list.length ? `<div class="list">${list.slice(0, shown).map((c) => `<div class="row" data-cus="${c.id}"><div class="bar cus"></div>
      <div class="main"><div class="t">${esc(c.name)}</div><div class="s">${esc([c.nif, c.admin, c.city].filter(Boolean).join(' · '))}</div></div></div>`).join('')}</div>
      ${list.length > shown ? '<button class="btn more-btn" id="more">Ver más</button>' : ''}` : '<div class="empty">No hay clientes con ese filtro.</div>';
  if ($('more')) $('more').onclick = () => { shown += PAGE; render(); };
}

async function renderMore() {
  const hasBio = !!(await kv.get('bio'));
  $('view').innerHTML = `
    <div class="menu">
      <button class="menu-btn pur" data-tab="pur"><span>🛒</span><b>Compras</b><small>${D.purchases.length} facturas de proveedores</small></button>
      <button class="menu-btn sta" data-tab="sta"><span>📊</span><b>Estadísticas</b><small>Ventas y gastos por mes, mejores clientes</small></button>
      <button class="menu-btn adm" data-tab="adm"><span>🏢</span><b>Administradores</b><small>Sus comunidades y lo facturado</small></button>
    </div>
    <div class="box"><h3>Datos</h3><div class="kv">
      <div class="k">Actualizados</div><div>${fdate(D.generated)} ${D.generated.slice(11, 16)}</div>
      <div class="k">Valesan</div><div>versión ${esc(D.version)}</div>
      <div class="k">Contenido</div><div>${D.invoices.length + D.hist.length} facturas · ${D.quotes.length} presupuestos · ${D.customers.length} clientes</div></div>
      <p class="muted small">Valesan actualiza el archivo solo después de cada cambio. Para ver los datos nuevos pulsa aquí «Cargar datos nuevos» y elige <b>Valesan_Consulta.vsc</b> en tu OneDrive.</p>
      <button class="btn primary big full" id="load">Cargar datos nuevos</button></div>
    <div class="box"><h3>Entrar con huella</h3>
      <p class="muted small">${hasBio ? 'Activada en este móvil.' : bio.supported() ? 'Desactivada.' : 'Este navegador no permite usar la huella.'}</p>
      ${hasBio ? '<button class="btn" id="bioOff">Desactivar huella</button>' : bio.supported() ? '<button class="btn" id="bioOn">Activar huella</button>' : ''}</div>
    <div class="box"><h3>Este móvil</h3>
      <p class="muted small">Los datos se guardan cifrados solo en este móvil. Se bloquea al pasar 5 minutos fuera de la app.</p>
      <div class="stack"><button class="btn" id="lockNow">Bloquear ahora</button>
      <button class="btn danger" id="wipe">Borrar los datos de este móvil</button></div></div>
    <p class="muted tiny center">Valesan Consulta ${APP_VERSION} · solo consulta</p>`;
  $('load').onclick = () => $('fileNew').click();
  $('lockNow').onclick = () => showLock();
  if ($('bioOff')) $('bioOff').onclick = async () => { await kv.del('bio'); toast('Huella desactivada'); render(); };
  if ($('bioOn')) $('bioOn').onclick = async () => { try { await bio.enable(PASS); toast('Huella activada'); render(); } catch (e) { toast(e.name === 'NotAllowedError' ? 'Huella cancelada' : e.message); } };
  $('wipe').onclick = () => {
    sheet(`<div class="d-num">¿Borrar los datos?</div><p>Se borran los datos y la huella de este móvil. Tus datos en Valesan no se tocan. Para volver a usar la app tendrás que cargar el archivo y escribir la contraseña.</p>
      <div class="stack"><button class="btn danger big" id="wipeYes">Borrar</button><button class="btn link" id="wipeNo">Cancelar</button></div>`);
    $('wipeYes').onclick = async () => { for (const k of ['file', 'meta', 'bio', 'bioAsked']) await kv.del(k); closeSheet(); pendingText = null; showLock('Datos borrados de este móvil.'); };
    $('wipeNo').onclick = closeSheet;
  };
}

/* ---------- 1.1: Compras ---------- */
const nifKey = (n) => fold(n).replace(/[\s.-]/g, '');
function inPeriod(d, chip) {
  const now = new Date(), y = String(now.getFullYear());
  if (chip === 'month') return (d || '').startsWith(now.toISOString().slice(0, 7));
  if (chip === 'quarter') return (d || '').startsWith(y) && Math.ceil(+d.slice(5, 7) / 3) === Math.ceil((now.getMonth() + 1) / 3);
  if (chip === 'year' || chip === 'sup') return (d || '').startsWith(y);
  return true;
}
function renderPurchases() {
  const q = fold($('search').value);
  let list = D.purchases.filter((p) => inPeriod(p.date, filter.chip));
  if (q) list = list.filter((p) => fold(`${p.supplier} ${p.n}`).includes(q));
  const t = sums(list);
  const head = `<div class="cards"><div class="kpi pur"><div class="v">${eur(t.total)}</div><div class="l">${list.length} compra${list.length === 1 ? '' : 's'}</div></div>
    <div class="kpi inv"><div class="v">${eur(t.vat)}</div><div class="l">IVA soportado</div></div></div>`;
  if (filter.chip === 'sup') {
    const by = {};
    list.forEach((p) => { const k = p.supplier || '—'; (by[k] = by[k] || {n: 0, total: 0, base: 0}); by[k].n++; by[k].total += p.total; by[k].base += p.base; });
    const rows = Object.entries(by).sort((a, b) => b[1].total - a[1].total);
    $('view').innerHTML = head + `<div class="list">${rows.map(([name, v]) => `<div class="row" data-sup="${esc(name)}"><div class="bar pur"></div>
      <div class="main"><div class="t">${esc(name)}</div><div class="s">${v.n} factura${v.n === 1 ? '' : 's'} · base ${eur(v.base)}</div></div><div class="amt">${eur(v.total)}</div></div>`).join('')}</div>`;
    return;
  }
  $('view').innerHTML = head + (list.length ? `<div class="list">${list.slice(0, shown).map((p, i) => `<div class="row" data-pur="${D.purchases.indexOf(p)}"><div class="bar pur"></div>
      <div class="main"><div class="t">${esc(p.supplier)}</div><div class="s">${fdate(p.date)} · ${esc(p.n)}</div></div><div class="amt">${eur(p.total)}</div></div>`).join('')}</div>
      ${list.length > shown ? '<button class="btn more-btn" id="more">Ver más</button>' : ''}` : '<div class="empty">No hay compras con ese filtro.</div>');
  if ($('more')) $('more').onclick = () => { shown += PAGE; render(); };
}
function showPurchase(i) {
  const p = D.purchases[+i]; if (!p) return;
  sheet(`<div class="d-num">${esc(p.supplier)}</div><div class="d-sub">${fdate(p.date)} · factura ${esc(p.n)}</div>
    <div class="tot"><span>Base imponible</span><span>${eur(p.base)}</span></div><div class="tot"><span>IVA</span><span>${eur(p.vat)}</span></div>
    <div class="tot b"><span>Total</span><span>${eur(p.total)}</span></div>`);
}
function showSupplier(name) {
  const y = String(new Date().getFullYear());
  const list = D.purchases.filter((p) => p.supplier === name).sort((a, b) => (b.date || '').localeCompare(a.date || ''));
  const yearT = sums(list.filter((p) => (p.date || '').startsWith(y)));
  sheet(`<div class="d-num">${esc(name)}</div><div class="d-sub">${list.length} facturas · ${eur(yearT.total)} en ${y}</div>
    <div class="list">${list.map((p) => `<div class="row" data-pur="${D.purchases.indexOf(p)}"><div class="bar pur"></div>
      <div class="main"><div class="t">${esc(p.n)}</div><div class="s">${fdate(p.date)} · base ${eur(p.base)}</div></div><div class="amt">${eur(p.total)}</div></div>`).join('')}</div>`);
}

/* ---------- 1.1: Estadísticas ---------- */
function custOfInvoice(i) {
  if (i.own) return C.get(i.c) || {name: custName(i.c), nif: i.nif, admin: ''};
  const k = nifKey(i.nif);
  return (k && byNif().get(k)) || {name: i.name, nif: i.nif, admin: ''};
}
let _byNif = null;
function byNif() {
  if (!_byNif) { _byNif = new Map(); D.customers.forEach((c) => { const k = nifKey(c.nif); if (k && !_byNif.has(k)) _byNif.set(k, c); }); }
  return _byNif;
}
function barsSvg(sales, costs) {
  const max = Math.max(1, ...sales, ...costs), W = 340, H = 150, bw = 11, step = W / 12;
  let g = '';
  for (let m = 0; m < 12; m++) {
    const x = m * step + 3, hs = Math.max(0, Math.round(sales[m] / max * (H - 18))), hc = Math.max(0, Math.round(costs[m] / max * (H - 18)));
    g += `<rect x="${x}" y="${H - 14 - hs}" width="${bw}" height="${hs}" rx="2" class="b-s"></rect>`;
    g += `<rect x="${x + bw + 1}" y="${H - 14 - hc}" width="${bw}" height="${hc}" rx="2" class="b-c"></rect>`;
    g += `<text x="${x + bw}" y="${H - 2}" class="b-t">${MONTHS[m].slice(0, 3)}</text>`;
  }
  return `<svg viewBox="0 0 ${W} ${H}" class="chart" role="img" aria-label="Ventas y compras por mes">${g}</svg>`;
}
function renderStats() {
  const y = filter.chip || String(new Date().getFullYear());
  const inv = allInvoices().filter((i) => (i.date || '').startsWith(y));
  const pur = D.purchases.filter((p) => (p.date || '').startsWith(y));
  const sales = Array(12).fill(0), costs = Array(12).fill(0);
  inv.forEach((i) => { sales[+i.date.slice(5, 7) - 1] += i.base; });
  pur.forEach((p) => { costs[+p.date.slice(5, 7) - 1] += p.base; });
  const sb = sales.reduce((a, b) => a + b, 0), cb = costs.reduce((a, b) => a + b, 0);
  const byCus = {}, byAdm = {};
  inv.forEach((i) => {
    const c = custOfInvoice(i), k = c.name || '—';
    byCus[k] = (byCus[k] || 0) + i.base;
    if (c.admin) byAdm[c.admin] = (byAdm[c.admin] || 0) + i.base;
  });
  const top = (o) => Object.entries(o).sort((a, b) => b[1] - a[1]).slice(0, 10);
  const rank = (rows, total, attr) => rows.length ? rows.map(([n, v], k) => `<div class="rank" ${attr ? `data-${attr}="${esc(n)}"` : ''}><span class="pos">${k + 1}</span><span class="nm">${esc(n)}</span><span class="r">${eur(v)}<small>${total ? Math.round(v / total * 100) : 0} %</small></span></div>`).join('') : '<div class="muted small">Sin datos.</div>';
  $('view').innerHTML = `
    <div class="cards">
      <div class="kpi inv"><div class="v">${eur(sb)}</div><div class="l">Ventas ${y} (sin IVA)</div></div>
      <div class="kpi warn"><div class="v">${eur(cb)}</div><div class="l">Compras ${y} (sin IVA)</div></div>
      <div class="kpi pur"><div class="v">${eur(sb - cb)}</div><div class="l">Diferencia orientativa</div></div>
      <div class="kpi quo"><div class="v">${inv.length}</div><div class="l">Facturas · media ${eur(inv.length ? sb / inv.length : 0)}</div></div>
    </div>
    <div class="box"><h3>Por meses</h3>${barsSvg(sales, costs)}
      <div class="legend"><span class="dot s"></span>Ventas <span class="dot c"></span>Compras</div></div>
    <div class="box"><h3>Mejores clientes ${y}</h3>${rank(top(byCus), sb)}</div>
    <div class="box"><h3>Administradores ${y}</h3>${rank(top(byAdm), sb, 'adm')}</div>
    <p class="muted tiny center">Importes sin IVA. Las facturas del programa anterior se asignan al cliente por su NIF.</p>`;
}

/* ---------- 1.1: Administradores ---------- */
function adminTable() {
  const y = String(new Date().getFullYear()), map = {};
  D.customers.forEach((c) => { if (c.admin) (map[c.admin] = map[c.admin] || {name: c.admin, comms: [], year: 0, all: 0, pend: 0}).comms.push(c); });
  allInvoices().forEach((i) => {
    const c = custOfInvoice(i); if (!c.admin || !map[c.admin]) return;
    map[c.admin].all += i.base; if ((i.date || '').startsWith(y)) map[c.admin].year += i.base;
    if (i.own && isPending(i)) map[c.admin].pend += owed(i);
  });
  return Object.values(map);
}
function renderAdmins() {
  const q = fold($('search').value), key = filter.chip === 'all' ? 'all' : 'year';
  let list = adminTable();
  if (q) list = list.filter((a) => fold(a.name + ' ' + a.comms.map((c) => c.name).join(' ')).includes(q));
  list.sort((a, b) => b[key] - a[key] || a.name.localeCompare(b.name, 'es'));
  $('view').innerHTML = list.length ? `<div class="list">${list.slice(0, shown).map((a) => `<div class="row" data-adm="${esc(a.name)}"><div class="bar cus"></div>
      <div class="main"><div class="t">${esc(a.name)}</div><div class="s">${a.comms.length} comunidad${a.comms.length === 1 ? '' : 'es'}${a.pend ? ` · <b class="warnv">${eur(a.pend)} pendiente</b>` : ''}</div></div>
      <div class="amt">${eur(a[key])}</div></div>`).join('')}</div>${list.length > shown ? '<button class="btn more-btn" id="more">Ver más</button>' : ''}`
    : '<div class="empty">No hay administradores con ese filtro.</div>';
  if ($('more')) $('more').onclick = () => { shown += PAGE; render(); };
}
function showAdmin(name) {
  const a = adminTable().find((x) => x.name === name); if (!a) return;
  const y = String(new Date().getFullYear()), per = {};
  allInvoices().forEach((i) => { const c = custOfInvoice(i); if (c.admin === name && (i.date || '').startsWith(y)) per[c.name] = (per[c.name] || 0) + i.base; });
  const comms = a.comms.slice().sort((x, z) => (per[z.name] || 0) - (per[x.name] || 0) || x.name.localeCompare(z.name, 'es'));
  sheet(`<div class="d-num">${esc(a.name)}</div><div class="d-sub">${a.comms.length} comunidades · ${eur(a.year)} en ${y} (sin IVA)${a.pend ? ` · <b class="warnv">${eur(a.pend)} pendiente</b>` : ''}</div>
    <div class="list">${comms.map((c) => `<div class="row" data-cus="${c.id}"><div class="bar cus"></div>
      <div class="main"><div class="t">${esc(c.name)}</div><div class="s">${esc([c.nif, c.city].filter(Boolean).join(' · '))}</div></div>
      <div class="amt">${per[c.name] ? eur(per[c.name]) : ''}</div></div>`).join('')}</div>`);
}

/* ---------- Detalles ---------- */
function sheet(html) { $('sheetBody').innerHTML = html; $('sheet').classList.remove('hidden'); $('sheet').scrollTop = 0; }
function closeSheet() { $('sheet').classList.add('hidden'); }

function showInvoice(n) {
  const own = D.invoices.find((i) => i.n === n);
  if (!own) {
    const h = D.hist.find((x) => x.n === n); if (!h) return;
    return sheet(`<div class="d-num">${esc(h.n)}</div><div class="d-sub">${fdate(h.date)} · ${esc(h.kind)} · <span class="pill p-grey">Programa anterior</span></div>
      <div class="kv"><div class="k">Cliente</div><div>${esc(h.name)}</div><div class="k">NIF</div><div>${esc(h.nif)}</div><div class="k">IVA</div><div>${esc(h.rates.join(' % + '))} %</div></div>
      <div class="d-sec">Importes</div><div class="tot"><span>Base</span><span>${eur(h.base)}</span></div><div class="tot"><span>IVA</span><span>${eur(h.vat)}</span></div><div class="tot b"><span>Total</span><span>${eur(h.total)}</span></div>
      <p class="muted small">Factura del programa anterior: solo se conservan los importes, no las líneas.</p>`);
  }
  const c = C.get(own.c) || {};
  const rates = {};
  own.lines.forEach((l) => { rates[l[4]] = (rates[l[4]] || 0) + l[5]; });
  sheet(`<div class="d-num">${esc(own.n)}</div><div class="d-sub">${fdate(own.date)} · ${esc(own.kind)} · ${collPill({...own, own: true})}</div>
    <div class="kv"><div class="k">Cliente</div><div><a href="#" data-cus="${own.c}">${esc(c.name)}</a></div>${c.nif ? `<div class="k">NIF</div><div>${esc(c.nif)}</div>` : ''}
    ${own.aeat ? `<div class="k">AEAT</div><div>${esc(own.aeat)}</div>` : ''}</div>
    <div class="d-sec">Conceptos</div>
    ${own.lines.map((l) => `<div class="line"><div>${esc(l[0])}<div class="q">${num(l[1])} × ${eur(l[2])}${l[3] ? ` · dto. ${num(l[3])} %` : ''} · IVA ${esc(l[4])} %</div></div><div><b>${eur(l[5])}</b></div></div>`).join('')}
    <div class="d-sec">Importes</div>
    <div class="tot"><span>Base imponible</span><span>${eur(own.base)}</span></div>
    ${Object.keys(rates).map((r) => `<div class="tot"><span>IVA ${esc(r)} %</span><span>${eur(Math.round(rates[r] * r) / 100)}</span></div>`).join('')}
    <div class="tot b"><span>Total</span><span>${eur(own.total)}</span></div>
    ${own.paid > 0 && own.paid < own.total ? `<div class="tot"><span>Cobrado</span><span>${eur(own.paid)}</span></div><div class="tot"><span>Pendiente</span><span class="warnv">${eur(owed(own))}</span></div>` : ''}
    ${own.notes ? `<div class="d-sec">Observaciones</div><div class="note">${esc(own.notes)}</div>` : ''}`);
}

function showQuote(n) {
  const q = D.quotes.find((x) => x.n === n); if (!q) return;
  const c = C.get(q.c) || {};
  sheet(`<div class="d-num">${esc(q.n)}</div><div class="d-sub">${fdate(q.date)} · ${quoPill(q)}</div>
    <div class="kv"><div class="k">Cliente</div><div><a href="#" data-cus="${q.c}">${esc(c.name)}</a></div>
    ${q.inv ? `<div class="k">Factura</div><div><a href="#" data-inv="${esc(q.inv)}">${esc(q.inv)}</a></div>` : ''}</div>
    ${q.work ? `<div class="d-sec">Trabajo</div><div class="note">${esc(q.work)}</div>` : ''}
    <div class="d-sec">Conceptos</div>
    ${q.lines.map((l) => `<div class="line"><div>${esc(l[0])}<div class="q">${num(l[1])} × ${eur(l[2])}${l[3] ? ` · dto. ${num(l[3])} %` : ''}</div></div><div><b>${eur(l[4])}</b></div></div>`).join('')}
    <div class="d-sec">Importes</div>
    ${q.vat ? `<div class="tot"><span>Base</span><span>${eur(q.base)}</span></div><div class="tot"><span>IVA ${esc(q.vat)} %</span><span>${eur(q.tax)}</span></div><div class="tot b"><span>Total</span><span>${eur(q.total)}</span></div>`
      : `<div class="tot b"><span>Total sin IVA</span><span>${eur(q.base)}</span></div>`}
    ${q.notes ? `<div class="d-sec">Observaciones</div><div class="note">${esc(q.notes)}</div>` : ''}`);
}

function showCustomer(id) {
  const c = C.get(+id); if (!c) return;
  const {inv, quo} = customerDocs(c);
  const pend = inv.filter((i) => i.own && isPending(i));
  const addr = [c.address, c.cp, c.city].filter(Boolean).join(', ');
  sheet(`<div class="d-num">${esc(c.name)}</div><div class="d-sub">${esc(c.nif)}</div>
    <div class="kv">
      ${addr ? `<div class="k">Dirección</div><div><a href="https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(addr)}" target="_blank" rel="noopener">${esc(addr)}</a></div>` : ''}
      ${c.email ? `<div class="k">Correo</div><div><a href="mailto:${esc(c.email)}">${esc(c.email)}</a></div>` : ''}
      ${c.admin ? `<div class="k">Administrador</div><div>${esc(c.admin)}</div>` : ''}
      <div class="k">Facturado</div><div>${eur(sums(inv).total)} (${inv.length})</div>
      ${pend.length ? `<div class="k">Pendiente</div><div><b class="warnv">${eur(pend.reduce((s, i) => s + owed(i), 0))}</b></div>` : ''}
    </div>
    ${quo.length ? `<div class="d-sec">Presupuestos</div><div class="list">${quo.map(quoRow).join('')}</div>` : ''}
    ${inv.length ? `<div class="d-sec">Facturas</div><div class="list">${inv.slice(0, 40).map(invRow).join('')}</div>` : ''}`);
}

/* ---------- Eventos ---------- */
function pickChip(k) {
  filter.chip = k; shown = PAGE;
  document.querySelectorAll('.chip').forEach((b) => b.classList.toggle('on', b.dataset.chip === k));
  render();
}
document.addEventListener('click', (e) => {
  const t = e.target.closest('[data-inv],[data-quo],[data-cus],[data-chip],[data-tab],[data-pur],[data-sup],[data-adm]');
  if (!t) return;
  if (t.dataset.tab) { closeSheet(); return setTab(t.dataset.tab); }
  if (t.dataset.chip) return pickChip(t.dataset.chip);
  e.preventDefault();
  if (t.dataset.inv) showInvoice(t.dataset.inv);
  else if (t.dataset.quo) showQuote(t.dataset.quo);
  else if (t.dataset.cus) showCustomer(t.dataset.cus);
  else if (t.dataset.pur !== undefined) showPurchase(t.dataset.pur);
  else if (t.dataset.sup !== undefined) showSupplier(t.dataset.sup);
  else if (t.dataset.adm !== undefined) showAdmin(t.dataset.adm);
});
$('search').addEventListener('input', () => { shown = PAGE; render(); });
$('sheetClose').onclick = closeSheet;
$('sheet').addEventListener('click', (e) => { if (e.target === $('sheet')) closeSheet(); });
$('btnPass').onclick = enterWithPassword;
$('pass').addEventListener('keydown', (e) => { if (e.key === 'Enter') enterWithPassword(); });
$('btnBio').onclick = enterWithBio;
$('lockVer').textContent = APP_VERSION;  // 1.3: versión visible al abrir
$('btnUsePass').onclick = () => { $('lockBio').dataset.usePass = '1'; showLock(); };
// 1.2: el «+» de arriba abre Compras, Estadísticas y Administradores (sustituye al candado).
const closePlus = () => { $('plusMenu').classList.add('hidden'); $('btnPlus').setAttribute('aria-expanded', 'false'); };
$('btnPlus').onclick = (ev) => {
  ev.stopPropagation();
  const open = $('plusMenu').classList.toggle('hidden') === false;
  $('btnPlus').setAttribute('aria-expanded', String(open));
};
$('plusMenu').onclick = (ev) => { const b = ev.target.closest('[data-tab]'); if (!b) return; ev.stopPropagation(); closePlus(); setTab(b.dataset.tab); };
document.addEventListener('click', closePlus);
$('btnBack').onclick = () => setTab('more');
$('fileFirst').onchange = (e) => readFile(e.target);
$('fileNew').onchange = (e) => readFile(e.target);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (D && hiddenAt && Date.now() - hiddenAt > LOCK_AFTER_MS) { delete $('lockBio').dataset.usePass; showLock(); }
});

if ('serviceWorker' in navigator && window.isSecureContext) {
  // 1.4: busca versión nueva al abrir y al volver a la app; si llega, recarga sola una vez
  const hadController = !!navigator.serviceWorker.controller;
  let reloaded = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => { if (hadController && !reloaded) { reloaded = true; location.reload(); } });
  navigator.serviceWorker.register('sw.js', {updateViaCache: 'none'}).then((reg) => {
    reg.update().catch(() => {});
    document.addEventListener('visibilitychange', () => { if (!document.hidden) reg.update().catch(() => {}); });
  }).catch(() => {});
}
showLock();

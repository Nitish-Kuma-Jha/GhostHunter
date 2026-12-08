'use strict';
/* GhostHunter SOC dashboard. All data comes from the API; every dynamic value is HTML-escaped via esc(). */
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sev = s => `<span class="sev s-${esc(String(s).toLowerCase())}">${esc(s)}</span>`;
const HS = s => `<span class="hs-${esc(s)}">● ${esc(s)}</span>`;
const tm = t => t ? new Date(t).toLocaleTimeString() : '–';
const dt = t => t ? new Date(t).toLocaleString() : '–';
let SEQ = 0, TOKEN = sessionStorage.getItem('sx_token'), ME = null, view = 'overview', WS = null, wsRetry = 1000, cleanup = [];
const LIVE = { logs: [], events: [] };

async function api(p, o = {}) {
  const h = { ...(o.headers || {}) };
  if (TOKEN) h.Authorization = 'Bearer ' + TOKEN;
  const rid = (crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2)); h['X-Request-ID'] = rid; // correlates this call across API, backend and database logs
  if (o.json) { h['Content-Type'] = 'application/json'; o.body = JSON.stringify(o.json); }
  const my = SEQ, r = await fetch('/api/v1' + p, { ...o, headers: h });
  if (r.status === 401 && !o.noauth) { logout(); throw new Error('Session expired'); }
  if (!r.ok) {
    let m = r.statusText;
    try { const j = await r.json(); m = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail); } catch (e) { /* non-JSON error body */ }
    if (!p.startsWith('/telemetry')) fe('api_error', `${o.method || 'GET'} ${p.split('?')[0]} -> ${r.status}`, rid);
    throw new Error(m);
  }
  const out = (r.headers.get('content-type') || '').includes('json') ? await r.json() : await r.text();
  if (my !== SEQ && !o.method) throw new Error('stale'); // user navigated away: drop the stale GET so it cannot repaint another view
  return out;
}
const FEQ = [];
function fe(type, message, rid) { if (FEQ.length < 20) FEQ.push({ type, message: String(message).slice(0, 400), route: view, client_request_id: rid || null }); }
addEventListener('error', e => fe('error', e.message));
addEventListener('unhandledrejection', e => fe('unhandled_rejection', (e.reason && e.reason.message) || e.reason));
setInterval(() => { if (TOKEN && FEQ.length) { const events = FEQ.splice(0, 20); api('/telemetry/frontend', { method: 'POST', json: { events } }).catch(() => { }); } }, 8000);
const toast = (m, bad) => { const d = document.createElement('div'); d.textContent = m; if (bad) d.className = 'bad'; $('#toast').append(d); setTimeout(() => d.remove(), 4000); };
const guard = fn => async (...a) => { try { await fn(...a); } catch (e) { if (e.message !== 'Session expired' && e.message !== 'stale') toast(e.message, true); } };
const qs = o => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== '' && v != null)).toString();
const debounce = (f, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; };
const download = (name, text, type) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click(); URL.revokeObjectURL(a.href); };

function table(cols, rows, cls = '') {
  if (!rows.length) return '<p class="muted">No data.</p>';
  return `<div class="scroll"><table><thead><tr>${cols.map(c => `<th>${esc(c.h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr class="${cls}" ${r._attr || ''}>${cols.map(c => `<td>${c.f(r)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
const hbars = (o, hot) => { const m = Math.max(1, ...Object.values(o)); return `<div class="hbars">${Object.entries(o).map(([k, v]) => `<div><span>${esc(k)}</span><span class="bar"><i class="${hot ? 'hot' : ''}" style="width:${(v / m * 100).toFixed(0)}%"></i></span><b class="mono">${esc(typeof v === 'number' && v % 1 ? v.toFixed(3) : v)}</b></div>`).join('') || '<p class="muted">No data.</p>'}</div>`; };
const pager = (d, act) => `<div class="row"><button class="btn sm" data-act="${act}" data-p="${d.page - 1}" ${d.page <= 1 ? 'disabled' : ''}>‹ Prev</button><span class="muted">Page ${d.page} · ${d.total} total</span><button class="btn sm" data-act="${act}" data-p="${d.page + 1}" ${d.page * d.size >= d.total ? 'disabled' : ''}>Next ›</button></div>`;

/* ---------------------------------------------------------------- auth + shell */
const NAV = [['overview', 'Security Overview'], ['threats', 'Threats & Alerts'], ['servers', 'Servers'], ['logs', 'Log Explorer'], ['opslogs', 'Backend & DB Logs', 1], ['unified', 'Unified Logs', 1], ['agents', 'Agents & Ghost', 1], ['ml', 'ML Analytics'], ['incidents', 'Incidents'], ['system', 'System Health'], ['secure', 'Secure Data']];
const navFor = () => NAV.filter(n => !n[2] || (ME && ME.role !== 'viewer'));
function logout() { TOKEN = null; sessionStorage.removeItem('sx_token'); if (WS) { WS.onclose = null; WS.close(); } location.reload(); }
$('#logout').onclick = logout;
$('#loginForm').onsubmit = async e => {
  e.preventDefault(); $('#lerr').textContent = '';
  try {
    const r = await api('/auth/login', { method: 'POST', body: new URLSearchParams({ username: $('#lu').value, password: $('#lp').value }), noauth: true });
    TOKEN = r.access_token; sessionStorage.setItem('sx_token', TOKEN); boot();
  } catch (x) { $('#lerr').textContent = x.message; }
};
async function boot() {
  if (!TOKEN) { $('#login').classList.remove('hidden'); $('#app').classList.add('hidden'); return; }
  try { ME = await api('/auth/me'); } catch (e) { $('#login').classList.remove('hidden'); return; }
  $('#login').classList.add('hidden'); $('#app').classList.remove('hidden');
  $('#whoami').textContent = `${ME.username} · ${ME.role}`;
  $('#nav').innerHTML = navFor().map(([k, l]) => `<a data-nav="${k}">${esc(l)}${k === 'threats' ? '<span class="badge hidden" id="nbadge"></span>' : ''}</a>`).join('');
  connectWS(); go(location.hash.slice(1) || 'overview');
}
const isAn = () => ME && ME.role !== 'viewer', isAdmin = () => ME && ME.role === 'admin';
function go(v) {
  if (!navFor().some(n => n[0] === v)) v = 'overview';
  SEQ++; cleanup.forEach(f => f()); cleanup = []; view = v; history.replaceState(null, '', '#' + v);
  document.querySelectorAll('nav a').forEach(a => a.classList.toggle('on', a.dataset.nav === v));
  closeDrawer(); guard(VIEWS[v])();
}
function refreshBadge() { api('/overview').then(o => { const b = $('#nbadge'); if (b) { b.textContent = o.open_alerts; b.classList.toggle('hidden', !o.open_alerts); } }).catch(() => { }); }

/* ---------------------------------------------------------------- websocket */
function connectWS() {
  const ws = WS = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/api/v1/ws/live');
  ws.onopen = () => ws.send(JSON.stringify({ token: TOKEN }));
  ws.onmessage = m => {
    const { type, data } = JSON.parse(m.data);
    if (type === 'hello') { $('#wsdot').className = 'dot'; $('#wstxt').textContent = 'live'; wsRetry = 1000; return; }
    if (type === 'log') { LIVE.logs.unshift(data); LIVE.logs.length = Math.min(LIVE.logs.length, 200); }
    if (type === 'event') { LIVE.events.unshift(data); LIVE.events.length = Math.min(LIVE.events.length, 100); }
    if (type === 'alert' || type === 'event') refreshBadge();
    (window.onLive || (() => { }))(type, data);
  };
  ws.onclose = ev => {
    $('#wsdot').className = 'dot off'; $('#wstxt').textContent = ev.code === 4401 ? 'auth failed' : 'reconnecting…';
    if (ev.code !== 4401) setTimeout(connectWS, wsRetry = Math.min(wsRetry * 2, 15000));
  };
}

/* ---------------------------------------------------------------- 3D topology (real servers + real suspicious source IPs) */
const Topo = {
  init(el, onPick) {
    this.el = el; this.onPick = onPick; this.dyn = []; this.pick = []; this.t = 0;
    try {
      this.r = new THREE.WebGLRenderer({ antialias: true, alpha: true });
      this.r.setPixelRatio(Math.min(devicePixelRatio, 2)); el.prepend(this.r.domElement);
    } catch (e) { el.insertAdjacentHTML('afterbegin', '<p class="muted" style="padding:20px">WebGL is unavailable in this browser; topology cannot be rendered.</p>'); this.r = null; return; }
    const r = this.r;
    this.s = new THREE.Scene(); this.s.fog = new THREE.FogExp2(0x05080f, 0.045);
    this.cam = new THREE.PerspectiveCamera(50, 1, 0.1, 100); this.th = 0.6; this.ph = 1.2; this.rad = 11; this.drag = null; this.auto = true;
    this.s.add(new THREE.AmbientLight(0x6688cc, 0.7)); const pl = new THREE.PointLight(0x22d3ee, 1.6, 40); pl.position.set(0, 4, 0); this.s.add(pl);
    this.core = new THREE.Mesh(new THREE.IcosahedronGeometry(0.55, 1), new THREE.MeshStandardMaterial({ color: 0x1e3a8a, emissive: 0x22d3ee, emissiveIntensity: 0.55, wireframe: true }));
    this.s.add(this.core); this.root = new THREE.Group(); this.s.add(this.root);
    this.ray = new THREE.Raycaster(); this.ray.params.Line.threshold = 0.18;
    const c = r.domElement;
    c.onpointerdown = e => { this.drag = { x: e.clientX, y: e.clientY, moved: 0 }; this.auto = false; };
    addEventListener('pointerup', this._up = e => {
      if (this.drag && this.drag.moved < 5 && e.target === c) this.click(e); this.drag = null; clearTimeout(this._at); this._at = setTimeout(() => this.auto = true, 6000);
    });
    addEventListener('pointermove', this._mv = e => {
      if (!this.drag) return; const dx = e.clientX - this.drag.x, dy = e.clientY - this.drag.y; this.drag.moved += Math.abs(dx) + Math.abs(dy);
      this.th -= dx * 0.006; this.ph = Math.max(0.3, Math.min(2.6, this.ph - dy * 0.006)); this.drag.x = e.clientX; this.drag.y = e.clientY;
    });
    c.onwheel = e => { e.preventDefault(); this.rad = Math.max(5, Math.min(22, this.rad + e.deltaY * 0.01)); };
    this.ro = new ResizeObserver(() => { const w = el.clientWidth, h = el.clientHeight; r.setSize(w, h); this.cam.aspect = w / h; this.cam.updateProjectionMatrix(); }); this.ro.observe(el);
    const loop = () => { this.raf = requestAnimationFrame(loop); this.frame(); }; loop();
  },
  dispose() {
    if (!this.r) return; cancelAnimationFrame(this.raf); this.ro.disconnect(); removeEventListener('pointerup', this._up); removeEventListener('pointermove', this._mv); this.clear(); this.r.dispose(); this.r.domElement.remove(); this.r = null;
  },
  clear() { this.dyn.forEach(o => { this.root.remove(o); o.geometry && o.geometry.dispose(); if (o.material) { o.material.map && o.material.map.dispose(); o.material.dispose(); } }); this.dyn = []; this.pick = []; this.flows = []; this.nodes = {}; },
  label(txt, col, scale) {
    const c = document.createElement('canvas'); c.width = 256; c.height = 64; const x = c.getContext('2d'); x.font = '600 26px Segoe UI, sans-serif'; x.fillStyle = col; x.textAlign = 'center'; x.fillText(txt, 128, 40);
    const sp = new THREE.Sprite(new THREE.SpriteMaterial({ map: new THREE.CanvasTexture(c), transparent: true, depthWrite: false })); sp.scale.set(scale * 4, scale, 1); return sp;
  },
  add(o) { this.root.add(o); this.dyn.push(o); return o; },
  line(a, b, col, op) { const g = new THREE.BufferGeometry().setFromPoints([a, b]); return this.add(new THREE.Line(g, new THREE.LineBasicMaterial({ color: col, transparent: true, opacity: op }))); },
  update(topo) {
    if (!this.r) return; this.clear();
    const S = topo.servers, n = Math.max(S.length, 1);
    S.forEach((s, i) => {
      const a = i / n * Math.PI * 2, pos = new THREE.Vector3(Math.cos(a) * 3.2, Math.sin(i * 1.7) * 0.6, Math.sin(a) * 3.2);
      const col = s.status === 'offline' ? 0xf43f5e : s.status === 'pending' ? 0x64748b : s.open_alerts ? 0xfb923c : 0x22d3ee;
      const m = this.add(new THREE.Mesh(new THREE.SphereGeometry(0.2 + Math.min(0.25, Math.log10(s.events_24h + 1) * 0.06), 24, 24), new THREE.MeshStandardMaterial({ color: col, emissive: col, emissiveIntensity: 0.6 })));
      m.position.copy(pos); m.userData = { type: 'server', id: s.id, pulse: 0 }; this.pick.push(m); this.nodes[s.id] = m;
      const lb = this.add(this.label(s.name, '#cfe3ff', 0.5)); lb.position.copy(pos).add(new THREE.Vector3(0, 0.55, 0));
      const ln = this.line(new THREE.Vector3(), pos, s.status === 'online' ? 0x22d3ee : 0x475569, 0.35);
      if (s.status === 'online') this.flows.push({ from: new THREE.Vector3(), to: pos, col: 0x22d3ee, off: Math.random() });
    });
    topo.links.forEach(l => {
      const tgt = this.nodes[l.server_id]; if (!tgt) return;
      let h = 0; for (const ch of l.src_ip) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
      const th = (h % 628) / 100, ph = 0.5 + ((h >> 8) % 200) / 100, R = 6.5, p = new THREE.Vector3(R * Math.sin(ph) * Math.cos(th), R * Math.cos(ph) * 0.6, R * Math.sin(ph) * Math.sin(th));
      const col = l.risk >= 85 ? 0xf43f5e : l.risk >= 65 ? 0xfb923c : l.risk >= 40 ? 0xfbbf24 : 0x3b82f6;
      const m = this.add(new THREE.Mesh(new THREE.OctahedronGeometry(0.14 + l.risk / 700), new THREE.MeshStandardMaterial({ color: col, emissive: col, emissiveIntensity: 0.7 })));
      m.position.copy(p); m.userData = { type: 'link', link: l }; this.pick.push(m);
      const lb = this.add(this.label(l.src_ip, '#9fb4d6', 0.38)); lb.position.copy(p).add(new THREE.Vector3(0, 0.38, 0));
      const ln = this.line(p, tgt.position, col, 0.55); ln.userData = { type: 'link', link: l }; this.pick.push(ln);
      this.flows.push({ from: p, to: tgt.position, col, off: Math.random() }, { from: p, to: tgt.position, col, off: Math.random() });
    });
    this.flows.forEach(f => { f.m = this.add(new THREE.Mesh(new THREE.SphereGeometry(0.05, 8, 8), new THREE.MeshBasicMaterial({ color: f.col }))); });
  },
  pulse(id) { const n = this.nodes && this.nodes[id]; if (n) n.userData.pulse = 1; },
  frame() {
    this.t += 0.016; if (this.auto) this.th += 0.0016;
    const r = this.rad; this.cam.position.set(r * Math.sin(this.ph) * Math.cos(this.th), r * Math.cos(this.ph), r * Math.sin(this.ph) * Math.sin(this.th)); this.cam.lookAt(0, 0, 0);
    this.core.rotation.y += 0.006; this.core.rotation.x += 0.003;
    (this.flows || []).forEach(f => { if (f.m) f.m.position.lerpVectors(f.from, f.to, (this.t * 0.25 + f.off) % 1); });
    Object.values(this.nodes || {}).forEach(n => { const u = n.userData; u.pulse = Math.max(0, u.pulse - 0.02); n.scale.setScalar(1 + u.pulse * 0.7); });
    this.pick.forEach(m => { if (m.userData.type === 'link' && m.rotation) m.rotation.y += 0.02; });
    this.r.render(this.s, this.cam);
  },
  click(e) {
    const b = this.r.domElement.getBoundingClientRect(); this.ray.setFromCamera(new THREE.Vector2(((e.clientX - b.left) / b.width) * 2 - 1, -((e.clientY - b.top) / b.height) * 2 + 1), this.cam);
    const hit = this.ray.intersectObjects(this.pick, false)[0]; if (hit) this.onPick(hit.object.userData);
  },
};

/* ---------------------------------------------------------------- drawer */
function openDrawer(html) { const d = $('#drawer'); d.innerHTML = '<button class="btn sm x" data-act="close">✕</button>' + html; d.classList.remove('hidden'); }
function closeDrawer() { $('#drawer').classList.add('hidden'); }
async function showServer(id) {
  const s = await api(`/servers/${id}/health`), al = (await api('/alerts?size=100&status=new')).items.filter(a => a.server_id === id).slice(0, 8), m = s.metrics || {};
  const bar = (l, v) => v == null ? '' : `<dt>${l}</dt><dd><div class="bar"><i class="${v > 85 ? 'hot' : ''}" style="width:${v}%"></i></div>${v.toFixed(0)}%</dd>`;
  openDrawer(`<h2>${esc(s.name)}</h2><dl><dt>Status</dt><dd class="st-${esc(s.status)}">${esc(s.status)}</dd><dt>Hostname</dt><dd>${esc(s.hostname)}</dd><dt>IP</dt><dd>${esc(s.ip || '–')}</dd><dt>OS</dt><dd>${esc(s.os)}</dd>
    <dt>Events (24h)</dt><dd>${esc(s.events_24h)}</dd><dt>Last log</dt><dd>${dt(s.last_log_at)}</dd><dt>Last seen</dt><dd>${dt(s.last_seen)}</dd>${bar('CPU', m.cpu)}${bar('Memory', m.mem)}${bar('Disk', m.disk)}</dl>
    <h3>Log severity</h3>${hbars(s.log_counts)}<h3 style="margin-top:14px">Open alerts</h3>${al.length ? al.map(a => `<div>${sev(a.severity)} ${esc(a.title)} ×${a.count}</div>`).join('') : '<p class="muted">None.</p>'}`);
}
async function showEvent(id) {
  const e = await api('/events/' + id);
  openDrawer(`<h2>${esc(e.category.replace(/_/g, ' '))}</h2>${sev(e.severity)} <span class="mono">risk ${esc(e.risk)}</span>
    <dl><dt>Status</dt><dd>${esc(e.status)}</dd><dt>Source</dt><dd class="mono">${esc(e.src_ip || '–')}</dd><dt>Destination</dt><dd>${esc(e.dst || '–')}</dd><dt>Time</dt><dd>${dt(e.ts)}</dd>
    <dt>Method</dt><dd>${esc(e.method)}</dd><dt>Confidence</dt><dd>${(e.confidence * 100).toFixed(0)}% <span class="muted">(indicator, not confirmed attack)</span></dd><dt>Event ID</dt><dd class="mono">${esc(e.id)}</dd></dl>
    <h3>Explanation</h3><p>${esc(e.explanation)}</p><h3>Recommended investigation</h3><ol>${(e.steps || []).map(s => `<li>${esc(s)}</li>`).join('')}</ol>
    <h3>Evidence</h3><pre class="mono" style="white-space:pre-wrap">${esc(JSON.stringify(e.evidence, null, 1))}</pre>
    ${isAn() ? `<div class="row"><button class="btn sm" data-act="evst" data-id="${esc(e.id)}" data-s="investigating">Investigate</button><button class="btn sm" data-act="evst" data-id="${esc(e.id)}" data-s="false_positive">False positive</button><button class="btn sm" data-act="evst" data-id="${esc(e.id)}" data-s="resolved">Resolve</button><button class="btn sm primary" data-act="mkinc" data-id="${esc(e.id)}" data-t="${esc(e.category)} from ${esc(e.src_ip || e.dst)}" data-sev="${esc(e.severity)}">Create incident</button></div>` : ''}`);
}

/* ---------------------------------------------------------------- views */
const VIEWS = {
  async overview() {
    $('#view').innerHTML = `<h2>Security Overview</h2><div id="overall"></div><div class="grid g4" id="health" style="margin-top:14px"></div><div class="grid g4" id="kpis" style="margin-top:14px"></div>
      <div class="grid g2" style="margin-top:14px"><div class="glass card"><h3>Recent agent findings</h3><div class="stream" id="finds" style="max-height:220px"></div></div><div class="glass card"><h3>Operational &amp; security metrics (24 h)</h3><div id="opm"></div><h3 style="margin-top:12px">Events by hour (non-INFO)</h3><div id="trend"></div></div></div>
      <div class="grid" style="grid-template-columns:minmax(0,2fr) minmax(280px,1fr);margin-top:14px"><div class="glass topo" id="topo"><div class="legend"><span style="color:#22d3ee">● online server</span><span style="color:#fb923c">● server with open alerts</span><span style="color:#f43f5e">● offline / critical source</span><span style="color:#fbbf24">◆ suspicious source IP (24h)</span></div><div class="hint">Drag to rotate · scroll to zoom · click a server or connection</div></div>
      <div class="glass card"><h3>Live threat events</h3><div class="stream" id="evs" style="max-height:410px"></div></div></div>
      <div class="glass card" style="margin-top:14px"><h3>Live log stream</h3><div class="stream" id="logs"></div></div>`;
    const paint = () => {
      $('#evs').innerHTML = LIVE.events.map(e => `<div>${sev(e.severity)} <b>${esc(e.category)}</b> ${esc(e.src_ip || '')} → ${esc(e.server)} <span class="muted">${tm(e.ts)}</span></div>`).join('') || '<span class="muted">Waiting for events…</span>';
      $('#logs').innerHTML = LIVE.logs.slice(0, 60).map(l => `<div>${sev(l.severity)} <span class="muted">${tm(l.ts)} ${esc(l.server)}</span> ${esc(l.message)}</div>`).join('') || '<span class="muted">Waiting for logs…</span>';
    };
    const load = guard(async () => {
      const [o, t, so] = await Promise.all([api('/overview'), api('/topology'), api('/security/overview')]);
      $('#overall').innerHTML = `<div class="glass card"><b>Overall: ${HS(so.overall.status)}</b> <span class="muted">${esc(so.overall.note)}</span>${so.overall.issues.length ? '<ul>' + so.overall.issues.map(i => `<li>${esc(i)}</li>`).join('') + '</ul>' : ''}</div>`;
      $('#health').innerHTML = Object.entries(so.components).map(([k, c]) => `<div class="glass card"><div class="l muted">${esc(k.replace(/_/g, ' '))}</div><div>${HS(c.status)}</div><div class="muted" style="font-size:12px">${esc(c.reason)}</div></div>`).join('');
      const m = so.metrics; $('#opm').innerHTML = hbars({ 'Failed auth': m.failed_auth_24h, 'API 5xx': m.api_5xx_24h, 'API 4xx': m.api_4xx_24h, 'DB inserts': m.db_changes_24h.insert || 0, 'DB updates': m.db_changes_24h.update || 0, 'DB deletes': m.db_changes_24h.delete || 0, 'High/Critical findings': m.db_anomalies_24h, 'Open incidents': m.open_incidents }, 1);
      const byH = {}; so.trend.forEach(x => { byH[x.hour] = (byH[x.hour] || 0) + x.count; }); $('#trend').innerHTML = hbars(Object.fromEntries(Object.entries(byH).slice(-12)));
      $('#finds').innerHTML = so.recent_findings.map(e => `<div>${sev(e.severity)} <b>${esc(e.event_type)}</b> <span class="muted">${tm(e.ts)}</span> ${esc(e.message)}</div>`).join('') || '<span class="muted">No findings.</span>';
      const k = (l, v, c = '') => `<div class="glass card kpi ${c}"><div class="l">${l}</div><div class="v">${esc(v)}</div></div>`;
      $('#kpis').innerHTML = k('Total events', o.total_events.toLocaleString()) + k('Events / sec', o.eps, 'ok') + k('Critical alerts', o.critical_alerts, o.critical_alerts ? 'crit' : '') + k('High-risk events', o.high_risk_events, o.high_risk_events ? 'warn' : '') +
        k('Active threats', o.active_threats, o.active_threats ? 'warn' : '') + k('Servers online', o.servers_online, 'ok') + k('Servers offline', o.servers_offline, o.servers_offline ? 'crit' : '') + k('System health', o.system_health, o.system_health === 'ok' ? 'ok' : 'crit');
      try { Topo.update(t); } catch (e) { console.error('3D update failed', e); }
      if (!t.servers.length) $('#topo .hint').textContent = 'No servers registered yet. Add one under Servers' + (isAdmin() ? ', or seed demo data under ML Analytics.' : '.');
    });
    const dl = debounce(load, 2000); paint(); load();
    try { // 3D is optional: if it fails, the KPIs and streams above must still work
      Topo.init($('#topo'), guard(d => d.type === 'server' ? showServer(d.id) : showEvent(d.link.event_id)));
    } catch (e) {
      console.error('3D topology failed to start', e); Topo.r = null;
      $('#topo').insertAdjacentHTML('afterbegin', '<p class="muted" style="padding:20px">3D view failed to start: ' + esc(e.message) + ' (see browser console)</p>');
    }
    cleanup.push(() => Topo.dispose());
    window.onLive = (t, d) => { if (t === 'event') Topo.pulse(d.server_id); if (t === 'log' || t === 'event') paint(); if (t !== 'log') dl(); };
    const iv = setInterval(load, 10000); cleanup.push(() => { clearInterval(iv); window.onLive = null; });
    // seed the stream with recent history on first load
    if (!LIVE.events.length) { const ev = await api('/events?size=15'); LIVE.events = ev.items.map(e => ({ ...e, server: e.dst })); paint(); }
  },

  async threats(page = 1) {
    const f = { severity: $('#f-sev')?.value || '', status: $('#f-st')?.value || '', category: $('#f-cat')?.value || '' };
    const [ev, al] = await Promise.all([api('/events?' + qs({ ...f, page, size: 25 })), api('/alerts?size=15&status=new')]);
    const keep = (id, v) => v ? ` value="${esc(v)}"` : '';
    $('#view').innerHTML = `<h2>Threats & Alerts</h2><div class="row"><select id="f-sev"><option value="">All severities</option>${['critical', 'high', 'medium', 'low'].map(s => `<option ${f.severity === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
      <select id="f-st"><option value="">All statuses</option>${['open', 'investigating', 'resolved', 'false_positive'].map(s => `<option ${f.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
      <input id="f-cat" placeholder="category (e.g. brute_force)"${keep('', f.category)}><button class="btn" data-act="thr" data-p="1">Apply</button></div>
      <div class="grid g2"><div class="glass card" style="grid-column:1/-1"><h3>Security events</h3>${table([{ h: 'Time', f: r => tm(r.ts) }, { h: 'Sev', f: r => sev(r.severity) }, { h: 'Category', f: r => esc(r.category) }, { h: 'Source', f: r => `<span class="mono">${esc(r.src_ip || '')}</span>` }, { h: 'Risk', f: r => esc(r.risk) }, { h: 'Method', f: r => esc(r.method) }, { h: 'Status', f: r => esc(r.status) }, { h: 'Explanation', f: r => esc(r.explanation) }], ev.items.map(e => ({ ...e, _attr: `data-act="event" data-id="${esc(e.id)}"` })), 'click')}${pager(ev, 'thr')}</div>
      <div class="glass card" style="grid-column:1/-1"><h3>Open alerts</h3>${table([{ h: 'Last', f: r => tm(r.last_seen) }, { h: 'Sev', f: r => sev(r.severity) }, { h: 'Alert', f: r => esc(r.title) }, { h: 'Count', f: r => r.count }, { h: 'Kind', f: r => esc(r.kind) }, { h: '', f: r => isAn() ? `<button class="btn sm" data-act="ack" data-id="${esc(r.id)}">Acknowledge</button> <button class="btn sm" data-act="resolveal" data-id="${esc(r.id)}">Resolve</button>` : '' }], al.items)}</div></div>`;
    window.onLive = debounce((t) => { if (t === 'event' || t === 'alert') guard(VIEWS.threats)(page); }, 3000);
    cleanup.push(() => window.onLive = null);
  },

  async servers() {
    const S = await api('/servers'), bar = (l, v) => v == null ? '' : `<div class="muted">${l} ${v.toFixed(0)}%</div><div class="bar"><i class="${v > 85 ? 'hot' : ''}" style="width:${v}%"></i></div>`;
    $('#view').innerHTML = `<h2>Server Monitoring</h2>${isAdmin() ? `<form class="row glass card" id="addsrv"><input name="name" placeholder="name" required><input name="hostname" placeholder="hostname" required><input name="ip" placeholder="IP (optional)"><select name="os"><option>linux</option><option>windows</option><option>other</option></select><button class="btn primary">Register server</button></form><div id="newkey"></div>` : ''}
      <div class="grid g2">${S.map(s => { const m = s.metrics || {}; return `<div class="glass card"><div class="row" style="justify-content:space-between"><b>${esc(s.name)}</b><span class="st-${esc(s.status)}">● ${esc(s.status)}</span></div>
      <div class="muted mono">${esc(s.hostname)} ${esc(s.ip)} · ${esc(s.os)}${s.is_demo ? ' · DEMO' : ''}</div><div class="muted">Last log/seen: ${dt(s.last_seen)} · Events 24h: ${s.events_24h} · Open alerts: ${s.open_alerts}</div>${m.cpu != null ? bar('CPU', m.cpu) + bar('Memory', m.mem) + bar('Disk', m.disk) + `<div class="muted">Uptime ${m.uptime ? (m.uptime / 3600).toFixed(1) + ' h' : '–'} · Net ${m.net_bytes != null ? (m.net_bytes / 1e6).toFixed(1) + ' MB' : '–'} · collector heartbeat ${tm(m.ts)}</div>` : '<div class="muted">No collector heartbeat received yet.</div>'}
      <div class="row" style="margin-top:8px"><button class="btn sm" data-act="srv" data-id="${esc(s.id)}">Details</button>${isAdmin() ? `<button class="btn sm danger" data-act="rotate" data-id="${esc(s.id)}">Rotate key</button>` : ''}</div></div>`; }).join('') || '<p class="muted">No servers yet.</p>'}</div>`;
    const f = $('#addsrv'); if (f) f.onsubmit = guard(async e => { e.preventDefault(); const r = await api('/servers', { method: 'POST', json: Object.fromEntries(new FormData(f)) }); await VIEWS.servers(); showKey(r); });
    const iv = setInterval(guard(() => view === 'servers' && !$('#newkey').innerHTML && VIEWS.servers()), 15000); cleanup.push(() => clearInterval(iv));
  },

  async logs(page = 1) {
    const S = await api('/servers'), v = id => $(id)?.value || '';
    const f = { q: v('#l-q'), severity: v('#l-sev'), server_id: v('#l-srv'), source: v('#l-src'), status_min: v('#l-sc'), src_ip: v('#l-ip') };
    const hrs = v('#l-h'); if (hrs) f.since = new Date(Date.now() - hrs * 3600e3).toISOString();
    const d = await api('/logs?' + qs({ ...f, page, size: 50 })), tail = $('#l-tail')?.checked;
    $('#view').innerHTML = `<h2>Log Explorer</h2><div class="row"><input id="l-q" placeholder="search message/user" value="${esc(f.q)}"><input id="l-ip" placeholder="source IP" value="${esc(f.src_ip)}" size="12">
      <select id="l-sev"><option value="">all severities</option>${['critical', 'error', 'warning', 'info', 'debug'].map(s => `<option ${f.severity === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
      <select id="l-srv"><option value="">all servers</option>${S.map(s => `<option value="${esc(s.id)}" ${f.server_id === s.id ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}</select>
      <select id="l-src"><option value="">all sources</option>${['linux_syslog', 'linux_auth', 'nginx_access', 'nginx_error', 'apache_access', 'apache_error', 'application', 'windows_event', 'json', 'csv'].map(s => `<option ${f.source === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
      <select id="l-sc"><option value="">any HTTP</option><option value="400" ${f.status_min === '400' ? 'selected' : ''}>4xx+</option><option value="500" ${f.status_min === '500' ? 'selected' : ''}>5xx</option></select>
      <select id="l-h"><option value="">all time</option>${[1, 6, 24, 168].map(h => `<option value="${h}" ${hrs == h ? 'selected' : ''}>last ${h}h</option>`).join('')}</select>
      <button class="btn primary" data-act="logs" data-p="1">Search</button><label style="display:flex;gap:6px;align-items:center"><input type="checkbox" id="l-tail" ${tail ? 'checked' : ''} style="width:auto">Live tail</label>
      ${isAn() ? '<button class="btn sm" data-act="export">Export CSV</button><button class="btn sm" data-act="export" data-enc="1">Export encrypted</button>' : ''}</div>
      <div class="glass card"><div id="logtbl">${logTable(d.items)}</div>${pager(d, 'logs')}</div>`;
    window.onLive = (t, l) => {
      if (t !== 'log' || !$('#l-tail')?.checked) return; if (f.severity && f.severity !== l.severity) return; if (f.server_id && f.server_id !== l.server_id) return; if (f.q && !l.message.toLowerCase().includes(f.q.toLowerCase())) return;
      d.items.unshift({ ...l, server_id: l.server_id }); d.items.length = Math.min(d.items.length, 50); $('#logtbl').innerHTML = logTable(d.items);
    }; cleanup.push(() => window.onLive = null);
  },

  async ml() {
    const a = await api('/analytics/ml'), m = a.model;
    $('#view').innerHTML = `<h2>ML Analytics</h2><div class="row">${isAdmin() ? '<button class="btn" data-act="train">Retrain anomaly model</button><button class="btn" data-act="seed">Load demo data</button>' : ''}${isAn() ? '<button class="btn" data-act="bench">Benchmark on labelled CSV</button>' : ''}</div><div id="benchout"></div>
      <div class="grid g2"><div class="glass card"><h3>Risk score distribution</h3>${hbars(a.risk_distribution, 1)}</div><div class="glass card"><h3>Anomaly / threat categories</h3>${hbars(a.categories)}</div>
      <div class="glass card"><h3>Detections per hour (24h)</h3>${hbars(a.trend)}</div><div class="glass card"><h3>Detection method</h3>${hbars(a.methods)}<h3 style="margin-top:14px">Severity</h3>${hbars(a.severity, 1)}</div>
      <div class="glass card"><h3>Model</h3>${m ? `<dl><dt>Algorithm</dt><dd>${esc(m.algorithm)}</dd><dt>Version</dt><dd class="mono">${esc(m.version)}</dd><dt>Trained</dt><dd>${dt(m.trained_at)}</dd><dt>Samples</dt><dd>${esc(m.n_samples)}</dd><dt>Anomaly rate</dt><dd>${esc(m.metrics.anomaly_rate)}</dd></dl><p class="muted">${esc(m.metrics.note || '')}</p>` : '<p class="muted">No trained model yet. The rule engine is active; ML scoring starts after training (needs ≥200 behaviour windows).</p>'}<p class="muted">${a.ml_predictions} behaviour windows collected.</p></div>
      <div class="glass card"><h3>Feature importance (permutation)</h3>${m ? hbars(m.importance) : '<p class="muted">–</p>'}<h3 style="margin-top:14px">False-positive review</h3><p>Reviewed: <b>${a.review.reviewed}</b> · False positives: <b>${a.review.false_positives}</b> · Rate: <b>${a.review.false_positive_rate ?? '–'}</b></p></div></div>`;
  },

  async incidents(page = 1) {
    const d = await api('/incidents?' + qs({ page, size: 25 }));
    $('#view').innerHTML = `<h2>Incident Management</h2>${isAn() ? '<form class="row glass card" id="newinc"><input name="title" placeholder="Incident title" required size="36"><select name="severity"><option>medium</option><option>low</option><option>high</option><option>critical</option></select><button class="btn primary">Open incident</button></form>' : ''}
      <div class="glass card">${table([{ h: 'Created', f: r => dt(r.created_at) }, { h: 'Title', f: r => esc(r.title) }, { h: 'Sev', f: r => sev(r.severity) }, { h: 'Status', f: r => esc(r.status) }, { h: 'Assignee', f: r => esc(r.assignee || '–') }, { h: 'By', f: r => esc(r.created_by) }], d.items.map(i => ({ ...i, _attr: `data-act="inc" data-id="${esc(i.id)}"` })), 'click')}${pager(d, 'incs')}</div>`;
    const f = $('#newinc'); if (f) f.onsubmit = guard(async e => { e.preventDefault(); await api('/incidents', { method: 'POST', json: Object.fromEntries(new FormData(f)) }); toast('Incident created'); await VIEWS.incidents(); });
  },

  async system() {
    const draw = async () => {
      if (view !== 'system') return;
      const h = await api('/health/system'), q = $('#e-q')?.value || '', er = await api('/health/errors?' + qs({ q, size: 25 })), c = h.checks, ok = x => x.ok === true ? '<span class="st-online">● healthy</span>' : x.ok === false ? '<span class="st-offline">● failing</span>' : '<span class="muted">○ ' + esc(x.note || 'n/a') + '</span>';
      const bar = (l, v) => `<div class="muted">${l} ${v}%</div><div class="bar"><i class="${v > 85 ? 'hot' : ''}" style="width:${v}%"></i></div>`;
      $('#view').innerHTML = `<h2>System Health & Error Intelligence</h2><div class="grid g4"><div class="glass card"><h3>Backend</h3><div class="st-online">● up ${Math.round(h.uptime_s / 60)} min</div><div class="muted">WS clients: ${h.ws_clients}</div></div>
        <div class="glass card"><h3>Database</h3>${ok(c.database)}</div><div class="glass card"><h3>Redis</h3>${ok(c.redis)}</div><div class="glass card"><h3>Ingest worker</h3>${ok(c.worker)}<div class="muted">queue ${c.worker.queue_depth}</div></div>
        <div class="glass card"><h3>ML model</h3>${ok(c.model)}<div class="muted mono">${esc(c.model.version || '')}</div></div><div class="glass card"><h3>API latency</h3><div class="mono">p50 ${h.api_ms.p50} ms · p95 ${h.api_ms.p95} ms</div><div class="muted">${h.api_ms.samples} samples</div></div>
        <div class="glass card"><h3>Host resources</h3>${bar('CPU', h.resources.cpu)}${bar('Memory', h.resources.mem)}${bar('Disk', h.resources.disk)}</div><div class="glass card"><h3>Ingestion</h3><div class="mono">ok ${h.ingest.processed} · failed ${h.ingest.failed} · rejected ${h.ingest.rejected}</div><div class="muted">Open app errors: ${h.errors_open}</div></div></div>
        <div class="glass card" style="margin-top:14px"><h3>Application errors (grouped)</h3><div class="row"><input id="e-q" placeholder="search errors" value="${esc(q)}"><button class="btn sm" data-act="sys">Search</button></div>
        ${table([{ h: 'Last seen', f: r => dt(r.last_seen) }, { h: 'Type', f: r => esc(r.kind) }, { h: 'Where', f: r => esc(r.where) }, { h: 'Message', f: r => esc(r.message) }, { h: '×', f: r => r.count }, { h: 'Status', f: r => esc(r.status) }, { h: '', f: r => isAn() ? `<button class="btn sm" data-act="erra" data-id="${esc(r.id)}" data-a="acknowledge">Ack</button> <button class="btn sm" data-act="erra" data-id="${esc(r.id)}" data-a="resolve">Resolve</button> <button class="btn sm" data-act="errs" data-id="${esc(r.id)}">Stack</button>` : '' }], er.items)}</div>`;
      window.__errs = er.items;
    };
    window.__sysdraw = guard(draw); await draw(); const iv = setInterval(() => !document.activeElement?.matches('#e-q') && window.__sysdraw(), 6000); cleanup.push(() => clearInterval(iv));
  },

  async opslogs(page = 1) {
    const tab = window.__opstab || 'db', v = id => $(id)?.value || '', tabs = [['db', 'Database changes'], ['backend', 'Backend events'], ['inv', 'DB inventory'], ['jobs', 'Jobs & tasks']];
    let body = '', pg = '';
    if (tab === 'db') { const d = await api('/ops/db-changes?' + qs({ page, size: 50, table: v('#o-tab'), op: v('#o-op'), request_id: v('#o-rid') })); body = `<div class="row"><input id="o-tab" placeholder="table" value="${esc(v('#o-tab'))}" size="12"><select id="o-op"><option value="">any op</option>${['insert', 'update', 'delete', 'drift'].map(o => `<option ${v('#o-op') === o ? 'selected' : ''}>${o}</option>`).join('')}</select><input id="o-rid" placeholder="request id" value="${esc(v('#o-rid'))}"><button class="btn" data-act="ops" data-p="1">Search</button></div>` + dbRows(d.items); pg = pager(d, 'ops'); }
    if (tab === 'backend') { const d = await api('/ops/backend-events?' + qs({ page, size: 50, component: v('#o-comp'), severity: v('#o-sev'), q: v('#o-q') })); body = `<div class="row"><select id="o-comp"><option value="">all components</option>${['api', 'auth', 'backend', 'job', 'agent', 'control'].map(o => `<option ${v('#o-comp') === o ? 'selected' : ''}>${o}</option>`).join('')}</select><select id="o-sev"><option value="">all severities</option>${['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(o => `<option ${v('#o-sev') === o ? 'selected' : ''}>${o}</option>`).join('')}</select><input id="o-q" placeholder="search" value="${esc(v('#o-q'))}"><button class="btn" data-act="ops" data-p="1">Search</button></div>` + evRows(d.items); pg = pager(d, 'ops'); }
    if (tab === 'inv') { const d = await api('/ops/db-inventory'), i = d.inventory, b = d.baseline;
      body = `<div class="grid g4"><div class="glass card kpi"><div class="l">Engine</div><div class="v" style="font-size:16px">${esc(i.engine)}</div><div class="muted">${esc(String(i.version).slice(0, 60))}</div></div><div class="glass card kpi"><div class="l">Size</div><div class="v">${(i.db_size_bytes / 1048576).toFixed(1)} MB</div></div><div class="glass card kpi"><div class="l">Tables</div><div class="v">${Object.keys(i.tables).length}</div></div><div class="glass card kpi"><div class="l">Baseline</div><div class="mono">${esc(b.structure_hash.slice(0, 16))}…</div><div class="muted">${dt(b.ts)} · ${esc(b.accepted_by)}</div></div></div>
      <div class="glass card" style="margin-top:14px">${table([{ h: 'Table', f: r => esc(r.name) }, { h: 'Rows', f: r => r.row_count }, { h: 'Size', f: r => r.size_bytes == null ? 'n/a' : (r.size_bytes / 1024).toFixed(0) + ' KB' }, { h: 'Columns', f: r => esc(r.columns.map(c => c.name + ':' + c.type).join(', ')) }, { h: 'Indexes', f: r => r.indexes.length }, { h: 'FKs', f: r => esc(r.foreign_keys.join('; ')) }], Object.entries(i.tables).map(([name, t]) => ({ name, ...t })))}</div>
      <div class="glass card" style="margin-top:14px"><h3>Triggers</h3><div class="mono">${esc(i.triggers.join(', ') || 'none')}</div><h3 style="margin-top:12px">Privileges / audit configuration</h3><div class="mono">${esc(typeof i.privileges === 'string' ? i.privileges : i.privileges.length + ' grants')} · ${esc(JSON.stringify(i.audit_config))}</div></div>`; }
    if (tab === 'jobs') { const d = await api('/ops/jobs'); body = `<div class="glass card"><h3>Registered jobs</h3>${table([{ h: 'Name', f: r => esc(r.name) }, { h: 'Kind', f: r => esc(r.kind) }, { h: 'Schedule', f: r => esc(r.schedule) }, { h: 'Enabled', f: r => esc(r.enabled) }, { h: 'Created by', f: r => esc(r.created_by) }, { h: 'Updated', f: r => dt(r.updated_at) }], d.jobs)}</div>
      <div class="glass card" style="margin-top:14px"><h3>Delayed / scheduled tasks (permanent evidence)</h3>${table([{ h: 'Run at', f: r => dt(r.run_at) }, { h: 'Handler', f: r => esc(r.handler) }, { h: 'By', f: r => esc(r.created_by) }, { h: 'Status', f: r => esc(r.status) }, { h: 'Executed', f: r => dt(r.executed_at) }], d.tasks.map(t => ({ ...t, _attr: `data-act="task" data-id="${esc(t.id)}"` })), 'click')}</div>
      <div class="glass card" style="margin-top:14px"><h3>Recent executions</h3>${table([{ h: 'Started', f: r => dt(r.started) }, { h: 'Job', f: r => esc(r.job_name) }, { h: 'Status', f: r => esc(r.status) }, { h: 'Registered', f: r => esc(r.registered) }], d.executions)}</div>`; }
    $('#view').innerHTML = `<h2>Backend &amp; Database Operational Intelligence</h2><div class="tabs">${tabs.map(([k, l]) => `<button class="btn ${k === tab ? 'primary' : ''}" data-act="opstab" data-t="${k}">${l}</button>`).join('')}</div><div class="glass card">${body}${pg}</div>`;
  },

  async unified(page = 1) {
    const v = id => $(id)?.value || '', d = await api('/unified/logs?' + qs({ page, size: 50, component: v('#u-comp'), severity: v('#u-sev'), q: v('#u-q'), request_id: v('#u-rid') }));
    $('#view').innerHTML = `<h2>Unified Application Log Intelligence</h2><div class="row"><select id="u-comp"><option value="">all components</option>${['frontend', 'api', 'auth', 'backend', 'database', 'job', 'agent', 'control'].map(o => `<option ${v('#u-comp') === o ? 'selected' : ''}>${o}</option>`).join('')}</select>
      <select id="u-sev"><option value="">all severities</option>${['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map(o => `<option ${v('#u-sev') === o ? 'selected' : ''}>${o}</option>`).join('')}</select><input id="u-q" placeholder="search" value="${esc(v('#u-q'))}"><input id="u-rid" placeholder="request / trace id" value="${esc(v('#u-rid'))}">
      <button class="btn primary" data-act="uni" data-p="1">Search</button><button class="btn" data-act="timeline">Timeline</button><button class="btn" data-act="report">Report</button></div>
      <div class="glass card">${evRows(d.items)}${pager(d, 'uni')}</div><p class="muted">Click a row with a request ID to trace it across frontend → API → backend → database (administrators; audited).</p>`;
    window.onLive = debounce(t => { if (t === 'appevent') guard(VIEWS.unified)(page); }, 4000); cleanup.push(() => window.onLive = null);
  },

  async agents() {
    const a = await api('/agents'), g = a.ghost, c = a.containment;
    $('#view').innerHTML = `<h2>Agents &amp; Ghost Event Informer — Control Center</h2>
      <div class="grid g4">${Object.entries(a.agents).map(([k, x]) => `<div class="glass card"><div class="l muted">${esc(k)}</div>${HS(x.status)}<div class="muted">${esc(x.detail)}</div><div class="muted">last run ${dt(x.last_run)}</div></div>`).join('')}
      <div class="glass card"><div class="l muted">ghost event informer</div>${HS(g.state)}<div class="muted">${esc(g.reason || 'verified independent service')}</div>${g.available ? `<div class="muted">head #${g.head_seq} · last verify ${g.last_verify ? (g.last_verify.ok ? 'OK' : 'FAILED') : 'n/a'}</div>` : ''}</div></div>
      <div class="grid g2" style="margin-top:14px"><div class="glass card"><h3>Ghost sources</h3>${g.available ? table([{ h: 'Source', f: r => esc(r.name) }, { h: 'State', f: r => HS(r.state === 'healthy' ? 'healthy' : 'unavailable') + ' ' + esc(r.state) }, { h: 'Last seen', f: r => r.last_seen_s_ago == null ? 'never' : r.last_seen_s_ago + ' s ago' }, { h: 'Seq', f: r => r.last_src_seq }], g.sources) : '<p class="muted">Unavailable — no evidence is being verified independently.</p>'}
        <p class="muted">Delivery outbox: ${a.outbox.pending} pending · ${a.outbox.sent} sent${a.outbox.last_error ? ' · last error: ' + esc(a.outbox.last_error) : ''}</p></div>
      <div class="glass card"><h3>Containment state (set only by signed Ghost commands)</h3><div>Writes: ${c.frozen ? '<span class="hs-unavailable">● FROZEN</span>' : '<span class="hs-healthy">● normal</span>'} · Ingest: ${c.ingest_isolated ? '<span class="hs-unavailable">● isolated</span>' : '<span class="hs-healthy">● normal</span>'}</div><div class="muted">Isolated collectors: ${esc(c.isolated_collectors.join(', ') || 'none')}</div>
        <p class="muted">Restoration requires an approved action in the Ghost admin console (<code>/admin</code> on the Ghost service). This application cannot lift containment itself.</p></div>
      ${isAdmin() ? `<div class="glass card"><h3>Database agent</h3><div class="row"><label>Reconcile every (min)<input id="ri" type="number" min="5" max="1440" value="${esc(a.settings.reconcile_minutes)}" style="width:90px"></label><button class="btn" data-act="setint">Save</button><button class="btn" data-act="recon">Reconcile now</button><button class="btn danger" data-act="accbase">Accept current schema as baseline</button></div><div id="agout" class="muted"></div></div>
      <div class="glass card"><h3>Schedule an audited task</h3><div class="row"><select id="t-h"><option>open_review_incident</option><option>retention_cleanup</option><option>db_reconcile</option><option>noop</option></select><input id="t-at" type="datetime-local"><input id="t-p" placeholder="title (for review incident)"><button class="btn" data-act="mktask">Schedule</button></div></div>` : ''}</div>`;
    const iv = setInterval(guard(() => view === 'agents' && !document.activeElement?.matches('input') && VIEWS.agents()), 15000); cleanup.push(() => clearInterval(iv));
  },

  async secure() {
    $('#view').innerHTML = `<h2>Secure Data Analytics</h2><div class="grid g2"><div class="glass card"><h3>Encrypt (Fernet, authenticated)</h3><textarea id="enc-in" placeholder="plaintext"></textarea><div class="row"><button class="btn" data-act="enc" ${isAn() ? '' : 'disabled'}>Encrypt</button></div><textarea id="enc-out" readonly></textarea></div>
      <div class="glass card"><h3>Decrypt (admin only; audited)</h3><textarea id="dec-in" placeholder="Fernet token"></textarea><div class="row"><button class="btn" data-act="dec" ${isAdmin() ? '' : 'disabled'}>Decrypt</button></div><textarea id="dec-out" readonly></textarea></div>
      <div class="glass card" style="grid-column:1/-1"><h3>Batch CSV threat analysis (.csv ≤ 10 MB)</h3><p class="muted">Columns: timestamp, src_ip, dst_ip, protocol, bytes, duration, failed_login_count, connection_count</p><div class="row"><input type="file" id="csvf" accept=".csv" ${isAn() ? '' : 'disabled'}><button class="btn" data-act="csv" ${isAn() ? '' : 'disabled'}>Analyse</button></div><div id="csvout"></div></div></div>
      ${isAdmin() ? '<div class="glass card" style="margin-top:14px"><h3>Data-access audit trail</h3><div id="audit"></div></div>' : ''}`;
    if (isAdmin()) await VIEWS.audit();
  },
  async audit(page = 1) {
    const d = await api('/audit?' + qs({ page, size: 25 }));
    $('#audit').innerHTML = table([{ h: 'Time', f: r => dt(r.ts) }, { h: 'Actor', f: r => esc(r.actor) }, { h: 'Action', f: r => esc(r.action) }, { h: 'Target', f: r => esc(r.target) }, { h: 'IP', f: r => esc(r.ip) }], d.items) + pager(d, 'audit');
  },
};
const dbRows = rows => table([{ h: 'Time', f: r => dt(r.ts) }, { h: 'Table', f: r => esc(r.table_name) }, { h: 'Op', f: r => esc(r.op) }, { h: 'PK', f: r => `<span class="mono">${esc(r.pk)}</span>` }, { h: 'Actor', f: r => esc(r.actor || '–') }, { h: 'Request', f: r => `<span class="mono">${esc((r.request_id || '–').slice(0, 12))}</span>` }, { h: 'Job', f: r => esc(r.job_exec_id ? 'job' : '–') }, { h: 'Verification', f: r => r.verification === 'drift' ? sev('HIGH') + ' drift' : esc(r.verification) }, { h: 'Changed', f: r => esc((r.detail.changed || []).join(',')) }], rows.map(r => ({ ...r, _attr: r.request_id && isAdmin() ? `data-act="trace" data-id="${esc(r.request_id)}"` : '' })), 'click');
const evRows = rows => table([{ h: 'Time', f: r => dt(r.ts) }, { h: 'Sev', f: r => sev(r.severity) }, { h: 'Component', f: r => esc(r.component) }, { h: 'Type', f: r => esc(r.event_type) }, { h: 'Message', f: r => esc(r.message) }, { h: 'Actor', f: r => esc(r.actor || '–') }, { h: 'Request', f: r => `<span class="mono">${esc((r.request_id || '–').slice(0, 12))}</span>` }], rows.map(r => ({ ...r, _attr: r.request_id && isAdmin() ? `data-act="trace" data-id="${esc(r.request_id)}"` : '' })), 'click');
const logTable = rows => table([{ h: 'Time', f: r => tm(r.ts) }, { h: 'Sev', f: r => sev(r.severity) }, { h: 'Source', f: r => esc(r.source || '') }, { h: 'IP', f: r => `<span class="mono">${esc(r.src_ip || '')}</span>` }, { h: 'Message', f: r => `<span class="mono">${esc(r.message)}</span>` }], rows);
function showKey(r) {
  const el = $('#newkey') || document.createElement('div'); if (!$('#newkey')) { el.id = 'newkey'; $('#view').prepend(el); }
  el.innerHTML = `<div class="glass card" style="border-color:var(--cy);margin-bottom:12px"><h3>API key for ${esc(r.name || 'server')} — shown once</h3><div class="mono" style="user-select:all">${esc(r.api_key)}</div><p class="muted">Put it in the collector's <code>SENTINELX_API_KEY</code> environment variable. It cannot be retrieved again.</p></div>`;
}

/* ---------------------------------------------------------------- actions (event delegation) */
const ACT = {
  opstab: d => { window.__opstab = d.t; return VIEWS.opslogs(); }, ops: d => VIEWS.opslogs(+d.p), uni: d => VIEWS.unified(+d.p),
  trace: async d => { const t = await api('/unified/trace/' + encodeURIComponent(d.id)); openDrawer(`<h2>Trace</h2><div class="mono">${esc(t.id)}</div><p class="muted">Layers: ${esc(t.layers.join(' → '))}</p>${table([{ h: 'Time', f: r => tm(r.ts) }, { h: 'Layer', f: r => esc(r.layer) }, { h: 'Type', f: r => esc(r.type) }, { h: 'Sev', f: r => sev(r.severity) }, { h: 'Detail', f: r => esc(r.text) }], t.items)}`); },
  timeline: async () => { const t = await api('/unified/timeline?hours=24&limit=100'); openDrawer('<h2>Security timeline (24 h)</h2>' + table([{ h: 'Time', f: r => tm(r.ts) }, { h: 'Kind', f: r => esc(r.kind) }, { h: 'Type', f: r => esc(r.type) }, { h: 'Sev', f: r => sev(r.severity) }, { h: 'Detail', f: r => esc(r.text) }], t)); },
  report: async () => { const r = await api('/unified/report'); openDrawer(`<h2>Consolidated report (${r.window_hours} h)</h2><h3>Top findings</h3>${hbars(Object.fromEntries(r.top_findings.map(x => [x.type, x.count])), 1)}<h3 style="margin-top:12px">Events by component/severity</h3>${table([{ h: 'Component', f: x => esc(x.component) }, { h: 'Severity', f: x => sev(x.severity) }, { h: 'Count', f: x => x.count }], r.by_component_severity)}<h3 style="margin-top:12px">Agents</h3>${Object.entries(r.agents).map(([k, v]) => `<div>${esc(k)} ${HS(v.status)}</div>`).join('')}<div>Ghost ${HS(r.ghost.state)} <span class="muted">${esc(r.ghost.reason || '')}</span></div>`); },
  task: async d => { const t = await api('/agents/tasks/' + d.id); openDrawer(`<h2>Task ${esc(t.task.handler)}</h2><dl><dt>Status</dt><dd>${esc(t.task.status)}</dd><dt>Scheduled</dt><dd>${dt(t.task.run_at)}</dd><dt>Created by</dt><dd>${esc(t.task.created_by)}</dd><dt>Executed</dt><dd>${dt(t.task.executed_at)}</dd></dl><h3>Resulting database modifications</h3>${table([{ h: 'Table', f: r => esc(r.table_name) }, { h: 'Op', f: r => esc(r.op) }, { h: 'PK', f: r => esc(r.pk) }], t.database_modifications)}<h3 style="margin-top:12px">Related security events</h3>${table([{ h: 'Sev', f: r => sev(r.severity) }, { h: 'Type', f: r => esc(r.event_type) }], t.related_events)}`); },
  setint: async () => { const r = await api('/agents/settings', { method: 'PUT', json: { reconcile_minutes: +$('#ri').value } }); toast('Reconcile interval set to ' + r.reconcile_minutes + ' min'); },
  recon: async () => { const r = await api('/agents/db/reconcile', { method: 'POST' }); $('#agout').textContent = r.findings.length ? 'Findings: ' + r.findings.join(', ') : 'Reconciliation complete: no drift detected.'; },
  accbase: async () => { if (confirm('Accept the CURRENT database structure as the verified baseline? Review schema_change findings first.')) { await api('/agents/db/baseline/accept', { method: 'POST' }); toast('Baseline accepted'); } },
  mktask: async () => { const at = $('#t-at').value; if (!at) return toast('Pick a date/time', true); const r = await api('/agents/tasks', { method: 'POST', json: { handler: $('#t-h').value, params: { title: $('#t-p').value || 'Scheduled review' }, run_at: new Date(at).toISOString() } }); toast('Task scheduled ' + r.id.slice(0, 8)); },
  close: () => closeDrawer(), event: d => showEvent(d.id), srv: d => showServer(d.id),
  thr: d => VIEWS.threats(+d.p), logs: d => VIEWS.logs(+d.p), incs: d => VIEWS.incidents(+d.p), audit: d => VIEWS.audit(+d.p), sys: () => window.__sysdraw(),
  evst: async d => { await api('/events/' + d.id, { method: 'PATCH', json: { status: d.s } }); toast('Event marked ' + d.s); closeDrawer(); go(view); },
  mkinc: async d => { const i = await api('/incidents', { method: 'POST', json: { title: d.t.slice(0, 200), severity: d.sev, assignee: ME.username, event_ids: [d.id] } }); toast('Incident created'); closeDrawer(); showIncident(i.id); },
  ack: async d => { await api(`/alerts/${d.id}/acknowledge`, { method: 'POST' }); toast('Acknowledged'); await VIEWS.threats(); },
  resolveal: async d => { await api(`/alerts/${d.id}/resolve`, { method: 'POST' }); toast('Resolved'); await VIEWS.threats(); },
  rotate: async d => { if (confirm('Rotate key? The collector using the old key will stop being accepted.')) { const r = await api(`/servers/${d.id}/rotate-key`, { method: 'POST' }); showKey({ ...r, name: 'rotated key' }); } },
  export: async d => { const t = await api('/logs/export?' + qs({ encrypted: d.enc ? 'true' : '', q: $('#l-q')?.value, severity: $('#l-sev')?.value, server_id: $('#l-srv')?.value })); download(d.enc ? 'logs.csv.fernet' : 'logs.csv', t, 'text/plain'); },
  train: async () => { const r = await api('/ml/train', { method: 'POST' }); toast('Model ' + r.version + ' trained'); await VIEWS.ml(); },
  seed: async () => { await api('/demo/seed', { method: 'POST' }); toast('Demo data is being ingested through the real pipeline…'); setTimeout(() => go('ml'), 15000); },
  bench: async () => { const r = await api('/ml/benchmark', { method: 'POST' }); $('#benchout').innerHTML = `<div class="glass card"><h3>Benchmark</h3><div class="mono">${esc(r.dataset)} · ${r.rows} rows · precision ${r.precision} · recall ${r.recall} · F1 ${r.f1}</div><p class="muted">${esc(r.note)}</p></div>`; },
  inc: d => showIncident(d.id),
  enc: async () => { $('#enc-out').value = (await api('/secure/encrypt', { method: 'POST', json: { text: $('#enc-in').value } })).token; },
  dec: async () => { $('#dec-out').value = (await api('/secure/decrypt', { method: 'POST', json: { text: $('#dec-in').value } })).text; },
  erra: async d => { await api(`/health/errors/${d.id}/${d.a}`, { method: 'POST' }); window.__sysdraw(); },
  errs: d => { const e = (window.__errs || []).find(x => x.id === d.id); if (e) openDrawer(`<h2>${esc(e.kind)}</h2><p>${esc(e.message)}</p><h3>Stack (redacted)</h3><pre class="mono" style="white-space:pre-wrap">${esc(e.stack || 'none')}</pre>`); },
  csv: async () => { const f = $('#csvf').files[0]; if (!f) return toast('Choose a CSV first', true); const fd = new FormData(); fd.append('file', f); const r = await api('/analysis/upload', { method: 'POST', body: fd });
    $('#csvout').innerHTML = `<p>Rows <b>${r.summary.total}</b> · Threats <b>${r.summary.threats}</b> · High risk <b>${r.summary.high_risk}</b> · Rate <b>${(r.summary.threat_rate * 100).toFixed(1)}%</b></p>` + table([{ h: 'Src', f: x => esc(x.src_ip) }, { h: 'Dst', f: x => esc(x.dst_ip) }, { h: 'Risk', f: x => esc(x.risk_score) }, { h: 'Level', f: x => esc(x.risk_level) }, { h: 'Reason', f: x => esc(x.detection_reason) }], r.top); },
};
async function showIncident(id) {
  const [i, users] = await Promise.all([api('/incidents/' + id), api('/users')]);
  openDrawer(`<h2>${esc(i.title)}</h2>${sev(i.severity)}<dl><dt>Status</dt><dd>${isAn() ? `<select id="i-st">${['open', 'investigating', 'resolved'].map(s => `<option ${i.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select>` : esc(i.status)}</dd>
    <dt>Assignee</dt><dd>${isAn() ? `<select id="i-as"><option value="">unassigned</option>${users.map(u => `<option ${i.assignee === u.username ? 'selected' : ''}>${esc(u.username)}</option>`).join('')}</select>` : esc(i.assignee || '–')}</dd><dt>Created</dt><dd>${dt(i.created_at)} by ${esc(i.created_by)}</dd></dl>
    ${isAn() ? `<button class="btn sm primary" data-act="incsave" data-id="${esc(i.id)}">Save changes</button>` : ''}<h3 style="margin-top:14px">Linked events</h3>${i.events.map(e => `<div class="click" data-act="event" data-id="${esc(e.id)}" style="cursor:pointer">${sev(e.severity)} ${esc(e.category)} ${esc(e.src_ip || '')}</div>`).join('') || '<p class="muted">None.</p>'}
    <h3 style="margin-top:14px">Investigation notes (encrypted at rest)</h3>${i.notes.map(n => `<div style="margin-bottom:8px"><span class="muted">${dt(n.ts)} · ${esc(n.author)}</span><div>${esc(n.text)}</div></div>`).join('') || '<p class="muted">No notes.</p>'}
    ${isAn() ? `<textarea id="i-note" placeholder="Add note"></textarea><button class="btn sm" data-act="incnote" data-id="${esc(i.id)}">Add note</button>` : ''}`);
}
Object.assign(ACT, {
  incsave: async d => { await api('/incidents/' + d.id, { method: 'PATCH', json: { status: $('#i-st').value, assignee: $('#i-as').value || null } }); toast('Incident updated'); showIncident(d.id); if (view === 'incidents') await VIEWS.incidents(); },
  incnote: async d => { const t = $('#i-note').value.trim(); if (!t) return; await api(`/incidents/${d.id}/notes`, { method: 'POST', json: { text: t } }); showIncident(d.id); },
});
document.addEventListener('click', e => {
  const n = e.target.closest('[data-nav]'); if (n) return go(n.dataset.nav);
  const b = e.target.closest('[data-act]'); if (b && ACT[b.dataset.act]) { e.stopPropagation(); guard(ACT[b.dataset.act])({ ...b.dataset }); }
});
addEventListener('hashchange', () => { if (ME && location.hash.slice(1) !== view) go(location.hash.slice(1)); });
boot();

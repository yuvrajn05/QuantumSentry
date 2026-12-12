/* ═══════════════════════════════════════════════════════════════════════════
   QuantumSentry — PQC readiness platform
   script.js  ·  Frontend SPA Controller
   PSB Cybersecurity Hackathon 2026
   ═══════════════════════════════════════════════════════════════════════════

   OVERVIEW
   ────────
   This file implements the entire client-side logic for the QuantumSentry
   Single-Page Application (SPA). It handles authentication, client-side
   routing, API communication, chart rendering, and PDF generation.

   MODULES (navigated via sidebar — no page reload)
   ────────────────────────────────────────────────
   1. Home          — KPI cards, geo map, posture chart, recent scans feed
   2. Asset Inventory — Full scanned-asset table with CBOM modal drill-down
   3. Asset Discovery — Domains/SSL/IP/Software tabs + D3 network topology
   4. CBOM          — Aggregated Cryptographic Bill of Materials dashboards
   5. Posture of PQC — Tier compliance bars, asset classification table
   6. Cyber Rating  — Enterprise 0–1000 score, tier thresholds, per-asset scores
   7. Reporting     — Executive PDF (2 pages + chart images), Scheduled, On-Demand

   ARCHITECTURE
   ────────────
   ┌─ Auth Layer ──────────────────────────────────────────────────────────┐
   │  doLogin() / doLogout()                                               │
   │  JWT stored in localStorage ('qs_token')                              │
   │  Every api() call sends  Authorization: Bearer <token>                │
   └───────────────────────────────────────────────────────────────────────┘
   ┌─ SPA Router ──────────────────────────────────────────────────────────┐
   │  navigate(page)  →  showPage()  →  load<PageName>()                  │
   │  No hash routing; CSS .hidden class controls which section is visible │
   └───────────────────────────────────────────────────────────────────────┘
   ┌─ Data Layer ──────────────────────────────────────────────────────────┐
   │  api(method, path, body)  — wraps fetch(), injects Bearer token       │
   │  All dashboard data from backend REST endpoints:                      │
   │    /stats  /cbom/summary  /posture  /cyber-rating  /assets  /cbom/:id │
   └───────────────────────────────────────────────────────────────────────┘
   ┌─ Chart Layer ─────────────────────────────────────────────────────────┐
   │  makeChart(id, type, data, options)  — Chart.js v4 factory            │
   │  Destroys and recreates on each page navigation to avoid ghost charts │
   └───────────────────────────────────────────────────────────────────────┘
   ┌─ Visualisations ──────────────────────────────────────────────────────┐
   │  initNetworkMap() — D3.js v7 force-directed topology graph            │
   │                     (zone → host → IP / nameserver, tier colours)     │
   └───────────────────────────────────────────────────────────────────────┘
   ┌─ PDF Generation ──────────────────────────────────────────────────────┐
   │  generateExecPDF(stats, posture, rating)                              │
   │    Page 1: KPIs, Posture table, Recommendations, CBOM snapshot        │
   │    Page 2: Chart.js canvas images (toDataURL → jsPDF addImage)        │
   └───────────────────────────────────────────────────────────────────────┘

   DEPENDENCIES (loaded via CDN in app.html)
   ───────────────────────────────────────────
   - Chart.js   v4.4.0  — KPI charts, donut, bar, timeline charts
   - D3.js      v7.9.0  — Force-directed network topology graph
   - jsPDF      v2.5.1  — 2-page executive PDF report generation

   DATA SOURCES
   ────────────
   - Everything comes from scans this session ran: /assets carries each
     host's TLS result, leaf certificate, DNS records and Server header.
     A guest session (POST /auth/demo) sees only its own scans.

   CODING CONVENTIONS
   ──────────────────
   - All functions are documented with a brief comment above them
   - Section dividers use  "// ── SECTION NAME ──────────────────────────"
   - CHARTS{} object prevents ghost charts across page navigations
   - esc() sanitises all user/server data before innerHTML insertion
   ═══════════════════════════════════════════════════════════════════════════ */

'use strict';

// ── Global State ─────────────────────────────────────────────────
let TOKEN       = localStorage.getItem('qs_token') || '';
let CURRENT_USER = null;
let CURRENT_PAGE = 'home';
let CHARTS      = {};   // Chart.js instances keyed by canvas id

// Tier colours: the only colours in the UI, one meaning each (see style.css)
const TIER = { elite: '#4cc38a', standard: '#8e9cb4', legacy: '#e0a350', critical: '#e5484d', neutral: '#5c5c63' };
const NEUTRAL_BAR = '#85858b';
const tierKey    = t => t === 'Elite-PQC' ? 'elite' : t === 'Standard' ? 'standard' : t === 'Legacy' ? 'legacy' : 'critical';
const verdictKey = v => v === 'safe' ? 'elite' : v === 'hybrid' ? 'standard' : 'legacy';
const verdictBadge = v => v === 'safe' ? 'badge-safe' : v === 'hybrid' ? 'badge-hybrid' : 'badge-vuln';

if (window.Chart) {
  Chart.defaults.color = '#85858b';
  Chart.defaults.borderColor = 'rgba(237,237,237,0.06)';
  Chart.defaults.font.family = "'Geist Mono', ui-monospace, monospace";
  Chart.defaults.font.size = 11;
  Chart.defaults.maintainAspectRatio = false;
  Chart.defaults.animation.duration = 500;
  Chart.defaults.plugins.legend.display = false;
  Object.assign(Chart.defaults.plugins.tooltip, {
    backgroundColor: '#2a2a2d', borderColor: 'rgba(237,237,237,0.14)', borderWidth: 1,
    titleColor: '#ededed', bodyColor: '#a1a1a6', padding: 8, cornerRadius: 6, displayColors: false,
  });
}

// Bar chart options: gridlines only along the value axis, whole-number ticks
function barOpts(horizontal) {
  const axis = grid => ({ beginAtZero: true, grid: { display: grid }, border: { display: false }, ticks: { precision: 0 } });
  return { indexAxis: horizontal ? 'y' : 'x', scales: { x: axis(horizontal), y: axis(!horizontal) } };
}
const barSet = (data, color) => ({ data, backgroundColor: color, borderRadius: 4, maxBarThickness: 32 });

// The 0–1000 score ruler: four tier bands, the current band lit, a marker at the score
const BANDS = [['critical', 0, 200], ['legacy', 200, 400], ['standard', 400, 800], ['elite', 800, 1000]];
function renderScoreScale(el, score) {
  if (!el) return;
  const s = Math.max(0, Math.min(1000, Number(score) || 0));
  const cur = BANDS.find(b => s < b[2]) || BANDS[3];
  el.innerHTML = `<div class="scale">
    <div class="scale-marker" style="left:${s / 10}%"><span>${s}</span></div>
    <div class="scale-track">${BANDS.map(b =>
      `<span class="scale-band ${b[0]}${b === cur ? ' current' : ''}" style="flex:${b[2] - b[1]}"></span>`).join('')}</div>
    <div class="scale-ticks">${[0, 200, 400, 800, 1000].map(t => `<span style="left:${t / 10}%">${t}</span>`).join('')}</div>
  </div>`;
}

// One stacked bar plus a legend list; rows = [{ key, label, n }]
function renderShare(el, rows) {
  if (!el) return;
  const total = rows.reduce((sum, r) => sum + r.n, 0);
  if (!total) { el.innerHTML = '<div class="empty-text">No scans yet</div>'; return; }
  el.innerHTML = `<div class="share-bar">${rows.filter(r => r.n).map(r =>
      `<span class="${r.key}" style="flex-grow:${r.n}"></span>`).join('')}</div>
    <div class="share-list">${rows.map(r => `<div class="share-row">
      <span class="share-name"><i class="dot ${r.key}"></i>${esc(r.label)}</span>
      <span class="share-n">${r.n}</span><span class="share-pct">${Math.round(r.n / total * 100)}%</span>
    </div>`).join('')}</div>`;
}

// ── API Helper ───────────────────────────────────────────────────
async function api(method, path, body) {
  const opts = {
    method,
    headers: { 'Content-Type': 'application/json' },
  };
  if (TOKEN) opts.headers['Authorization'] = 'Bearer ' + TOKEN;
  if (body)  opts.body = JSON.stringify(body);
  const res  = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// ── Auth ─────────────────────────────────────────────────────────
async function doLogin() {
  const user = document.getElementById('loginUser').value.trim();
  const pass = document.getElementById('loginPass').value;
  const errEl = document.getElementById('loginError');
  const btn   = document.getElementById('loginBtn');
  errEl.classList.add('hidden');
  btn.disabled = true; btn.textContent = 'Signing in…';
  try {
    const data = await api('POST', '/auth/login', { username: user, password: pass });
    TOKEN = data.token;
    localStorage.setItem('qs_token', TOKEN);
    await bootApp();
  } catch (e) {
    errEl.textContent = e.message || 'Login failed';
    errEl.classList.remove('hidden');
  } finally {
    btn.disabled = false; btn.textContent = 'Sign in';
  }
}
// A throwaway viewer account from POST /auth/demo (enabled on the public
// demo). It sees only the scans it runs. Returns false if guests are off.
async function startGuest() {
  const btn = document.getElementById('guestBtn');
  btn.disabled = true;
  try {
    const data = await api('POST', '/auth/demo');
    TOKEN = data.token;
    localStorage.setItem('qs_token', TOKEN);
    await bootApp();
    return true;
  } catch (e) {
    const errEl = document.getElementById('loginError');
    errEl.textContent = e.message.includes('disabled') ? 'Guest access is off on this server. Sign in with an account.' : e.message;
    errEl.classList.remove('hidden');
    return false;
  } finally {
    btn.disabled = false;
  }
}

const isGuest = () => !!CURRENT_USER && (CURRENT_USER.username || '').startsWith('demo-');

// Show the sign-in card over the app (a guest switching to a real account)
function showLogin() {
  document.getElementById('loginOverlay').classList.remove('hidden');
  document.getElementById('loginUser').focus();
}

document.getElementById('loginPass').addEventListener('keydown', e => { if (e.key === 'Enter') doLogin(); });

function doLogout() {
  TOKEN = ''; CURRENT_USER = null;
  localStorage.removeItem('qs_token');
  destroyAllCharts();
  document.getElementById('appShell').classList.add('hidden');
  document.getElementById('loginOverlay').classList.remove('hidden');
}

async function bootApp() {
  try {
    CURRENT_USER = await api('GET', '/auth/me');
  } catch {
    doLogout(); return;
  }

  // Switch UI
  document.getElementById('loginOverlay').classList.add('hidden');
  document.getElementById('appShell').classList.remove('hidden');

  // Fill header & sidebar
  const uname = isGuest() ? 'guest' : (CURRENT_USER.username || 'user');
  const role  = CURRENT_USER.role    || 'viewer';
  document.getElementById('sidebarSignin').classList.toggle('hidden', !isGuest());
  document.getElementById('sidebarSignout').classList.toggle('hidden', isGuest());
  document.getElementById('sidebarUser').innerHTML = `Signed in as <span class="mono">${esc(uname)}</span>`;
  document.getElementById('headerUser').textContent = uname;
  document.getElementById('headerRole').textContent = role;
  // The audit log is only readable by admin and auditor (see GET /audit).
  document.getElementById('sidebarAudit').classList.toggle('hidden', !['admin', 'auditor'].includes(role));

  // Navigate to home
  navigate('home');
}

// ── Router ───────────────────────────────────────────────────────
const PAGE_TITLES = {
  home:      'Home',
  inventory: 'Asset Inventory',
  discovery: 'Asset Discovery',
  cbom:      'CBOM',
  posture:   'Posture of PQC',
  rating:    'Cyber Rating',
  reporting: 'Reporting',
};

function navigate(page) {
  CURRENT_PAGE = page;
  // Hide all pages
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  // Show target
  const el = document.getElementById('page-' + page);
  if (el) el.classList.add('active');
  // Update header
  document.getElementById('headerTitle').textContent = PAGE_TITLES[page] || page;
  // Update sidebar
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  const navEl = document.getElementById('nav-' + page);
  if (navEl) navEl.classList.add('active');
  // Load page data
  loadPage(page);
}

async function loadPage(page) {
  switch (page) {
    case 'home':      await loadHome();      break;
    case 'inventory': await loadInventory(); break;
    case 'discovery': await loadDiscovery(); break;
    case 'cbom':      await loadCBOM();      break;
    case 'posture':   await loadPosture();   break;
    case 'rating':    await loadRating();    break;
    case 'reporting': loadReporting();       break;
  }
}

// ── Chart Factory ────────────────────────────────────────────────
function destroyAllCharts() {
  Object.values(CHARTS).forEach(c => { try { c.destroy(); } catch {} });
  CHARTS = {};
}

function makeChart(id, type, data, options) {
  if (CHARTS[id]) { try { CHARTS[id].destroy(); } catch {} }
  const ctx = document.getElementById(id);
  if (!ctx) return;
  CHARTS[id] = new Chart(ctx, { type, data, options: options || {} });
}

// ── PAGE: HOME ───────────────────────────────────────────────────
// Example sets fill the scan box; the visitor still presses Scan.
const EXAMPLE_SETS = {
  tech:  ['google.com', 'cloudflare.com', 'github.com', 'microsoft.com', 'apple.com'],
  banks: ['onlinesbi.sbi', 'hdfcbank.com', 'icicibank.com', 'axisbank.com', 'pnbindia.in'],
  gov:   ['india.gov.in', 'uidai.gov.in', 'irctc.co.in', 'gov.uk', 'usa.gov'],
};

function loadExampleSet(name) {
  const input = document.getElementById('homeTarget');
  input.value = EXAMPLE_SETS[name].join(', ');
  input.focus();
}

// "https://Example.com/x, b.org:443\nc.net" -> ["example.com:443", "b.org:443", "c.net:443"]
function parseTargets(text) {
  const out = [];
  for (let s of text.split(/[\s,;]+/)) {
    s = s.trim().toLowerCase().replace(/^[a-z]+:\/\//, '').split(/[/?#]/)[0];
    if (!s) continue;
    if (!/:\d+$/.test(s)) s += ':443';
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

const shortHost = t => (t || '').replace(/:443$/, '');

// Scan one host with GET /scan, or several with POST /scan/bulk (the server
// runs at most 3 at a time). Returns [{target, status, error}].
async function runScans(targets) {
  if (targets.length === 1) {
    try {
      await api('GET', `/scan?target=${encodeURIComponent(targets[0])}`);
      return [{ target: targets[0], status: 'ok' }];
    } catch (e) {
      return [{ target: targets[0], status: 'error', error: e.message }];
    }
  }
  const res = await api('POST', '/scan/bulk', { targets });
  return res.results || [];
}

// Rows under a scan box: one per host, each with its outcome.
function renderScanResults(el, results, assets) {
  const byTarget = Object.fromEntries((assets || []).map(a => [a.target, a]));
  el.innerHTML = results.map(r => {
    const a = byTarget[r.target];
    if (r.status !== 'ok' || !a) {
      return `<div class="scan-result-row"><span class="mono">${esc(shortHost(r.target))}</span><span class="scan-result-error">${esc(r.error || 'Scan failed')}</span></div>`;
    }
    return `<div class="scan-result-row">
      <span class="mono">${esc(shortHost(a.target))}</span>
      <span><i class="dot ${tierKey(a.tier)}"></i>${esc(a.tier)}</span>
      <span class="mono muted">${esc(a.tls_version || '—')}</span>
      <span class="mono muted">${esc(a.kem_group || '—')}</span>
      <span class="mono num">${a.score}</span>
    </div>`;
  }).join('');
}

// Shared by Home and Inventory: read the box, scan, show per-host results.
async function scanFromInput(inputId, btn, statusEl, resultsEl) {
  const input = document.getElementById(inputId);
  const targets = parseTargets(input.value);
  if (!targets.length) { setStatus(statusEl, 'error', 'Enter at least one host, for example example.com'); return false; }
  if (targets.length > 20) { setStatus(statusEl, 'error', `That is ${targets.length} hosts; scan at most 20 at once`); return false; }
  if (btn) btn.disabled = true;
  setStatus(statusEl, 'loading', targets.length === 1
    ? `Running a TLS handshake with ${shortHost(targets[0])}`
    : `Scanning ${targets.length} hosts, three at a time on the server`);
  try {
    const results = await runScans(targets);
    const ok = results.filter(r => r.status === 'ok').length;
    const assets = await fetchAssets();
    if (resultsEl) renderScanResults(resultsEl, results, assets);
    setStatus(statusEl, ok ? 'ok' : 'error', `${ok} of ${targets.length} scanned`);
    if (ok) input.value = '';
    return true;
  } catch (e) {
    setStatus(statusEl, 'error', e.message);
    return false;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function homeRunScan() {
  const done = await scanFromInput('homeTarget', document.getElementById('homeScanBtn'),
    document.getElementById('homeScanStatus'), document.getElementById('homeScanResults'));
  if (done) loadHome();
}
document.getElementById('homeTarget').addEventListener('keydown', e => { if (e.key === 'Enter') homeRunScan(); });

async function loadHome() {
  const [stats, rating, postureData, cbomSum, assets] = await Promise.all([
    api('GET', '/stats').catch(() => ({})),
    api('GET', '/cyber-rating').catch(() => ({})),
    api('GET', '/posture').catch(() => ({})),
    api('GET', '/cbom/summary').catch(() => ({})),
    fetchAssets().catch(() => []),
  ]);

  document.getElementById('kpiTotal').textContent  = assets.length;
  document.getElementById('kpiSafe').textContent   = stats.safe_count   || 0;
  document.getElementById('kpiHybrid').textContent = stats.hybrid_count || 0;
  document.getElementById('kpiVuln').textContent   = stats.vuln_count   || 0;
  document.getElementById('kpiTLS13').textContent  = stats.tls13_count  || 0;
  document.getElementById('homeEmpty').classList.toggle('hidden', assets.length > 0);

  const score = assets.length ? (rating.enterprise_score || 0) : null;
  document.getElementById('kpiScore').textContent = score == null ? '—' : score;
  document.getElementById('homeScoreTier').innerHTML = score == null
    ? '<span class="muted">No scans yet</span>'
    : `<i class="dot ${tierKey(rating.tier)}"></i>${esc(rating.tier || '—')}`;
  renderScoreScale(document.getElementById('homeScoreScale'), score || 0);

  renderShare(document.getElementById('homePosture'), [
    { key: 'elite',    label: 'Elite-PQC', n: postureData.elite    || 0 },
    { key: 'standard', label: 'Standard',  n: postureData.standard || 0 },
    { key: 'legacy',   label: 'Legacy',    n: postureData.legacy   || 0 },
    { key: 'critical', label: 'Critical',  n: postureData.critical || 0 },
  ]);
  renderBarList('homeTLS', cbomSum.tls_versions || {}, /1\.3/);
  renderBarList('homeKEM', cbomSum.kem_groups || {}, /MLKEM/i);

  renderIPStats(assets);
  renderCertExpiry(assets);
  renderNameservers(assets);

  const list = document.getElementById('homeRecentScans');
  list.innerHTML = assets.length
    ? assets.slice(0, 10).map(a => `<div class="recent-item">
        <span class="recent-target">${esc(shortHost(a.target))}</span>
        <span class="badge ${verdictBadge(a.verdict)}">${esc(a.verdict_label || a.verdict)}</span>
        <span class="recent-time">${relativeTime(a.timestamp)}</span>
      </div>`).join('')
    : '<div class="empty-text">No scans yet</div>';
}

// How many scanned hosts publish IPv4 and IPv6 addresses in DNS
function renderIPStats(assets) {
  const withDNS = assets.filter(a => a.discovery);
  const v4 = withDNS.filter(a => a.discovery.ipv4.length).length;
  const v6 = withDNS.filter(a => a.discovery.ipv6.length).length;
  const el = document.getElementById('homeIPStats');
  if (!withDNS.length) { el.innerHTML = '<div class="empty-text">No DNS data yet</div>'; return; }
  el.innerHTML = `<div class="ip-stat"><span>Hosts with IPv4 (A records)</span><span class="mono">${v4} of ${withDNS.length}</span></div>
    <div class="ip-stat"><span>Hosts with IPv6 (AAAA records)</span><span class="mono">${v6} of ${withDNS.length}</span></div>`;
}

const daysUntil = iso => { const t = Date.parse(iso); return Number.isNaN(t) ? null : Math.round((t - Date.now()) / 86400000); };

// Leaf certificates, soonest expiry first, on a one-year bar
function renderCertExpiry(assets) {
  const el = document.getElementById('homeCertExpiry');
  const entries = assets.filter(a => a.cert && daysUntil(a.cert.valid_to) != null)
    .map(a => ({ host: shortHost(a.target), days: daysUntil(a.cert.valid_to) }))
    .sort((x, y) => x.days - y.days);
  if (!entries.length) { el.innerHTML = '<div class="empty-text">No certificates yet</div>'; return; }
  el.innerHTML = entries.slice(0, 8).map(e => {
    const cls   = e.days <= 30 ? 'urgent' : e.days <= 90 ? 'warn' : 'ok';
    const label = e.days < 0 ? `Expired ${-e.days}d ago` : e.days === 0 ? 'Expires today' : `${e.days} days`;
    const pct   = Math.max(0, Math.min(100, Math.round(e.days / 365 * 100)));
    return `<div class="expiry-item">
      <div class="expiry-label"><span class="expiry-host" title="${esc(e.host)}">${esc(e.host)}</span><span class="expiry-days ${cls}">${label}</span></div>
      <div class="expiry-bar-bg"><div class="expiry-bar ${cls}" style="width:${pct}%"></div></div>
    </div>`;
  }).join('');
}

// NS records of each scanned host's zone, one row per nameserver
function renderNameservers(assets) {
  const body = document.getElementById('homeNSBody');
  const seen = new Set();
  const rows = [];
  for (const a of assets) {
    const d = a.discovery;
    if (!d || !d.zone || seen.has(d.zone)) continue;
    seen.add(d.zone);
    for (const ns of d.nameservers) rows.push(`<tr><td class="mono">${esc(d.zone)}</td><td class="mono">${esc(ns)}</td></tr>`);
  }
  body.innerHTML = rows.length ? rows.slice(0, 12).join('') : '<tr><td colspan="2" class="table-empty">No DNS data yet</td></tr>';
}

// ── PAGE: ASSET INVENTORY ─────────────────────────────────────────
async function loadInventory() {
  const assets = await fetchAssets().catch(() => []);
  const count = v => assets.filter(a => a.verdict === v).length;
  document.getElementById('invTotal').textContent  = assets.length;
  document.getElementById('invSafe').textContent   = count('safe');
  document.getElementById('invHybrid').textContent = count('hybrid');
  document.getElementById('invVuln').textContent   = count('vuln');
  document.getElementById('invExpiring').textContent =
    assets.filter(a => a.cert && daysUntil(a.cert.valid_to) != null && daysUntil(a.cert.valid_to) <= 90).length;
  renderInventoryTable(assets);
}

function renderInventoryTable(assets) {
  const tbody = document.getElementById('invTableBody');
  if (!assets.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="table-empty">No assets yet. Scan a site above.</td></tr>';
    return;
  }
  tbody.innerHTML = assets.map(a => {
    const days = a.cert ? daysUntil(a.cert.valid_to) : null;
    return `<tr>
      <td><strong class="mono">${esc(shortHost(a.target))}</strong></td>
      <td class="mono">${esc(a.ip || '—')}</td>
      <td class="mono">${esc(a.tls_version || '—')}</td>
      <td class="mono">${esc(a.kem_group || '—')}</td>
      <td class="nowrap"><i class="dot ${tierKey(a.tier)}"></i>${esc(a.tier)}</td>
      <td class="mono num">${a.score}</td>
      <td class="mono">${days == null ? '—' : days < 0 ? 'expired' : `in ${days} days`}</td>
      <td class="mono">${relativeTime(a.timestamp)}</td>
      <td><button class="tbl-btn" onclick="openCBOMModal('${esc(a.id)}','${esc(a.target)}')">CBOM</button></td>
    </tr>`;
  }).join('');
}

function invFilter() {
  const q = document.getElementById('invSearch').value.toLowerCase();
  document.querySelectorAll('#invTableBody tr').forEach(tr => {
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
}

async function invRunScan() {
  const done = await scanFromInput('invTarget', null, document.getElementById('invScanStatus'), null);
  if (done) loadInventory();
}
document.getElementById('invTarget').addEventListener('keydown', e => { if (e.key === 'Enter') invRunScan(); });

// Re-scan every asset already in the inventory (20 at most per batch)
async function invScanAll() {
  const btn = document.getElementById('scanAllBtn');
  const status = document.getElementById('invScanStatus');
  const targets = (await fetchAssets().catch(() => [])).map(a => a.target).slice(0, 20);
  if (!targets.length) { setStatus(status, 'error', 'No assets yet. Scan at least one site first'); return; }
  btn.disabled = true;
  setStatus(status, 'loading', `Re-scanning ${targets.length} assets`);
  try {
    const results = await runScans(targets);
    setStatus(status, 'ok', `${results.filter(r => r.status === 'ok').length} of ${targets.length} updated`);
    await loadInventory();
  } catch (e) {
    setStatus(status, 'error', e.message);
  } finally {
    btn.disabled = false;
  }
}

// A text file with one host per line ("#" starts a comment)
async function invBulkUpload(event) {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  const lines = (await file.text()).split('\n').filter(l => l.trim() && !l.trim().startsWith('#'));
  document.getElementById('invTarget').value = lines.join(', ');
  invRunScan();
}

// ── CBOM Modal ───────────────────────────────────────────────────
async function openCBOMModal(id, target) {
  const modal = document.getElementById('cbomModal');
  const body  = document.getElementById('cbomModalBody');
  const title = document.getElementById('cbomModalTitle');
  title.textContent = `CBOM · ${target}`;
  body.innerHTML = '<p class="empty-text">Loading</p>';
  modal.classList.remove('hidden');
  _cbomCache = null; // clear previous
  try {
    const cbomRaw = await api('GET', `/cbom/${encodeURIComponent(id)}`);
    _cbomCache = cbomRaw; // store for export button
    body.innerHTML = renderCBOMDetail(cbomRaw, target);
  } catch (e) {
    body.innerHTML = `<p class="empty-text">Error: ${esc(e.message)}</p>`;
  }
}

// ── Comprehensive CBOM detail renderer — all Annexure A fields ────────────
function renderCBOMDetail(cbom, target) {
  const asset     = (cbom.assets || [])[0] || {};
  const net       = asset.network      || {};       // source_ip, dest_ip, sni live here
  const allProtos = asset.protocols    || [];
  const proto     = allProtos[0]       || {};
  const cert      = (asset.certificates || [])[0] || {};
  const algos     = proto.algorithms   || [];       // algorithms are on the protocol, not the asset
  const keys      = asset.keys         || [];
  // ScanRun has no .metadata object — fields are directly on root
  const pqc       = cbom.pqc_verdict   || {};

  const none = '<span class="muted">—</span>';
  // Key-value row
  const kv = (k, v) => {
    const val = (v !== undefined && v !== null && v !== '') ? esc(String(v)) : none;
    return `<span class="cbom-key">${esc(k)}</span><span class="cbom-val">${val}</span>`;
  };
  const chips = arr => (arr && arr.length)
    ? `<span class="chips">${arr.map(v => `<span class="chip">${esc(v)}</span>`).join('')}</span>` : none;
  const yesNo = (ok, yes, no) => ok ? `<span class="yes">Yes</span>, ${yes}` : `<span class="no">No</span>, ${no}`;
  const block = (title, rows) =>
    `<div class="cbom-block"><div class="cbom-block-title">${title}</div><div class="cbom-kv">${rows}</div></div>`;
  const empty = what => `<div class="empty-text">No ${what} records in this CBOM</div>`;

  // Days left on the certificate
  let daysLeft = '';
  if (cert.valid_to) {
    const d   = Math.round((new Date(cert.valid_to) - Date.now()) / 86400000);
    const cls = d <= 30 ? 'urgent' : d <= 90 ? 'warn' : '';
    daysLeft  = ` <span class="expiry-days ${cls}">(${d > 0 ? d + ' days left' : 'expired'})</span>`;
  }

  const protoHTML = allProtos.length ? allProtos.map((p, i) => block(
    `Protocol ${i + 1} · ${esc(p.version || p.name || 'TLS')}`,
    kv('Cipher suite', p.cipher_suite) + kv('Selected group', p.selected_group || p.kem_group) + kv('OID', p.oid) +
    `<span class="cbom-key">Supported groups</span><span class="cbom-val">${chips(p.supported_groups)}</span>`)).join('')
    : empty('protocol');

  const algoHTML = algos.length ? algos.map((a, i) => block(
    `Algorithm ${i + 1} · ${esc(a.name || '—')}`,
    kv('Primitive', a.primitive) + kv('Mode', a.mode) + kv('OID', a.oid))).join('')
    : empty('algorithm');

  const keyHTML = keys.length ? keys.map((k, i) => block(
    `Key ${i + 1} · ${esc(k.name || k.id || '—')}`,
    kv('Algorithm', k.algorithm) + kv('Size', k.size ? k.size + ' bits' : '') + kv('State', k.state) +
    kv('Key ID', k.id) + kv('Created', k.creation_date) + kv('Activated', k.activation_date))).join('')
    : empty('key');

  return `
  <div class="cbom-section">
    <div class="cbom-verdict"><i class="dot ${verdictKey(pqc.verdict)}"></i>${esc(pqc.label || pqc.verdict || '—')}</div>
    <div class="cbom-kv">
      <span class="cbom-key">PQ forward secrecy</span>
      <span class="cbom-val prose">${yesNo(pqc.pq_secrecy, 'protected against harvest-now-decrypt-later', 'open to harvest-now-decrypt-later')}</span>
      <span class="cbom-key">PQ authentication</span>
      <span class="cbom-val prose">${yesNo(pqc.pq_auth, 'post-quantum signature', 'classical ECDSA or RSA signature, forgeable by a quantum computer')}</span>
    </div>
  </div>

  <div class="cbom-section">
    <h4>Scan metadata</h4>
    <div class="cbom-kv">
      ${kv('Scan ID',    cbom.scan_id)}
      ${kv('Target',     cbom.target || target)}
      ${kv('Timestamp',  cbom.timestamp)}
      ${kv('Compliance', 'CERT-In SRS Annexure A')}
      ${kv('Raw verdict', pqc.verdict)}
    </div>
  </div>

  <div class="cbom-section">
    <h4>Network endpoint</h4>
    <div class="cbom-kv">
      ${kv('Host',           asset.host)}
      ${kv('Source IP',      net.source_ip)}
      ${kv('Destination IP', net.destination_ip)}
      ${kv('SNI',            net.sni)}
      ${kv('ALPN',           proto.alpn)}
    </div>
  </div>

  <div class="cbom-section"><h4>TLS protocol</h4>${protoHTML}</div>
  <div class="cbom-section"><h4>Cryptographic algorithms</h4>${algoHTML}</div>

  <div class="cbom-section">
    <h4>X.509 certificate</h4>
    <div class="cbom-kv">
      ${kv('Subject (CN)',         cert.subject)}
      ${kv('Issuer',               cert.issuer)}
      ${kv('Serial number',        cert.serial_number)}
      ${kv('Valid from',           cert.valid_from)}
      <span class="cbom-key">Valid to</span><span class="cbom-val">${esc(cert.valid_to || '—')}${daysLeft}</span>
      ${kv('Signature algorithm',  cert.signature_algorithm)}
      ${kv('Signature OID',        cert.signature_algorithm_ref)}
      ${kv('Public key algorithm', cert.public_key_algorithm)}
      ${kv('Public key size',      cert.public_key_size ? cert.public_key_size + ' bits' : '')}
      ${kv('CA certificate',       cert.is_ca ? 'Yes' : 'No')}
      ${kv('DNS names',            (cert.dns_names || []).slice(0, 5).join(', '))}
      ${kv('Key usage',            (cert.key_usage || []).join(', '))}
      ${kv('Extended key usage',   (cert.ext_key_usage || []).join(', '))}
      ${kv('Format',               cert.certificate_format)}
      ${kv('File extension',       cert.certificate_extension)}
    </div>
  </div>

  <div class="cbom-section"><h4>Cryptographic keys</h4>${keyHTML}</div>

  <div class="modal-actions">
    <button class="btn btn-secondary btn-sm" onclick="exportCBOMJSON()"><svg class="icon"><use href="#i-download"/></svg>Export JSON</button>
    <button class="btn btn-primary btn-sm" onclick="downloadCBOMPDF()"><svg class="icon"><use href="#i-file"/></svg>Download PDF</button>
  </div>`;
}

// ── CBOM cache (shared by JSON export + PDF download) ──────────────────────
let _cbomCache = null;

// ── Export CBOM as pretty-printed JSON ─────────────────────────────────────
function exportCBOMJSON() {
  if (!_cbomCache) return;
  const blob = new Blob([JSON.stringify(_cbomCache, null, 2)], { type: 'application/json' });
  const a    = document.createElement('a');
  a.href     = URL.createObjectURL(blob);
  a.download = `cbom_${(_cbomCache.scan_id || _cbomCache.bom_ref || 'export').replace(/[^a-z0-9._-]/gi, '_')}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

// ── Download individual asset CBOM as a branded multi-page PDF ─────────────
function downloadCBOMPDF() {
  if (!_cbomCache || !window.jspdf) { alert('PDF library not loaded yet — try again in a moment.'); return; }
  const { jsPDF } = window.jspdf;
  const doc  = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const W    = 210;
  let   y    = 0;

  const cbom  = _cbomCache;
  const asset = (cbom.assets || [])[0] || {};
  const net   = asset.network         || {}; // source_ip, dest_ip, sni
  const proto = (asset.protocols      || [])[0] || {};
  const cert  = (asset.certificates   || [])[0] || {};
  const algos = proto.algorithms      || []; // algorithms live on proto
  const keys  = asset.keys            || [];
  const pqc   = cbom.pqc_verdict      || {};

  // Header band
  doc.setFillColor(25, 25, 27);
  doc.rect(0, 0, W, 38, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(20); doc.setFont('helvetica', 'bold');
  doc.text('QuantumSentry', 14, 14);
  doc.setFontSize(10); doc.setFont('helvetica', 'normal');
  doc.text('Cryptographic Bill of Materials — CERT-In SRS Annexure A', 14, 22);
  doc.setFontSize(8.5);
  doc.text(`Asset: ${(asset.host||'') + (asset.port ? ':'+asset.port : '')}`, 14, 30);
  doc.text(`Generated: ${new Date().toLocaleString('en-IN')}`, W - 14, 30, { align: 'right' });
  doc.setTextColor(0, 0, 0);
  y = 48;

  // Section header helper
  const section = (title) => {
    if (y > 260) { doc.addPage(); y = 18; }
    doc.setFillColor(76, 195, 138);
    doc.rect(14, y - 2, W - 28, 0.5, 'F');
    doc.setFont('helvetica', 'bold'); doc.setFontSize(11.5);
    doc.setTextColor(60, 20, 0);
    doc.text(title, 14, y + 4); y += 11;
    doc.setTextColor(0, 0, 0);
  };

  // Row helper
  const row = (k, v) => {
    if (!v || v === '—') return;
    if (y > 272) { doc.addPage(); y = 18; }
    doc.setFont('helvetica', 'bold'); doc.setFontSize(9);
    doc.text(String(k) + ':', 16, y);
    doc.setFont('helvetica', 'normal');
    const lines = doc.splitTextToSize(String(v), W - 82);
    doc.text(lines, 72, y);
    y += Math.max(5.5, lines.length * 5.2);
  };

  // Verdict banner
  const vRGB = pqc.verdict === 'safe' ? [22,163,74] : pqc.verdict === 'hybrid' ? [217,119,6] : [220,38,38];
  doc.setFillColor(...vRGB);
  doc.roundedRect(14, y, W - 28, 14, 3, 3, 'F');
  doc.setTextColor(255,255,255); doc.setFont('helvetica','bold'); doc.setFontSize(11.5);
  doc.text(`PQC Verdict: ${pqc.label || pqc.verdict || '—'}`, W/2, y + 9, { align: 'center' });
  doc.setTextColor(0,0,0); y += 20;

  // 1. Scan Metadata
  section('1. Scan Metadata');
  row('Scan ID',    cbom.scan_id);
  row('Target',     cbom.target);
  row('Timestamp',  cbom.timestamp);
  row('Compliance', 'CERT-In SRS Annexure A');
  y += 3;

  // 2. Network Endpoint
  section('2. Network Endpoint');
  row('Host',           asset.host);
  row('Source IP',      net.source_ip);
  row('Destination IP', net.destination_ip);
  row('SNI',            net.sni);
  row('ALPN',           proto.alpn);
  y += 3;

  // 3. TLS Protocol
  section('3. TLS Protocol');
  row('Version',          proto.version);
  row('Cipher Suite',     proto.cipher_suite);
  row('Selected Group',   proto.selected_group);
  row('Supported Groups', (proto.supported_groups || []).join(', '));
  row('Protocol OID',     proto.oid);
  row('ALPN',             proto.alpn);
  y += 3;

  // 4. PQC Analysis
  section('4. PQC Analysis');
  row('Verdict',            pqc.label || pqc.verdict);
  row('PQ Forward Secrecy', pqc.pq_secrecy ? 'Yes — Protected against HNDL attacks' : 'No — Vulnerable to Harvest Now Decrypt Later');
  row('PQ Authentication',  pqc.pq_auth    ? 'Yes — Post-Quantum Auth' : 'No — Classical signature, quantum-forgeable by CRQC');
  y += 3;

  // 5. Certificate
  section('5. X.509 Certificate');
  row('Subject',             cert.subject);
  row('Issuer',              cert.issuer);
  row('Serial Number',       cert.serial_number);
  row('Valid From',          cert.valid_from);
  row('Valid To',            cert.valid_to);
  if (cert.valid_to) {
    const dl = Math.round((new Date(cert.valid_to) - Date.now()) / 86400000);
    row('Days Remaining', dl > 0 ? dl + ' days' : 'EXPIRED');
  }
  row('Signature Algorithm', cert.signature_algorithm);
  row('Sig Algorithm OID',   cert.signature_algorithm_ref);
  row('Public Key Algorithm',cert.public_key_algorithm);
  row('Public Key Size',     cert.public_key_size ? cert.public_key_size + ' bits' : '');
  row('Certificate Format',  cert.certificate_format);
  row('File Extension',      cert.certificate_extension);
  y += 3;

  // 6. Algorithms
  if (algos.length) {
    section('6. Cryptographic Algorithms');
    algos.forEach((a, i) => {
      if (y > 272) { doc.addPage(); y = 18; }
      doc.setFont('helvetica','bold'); doc.setFontSize(9);
      doc.text(`Algorithm ${i+1}: ${a.name||'—'}`, 16, y); y += 5;
      row('  Primitive', a.primitive);
      row('  Mode',      a.mode);
      row('  OID',       a.oid);
    });
    y += 3;
  }

  // 7. Keys
  if (keys.length) {
    section('7. Cryptographic Keys');
    keys.forEach((k, i) => {
      if (y > 272) { doc.addPage(); y = 18; }
      doc.setFont('helvetica','bold'); doc.setFontSize(9);
      doc.text(`Key ${i+1}: ${k.name||k.id||'—'}`, 16, y); y += 5;
      row('  Algorithm',  k.algorithm);
      row('  Size',       k.size ? k.size + ' bits' : '');
      row('  State',      k.state);
      row('  Key ID',     k.id);
      row('  Created',    k.creation_date);
      row('  Activated',  k.activation_date);
    });
    y += 3;
  }

  // 8. Recommendations
  section('8. Remediation Recommendations');
  const recs = pqc.verdict === 'safe'
    ? ['Asset is Post-Quantum Safe. Maintain ML-KEM configuration and revalidate periodically per NIST SP 800-208.']
    : pqc.verdict === 'hybrid'
    ? [
        '1. Hybrid KEM (X25519MLKEM768) provides HNDL protection today — maintain this configuration.',
        '2. Plan upgrade to pure ML-KEM-768 (FIPS 203) once CA support is available.',
        '3. Request ML-DSA (FIPS 204) signed certificate to achieve full PQ Authentication.',
        '4. Refer to NIST SP 800-208 for phased migration timeline guidance.',
      ]
    : [
        '1. CRITICAL: Enable TLS 1.3 immediately — disable TLS 1.2/1.1/1.0.',
        '2. Configure X25519MLKEM768 as preferred key exchange group (hybrid KEM).',
        '3. Upgrade to OpenSSL 3.5+ or BoringSSL to support ML-KEM key exchange.',
        '4. Replace classical ECDH — current sessions are retroactively decryptable by CRQC.',
        '5. Renew certificate with key size ≥ 3072-bit RSA or P-384 ECDSA minimum.',
        '6. Execute PQC Migration Plan per NIST SP 800-208 guidance immediately.',
      ];
  doc.setFont('helvetica','normal'); doc.setFontSize(9);
  recs.forEach(r => {
    if (y > 272) { doc.addPage(); y = 18; }
    const lines = doc.splitTextToSize(r, W - 32);
    doc.text(lines, 16, y);
    y += lines.length * 5.5 + 1;
  });

  // Footer on every page
  const pages = doc.getNumberOfPages();
  for (let p = 1; p <= pages; p++) {
    doc.setPage(p);
    doc.setFillColor(25, 25, 27);
    doc.rect(0, 282, W, 15, 'F');
    doc.setTextColor(255,255,255); doc.setFontSize(8); doc.setFont('helvetica','normal');
    doc.text(`QuantumSentry · CERT-In Annexure A CBOM · CONFIDENTIAL · Page ${p} of ${pages}`, W/2, 290, { align: 'center' });
  }

  doc.save(`CBOM_${(cbom.scan_id || cbom.bom_ref || 'report').replace(/[^a-z0-9._-]/gi,'_')}.pdf`);
}

function closeCBOMModal(e) {
  if (!e || e.target === document.getElementById('cbomModal'))
    document.getElementById('cbomModal').classList.add('hidden');
}

// ── Scan list for every role ──────────────────────────────────────
// Newest scan of every target the user can see, with certificate and
// discovery data (GET /assets). Demo guests see only their own scans.
async function fetchAssets() {
  const data = await api('GET', '/assets');
  return data.assets || [];
}

// ── Audit Log Modal (admin / auditor) ─────────────────────────────
// Shows the latest 200 entries from GET /audit and exports them as CSV.
let _auditEntries = [];

async function openAuditModal() {
  const body = document.getElementById('auditModalBody');
  const csvBtn = document.getElementById('auditCsvBtn');
  document.getElementById('auditModal').classList.remove('hidden');
  document.getElementById('auditCount').textContent = '';
  csvBtn.disabled = true;
  body.innerHTML = '<p class="empty-text">Loading</p>';
  try {
    const data = await api('GET', '/audit');
    _auditEntries = data.entries || [];
  } catch (e) {
    body.innerHTML = `<p class="empty-text">Error: ${esc(e.message)}</p>`;
    return;
  }
  document.getElementById('auditCount').textContent = `latest ${_auditEntries.length}`;
  if (!_auditEntries.length) {
    body.innerHTML = '<p class="empty-text">No audit entries yet</p>';
    return;
  }
  csvBtn.disabled = false;
  // Every value goes through esc(): targets come from user requests, so
  // they must never be inserted as HTML.
  const rows = _auditEntries.map(e => `
    <tr>
      <td class="mono nowrap">${esc(new Date(e.timestamp).toLocaleString('en-GB', { dateStyle: 'short', timeStyle: 'medium' }))}</td>
      <td>${esc(e.action)}</td>
      <td class="audit-target" title="${esc(e.target)}">${esc(e.target) || '—'}</td>
      <td><span class="badge ${e.status === 'OK' ? 'badge-safe' : 'badge-critical'}">${esc(e.status)}</span></td>
      <td>${esc(e.detail)}</td>
    </tr>`).join('');
  body.innerHTML = `
    <div class="table-scroll">
      <table class="data-table">
        <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
}

function closeAuditModal(e) {
  if (!e || e.target === document.getElementById('auditModal'))
    document.getElementById('auditModal').classList.add('hidden');
}

// csvField quotes a value for CSV. A leading = + - @ (or tab/CR) would make
// Excel treat the cell as a formula, so such values get a leading apostrophe.
function csvField(v) {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

function downloadAuditCSV() {
  if (!_auditEntries.length) return;
  const header = ['ID', 'Timestamp', 'Action', 'Target', 'Status', 'Detail'];
  const lines = [header.map(csvField).join(',')].concat(
    _auditEntries.map(e => [e.id, e.timestamp, e.action, e.target, e.status, e.detail].map(csvField).join(',')));
  const blob = new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `quantumsentry-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
}

// ── PAGE: ASSET DISCOVERY ─────────────────────────────────────────
// Every row comes from GET /assets: the certificate the server presented and
// the DNS / HTTP facts collected right after the scan.
const list = arr => (arr && arr.length) ? arr.map(esc).join('<br>') : '<span class="muted">none</span>';
const fmtDate = iso => { const t = Date.parse(iso); return Number.isNaN(t) ? '—' : new Date(t).toISOString().slice(0, 10); };
const dnPart = (dn, key) => ((dn || '').match(new RegExp('(?:^|,)\\s*' + key + '=([^,]+)')) || [])[1] || '';

async function loadDiscovery() {
  const assets = await fetchAssets().catch(() => []);
  const empty = cols => `<tr><td colspan="${cols}" class="table-empty">No assets yet. Scan a site on the Home page.</td></tr>`;
  const set = (id, rows, cols) => {
    document.getElementById(`disc-${id}-body`).innerHTML = rows.length ? rows.join('') : empty(cols);
    document.getElementById(`disc-count-${id}`).textContent = rows.length;
  };

  set('domains', assets.map(a => {
    const d = a.discovery || {};
    const names = (a.cert && a.cert.dns_names) || [];
    const shown = names.slice(0, 6);
    return `<tr><td class="mono"><strong>${esc(shortHost(a.target))}</strong></td>
      <td class="mono">${esc(d.zone || '—')}</td>
      <td class="mono">${list(shown)}${names.length > shown.length ? `<br><span class="muted">and ${names.length - shown.length} more</span>` : ''}</td>
      <td class="mono">${list(d.nameservers)}</td>
      <td class="mono">${list(d.mail_servers)}</td></tr>`;
  }), 5);

  set('ssl', assets.filter(a => a.cert).map(a => {
    const c = a.cert;
    const days = daysUntil(c.valid_to);
    const cls = days == null ? '' : days <= 30 ? 'risk-high' : days <= 90 ? 'risk-medium' : '';
    return `<tr><td class="mono"><strong>${esc(shortHost(a.target))}</strong></td>
      <td class="mono">${esc(dnPart(c.subject, 'CN') || c.subject)}</td>
      <td>${esc(dnPart(c.issuer, 'O') || dnPart(c.issuer, 'CN') || c.issuer)}<br><span class="muted mono">${esc(dnPart(c.issuer, 'CN'))}</span></td>
      <td class="mono">${fmtDate(c.valid_from)}</td>
      <td class="mono ${cls}">${fmtDate(c.valid_to)}${days == null ? '' : `<br><span class="muted">${days < 0 ? 'expired' : `in ${days} days`}</span>`}</td>
      <td class="mono">${esc(c.public_key_algorithm)} ${c.public_key_size || ''}</td>
      <td class="mono">${esc(c.signature_algorithm)}</td></tr>`;
  }), 7);

  set('ip', assets.map(a => {
    const d = a.discovery || {};
    return `<tr><td class="mono"><strong>${esc(shortHost(a.target))}</strong></td>
      <td class="mono">${esc(a.ip || '—')}</td>
      <td class="mono">${list(d.ipv4)}</td>
      <td class="mono">${list(d.ipv6)}</td></tr>`;
  }), 4);

  set('software', assets.map(a => {
    const d = a.discovery || {};
    return `<tr><td class="mono"><strong>${esc(shortHost(a.target))}</strong></td>
      <td class="mono">${esc(d.server || '—')}</td>
      <td class="mono">${esc(d.powered_by || '—')}</td>
      <td class="mono">${esc(a.alpn || '—')}</td>
      <td class="mono">${esc(a.tls_version || '—')}</td></tr>`;
  }), 5);

  discFilterRows();
  if (document.getElementById('disc-network').classList.contains('active')) initNetworkMap(assets);
}

function discTab(tab) {
  document.querySelectorAll('.disc-tabs .tab-btn').forEach(b => b.classList.toggle('active', b.id === 'disc-tab-' + tab));
  document.querySelectorAll('.disc-panel').forEach(p => p.classList.toggle('active', p.id === 'disc-' + tab));
  if (tab === 'network') fetchAssets().then(initNetworkMap).catch(() => {});
}

function discFilterRows() {
  const q = document.getElementById('discSearch').value.toLowerCase();
  document.querySelectorAll('.disc-panel tbody tr').forEach(tr => {
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  });
}

// Force-directed map: zone -> host -> IPs, plus each zone's nameservers.
// Hosts are coloured by tier; everything else is neutral.
function initNetworkMap(assets) {
  const svgEl = document.getElementById('networkSVG');
  const tooltip = document.getElementById('networkTooltip');
  if (!svgEl || !window.d3) return;
  const svg = d3.select(svgEl);
  svg.selectAll('*').remove();
  const width = svgEl.clientWidth || 900, height = svgEl.clientHeight || 520;

  const nodes = [], links = [], ids = new Set();
  const add = (id, label, kind, color, info) => { if (!ids.has(id)) { ids.add(id); nodes.push({ id, label, kind, color, info }); } };
  for (const a of assets) {
    const host = shortHost(a.target), d = a.discovery || {};
    add('h:' + host, host, 'host', TIER[tierKey(a.tier)], `${host}: ${a.tier}, ${a.kem_group || 'no group'}, score ${a.score}`);
    if (d.zone) {
      // A host that is its own zone (google.com) is one node, not two.
      const zid = d.zone === host ? 'h:' + host : 'z:' + d.zone;
      if (zid !== 'h:' + host) {
        add(zid, d.zone, 'zone', TIER.neutral, `Zone ${d.zone}`);
        links.push({ source: zid, target: 'h:' + host });
      }
      for (const ns of d.nameservers || []) {
        add('n:' + ns, ns, 'ns', TIER.neutral, `${ns}: nameserver for ${d.zone}`);
        links.push({ source: zid, target: 'n:' + ns });
      }
    }
    for (const ip of [...(d.ipv4 || []), ...(d.ipv6 || [])].slice(0, 2)) {
      add('i:' + ip, ip, 'ip', TIER.neutral, `${ip} (DNS record for ${host})`);
      links.push({ source: 'h:' + host, target: 'i:' + ip });
    }
  }
  if (!nodes.length) {
    svg.append('text').attr('x', width / 2).attr('y', height / 2).attr('text-anchor', 'middle')
      .attr('fill', NEUTRAL_BAR).text('No assets yet. Scan a site on the Home page.');
    return;
  }

  // Repulsion shrinks as the graph grows, and x/y pull keeps it inside the box.
  const sim = d3.forceSimulation(nodes)
    .force('link', d3.forceLink(links).id(n => n.id).distance(l => l.target.kind === 'host' ? 60 : 28).strength(0.9))
    .force('charge', d3.forceManyBody().strength(-Math.max(60, 6000 / nodes.length)))
    .force('x', d3.forceX(width / 2).strength(0.04))
    .force('y', d3.forceY(height / 2).strength(0.07))
    .force('collide', d3.forceCollide(n => n.kind === 'host' ? 40 : 8));
  const link = svg.append('g').selectAll('line').data(links).join('line')
    .attr('stroke', 'rgba(237,237,237,0.14)').attr('stroke-width', 1);
  const node = svg.append('g').selectAll('g').data(nodes).join('g');
  node.append('circle')
    .attr('r', n => n.kind === 'host' ? 8 : n.kind === 'zone' ? 6 : 4)
    .attr('fill', n => n.color);
  // Only hosts and zones are labelled; nameservers and IPs name themselves on hover.
  node.filter(n => n.kind === 'host' || n.kind === 'zone').append('text')
    .attr('x', 12).attr('y', 4).attr('fill', '#a1a1a6').attr('font-size', 11)
    .attr('font-family', "'Geist Mono', ui-monospace, monospace").text(n => n.label);
  node.on('mousemove', (e, n) => {
    tooltip.textContent = n.info;
    tooltip.style.left = (e.offsetX + 14) + 'px';
    tooltip.style.top = (e.offsetY + 14) + 'px';
    tooltip.classList.remove('hidden');
  }).on('mouseleave', () => tooltip.classList.add('hidden'));
  node.call(d3.drag()
    .on('start', (e, n) => { if (!e.active) sim.alphaTarget(0.3).restart(); n.fx = n.x; n.fy = n.y; })
    .on('drag', (e, n) => { n.fx = e.x; n.fy = e.y; })
    .on('end', (e, n) => { if (!e.active) sim.alphaTarget(0); n.fx = null; n.fy = null; }));
  sim.on('tick', () => {
    for (const n of nodes) {
      n.x = Math.max(12, Math.min(width - 130, n.x)); n.y = Math.max(12, Math.min(height - 12, n.y));
      if (n.x > width - 400 && n.y < 260) n.x = width - 400; // keep clear of the legend (top right)
    }
    link.attr('x1', l => l.source.x).attr('y1', l => l.source.y).attr('x2', l => l.target.x).attr('y2', l => l.target.y);
    node.attr('transform', n => `translate(${n.x},${n.y})`);
  });
}

// ── PAGE: CBOM ───────────────────────────────────────────────────
async function loadCBOM() {
  let cbomSum = {};
  try { cbomSum = await api('GET', '/cbom/summary'); } catch {}

  document.getElementById('cbomSurveyed').textContent = cbomSum.total_surveyed || 0;
  document.getElementById('cbomCerts').textContent    = cbomSum.active_certs    || 0;
  document.getElementById('cbomWeak').textContent     = cbomSum.weak_crypto     || 0;
  document.getElementById('cbomKEMs').textContent     = Object.keys(cbomSum.kem_groups || {}).length;

  // Key lengths, grouped by algorithm ("ECDSA 256", "RSA 2048", ...)
  const kl     = cbomSum.key_lengths || {};
  const klKeys = Object.keys(kl).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  makeChart('cbomKeyChart', 'bar',
    { labels: klKeys.length ? klKeys : ['No data'], datasets: [barSet(klKeys.map(k => kl[k]), NEUTRAL_BAR)] },
    barOpts(false));

  // Cipher list
  renderBarList('cbomCipherList', cbomSum.cipher_usage || {});

  // Top certificate authorities
  const caDat  = cbomSum.top_cas || {};
  const caKeys = Object.keys(caDat).sort((a, b) => caDat[b] - caDat[a]).slice(0, 6);
  makeChart('cbomCAChart', 'bar',
    { labels: caKeys.length ? caKeys.map(k => k.length > 28 ? k.slice(0, 27) + '…' : k) : ['No data'],
      datasets: [barSet(caKeys.map(k => caDat[k]), NEUTRAL_BAR)] },
    barOpts(true));

  // TLS versions, TLS 1.3 in the accent
  const tlsDat  = cbomSum.tls_versions || {};
  const tlsKeys = Object.keys(tlsDat).sort().reverse();
  makeChart('cbomTLSChart', 'bar',
    { labels: tlsKeys.length ? tlsKeys : ['No data'],
      datasets: [barSet(tlsKeys.map(k => tlsDat[k]), tlsKeys.map(k => /1\.3/.test(k) ? TIER.elite : NEUTRAL_BAR))] },
    barOpts(true));

  // Key-exchange groups, post-quantum (ML-KEM / Kyber) ones in the accent
  renderBarList('cbomKEMList', cbomSum.kem_groups || {}, /mlkem|kyber/i);
}

// renderBarList draws a ranked { label: count } map as rows of name + count +
// thin bar. Labels matching the optional `accent` regex get the accent fill.
function renderBarList(containerId, obj, accent) {
  const el = document.getElementById(containerId);
  if (!el) return;

  const keys = Object.keys(obj).sort((a, b) => obj[b] - obj[a]);
  if (!keys.length) {
    el.innerHTML = '<div class="empty-text">No data yet</div>';
    return;
  }
  const max = obj[keys[0]] || 1;
  el.innerHTML = keys.map(k => `
    <div class="bar-item">
      <div class="bar-label"><span>${esc(k)}</span><span>${obj[k]}</span></div>
      <div class="bar-bg"><div class="bar-fill${accent && accent.test(k) ? ' accent' : ''}" style="width:${Math.round(obj[k] / max * 100)}%"></div></div>
    </div>`).join('');
}

// ── PAGE: POSTURE OF PQC ─────────────────────────────────────────
async function loadPosture() {
  let posture = {};
  try { posture = await api('GET', '/posture'); } catch {}

  const total = posture.total || 1;
  const elite    = posture.elite    || 0;
  const standard = posture.standard || 0;
  const legacy   = posture.legacy   || 0;
  const critical = posture.critical || 0;

  const pct = n => total ? Math.round(n/total*100) : 0;
  document.getElementById('posHeaderElite').textContent    = `${pct(elite)}%`;
  document.getElementById('posHeaderStandard').textContent = `${pct(standard)}%`;
  document.getElementById('posHeaderLegacy').textContent   = `${pct(legacy)}%`;
  document.getElementById('posHeaderCritical').textContent = critical;

  makeChart('posGradeChart', 'bar',
    { labels: ['Elite-PQC', 'Standard', 'Legacy', 'Critical'],
      datasets: [barSet([elite, standard, legacy, critical], [TIER.elite, TIER.standard, TIER.legacy, TIER.critical])] },
    barOpts(false));

  renderShare(document.getElementById('posStatusShare'), [
    { key: 'elite',    label: 'Elite-PQC', n: elite },
    { key: 'standard', label: 'Standard',  n: standard },
    { key: 'legacy',   label: 'Legacy',    n: legacy },
    { key: 'critical', label: 'Critical',  n: critical },
  ]);

  // Risk overview: one cell per asset (up to 25), coloured by verdict
  const cells = (posture.assets || []).slice(0, 25);
  document.getElementById('riskMatrix').innerHTML = Array.from({ length: 25 }, (_, i) => {
    const a = cells[i];
    return a ? `<div class="risk-cell ${verdictKey(a.verdict)}" title="${esc(a.target)}"></div>` : '<div class="risk-cell"></div>';
  }).join('');

  // Assets table
  const assets = posture.assets || [];
  const tbody  = document.getElementById('postureTableBody');
  if (!assets.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="table-empty">No assets scanned yet.</td></tr>';
    return;
  }
  tbody.innerHTML = assets.map(a => {
    const tk  = tierKey(a.tier);
    const pqc = a.verdict !== 'vuln' ? '<span class="yes">Yes</span>' : '<span class="no">No</span>';
    return `<tr>
      <td><strong>${esc(a.target)}</strong></td>
      <td class="mono">${esc(a.tls_version || '—')}</td>
      <td class="mono">${esc(a.kem_group || '—')}</td>
      <td><span class="badge ${verdictBadge(a.verdict)}">${esc(a.verdict_label || a.verdict)}</span></td>
      <td><span class="badge badge-${tk}">${esc(a.tier)}</span></td>
      <td>
        <div class="score-bar-wrap">
          <div class="score-bar-bg"><div class="score-bar ${tk}" style="width:${a.score/10}%"></div></div>
          <span class="score-num">${a.score}</span>
        </div>
      </td>
      <td>${pqc}</td>
    </tr>`;
  }).join('');
}

// ── PAGE: CYBER RATING ────────────────────────────────────────────
async function loadRating() {
  let rating = {};
  try { rating = await api('GET', '/cyber-rating'); } catch {}

  const score = rating.enterprise_score || 0;
  const tier  = rating.tier || 'Legacy';

  document.getElementById('ratingScore').textContent = score;
  document.getElementById('ratingTierBadge').innerHTML = `<i class="dot ${tierKey(tier)}"></i>${esc(tier)}`;
  renderScoreScale(document.getElementById('ratingScoreScale'), score);

  // Per-asset table
  const assets = rating.assets || [];
  const tbody  = document.getElementById('ratingTableBody');
  if (!assets.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="table-empty">No assets rated yet.</td></tr>';
    return;
  }
  tbody.innerHTML = assets.map((a, i) => {
    const tk = tierKey(a.tier);
    return `<tr>
      <td class="mono muted">${i+1}</td>
      <td><strong>${esc(a.target)}</strong></td>
      <td>
        <div class="score-bar-wrap">
          <div class="score-bar-bg"><div class="score-bar ${tk}" style="width:${a.score/10}%"></div></div>
          <span class="score-num">${a.score}</span>
        </div>
      </td>
      <td><span class="badge badge-${tk}">${esc(a.tier)}</span></td>
    </tr>`;
  }).join('');
}

// ── PAGE: REPORTING ──────────────────────────────────────────────
function loadReporting() {}

// Save a Blob as a download
function saveFile(name, type, text) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}

const stamp = () => new Date().toISOString().slice(0, 10);

// Every asset's full CBOM (GET /cbom/:id), bundled into one JSON document
async function downloadAllCBOMs() {
  const status = document.getElementById('cbomReportStatus');
  try {
    const assets = await fetchAssets();
    if (!assets.length) { setStatus(status, 'error', 'No assets yet. Scan a site first'); return; }
    setStatus(status, 'loading', `Collecting ${assets.length} CBOMs`);
    const cboms = await Promise.all(assets.map(a => api('GET', `/cbom/${encodeURIComponent(a.id)}`)));
    saveFile(`quantumsentry_cbom_${stamp()}.json`, 'application/json',
      JSON.stringify({ generated: new Date().toISOString(), assets: cboms }, null, 2));
    setStatus(status, 'ok', `${cboms.length} CBOMs downloaded`);
  } catch (e) {
    setStatus(status, 'error', e.message);
  }
}

// One CSV row per asset, from GET /assets
async function downloadInventoryCSV() {
  const status = document.getElementById('csvReportStatus');
  try {
    const assets = await fetchAssets();
    if (!assets.length) { setStatus(status, 'error', 'No assets yet. Scan a site first'); return; }
    const head = ['host', 'ip', 'tls_version', 'key_exchange', 'cipher_suite', 'tier', 'score',
      'cert_issuer', 'cert_expires', 'server_header', 'scanned_at'];
    const rows = assets.map(a => [
      a.target, a.ip, a.tls_version, a.kem_group, a.cipher_suite, a.tier, a.score,
      a.cert ? a.cert.issuer : '', a.cert ? a.cert.valid_to : '',
      a.discovery ? a.discovery.server : '', a.timestamp,
    ].map(csvField).join(','));
    saveFile(`quantumsentry_inventory_${stamp()}.csv`, 'text/csv', [head.join(','), ...rows].join('\n') + '\n');
    setStatus(status, 'ok', `${assets.length} assets downloaded`);
  } catch (e) {
    setStatus(status, 'error', e.message);
  }
}

async function generateExecReport() {
  const status = document.getElementById('execReportStatus');
  setStatus(status, 'loading', 'Generating the executive summary PDF');
  try {
    // Gather data
    const [stats, posture, rating] = await Promise.all([
      api('GET', '/stats').catch(() => ({})),
      api('GET', '/posture').catch(() => ({})),
      api('GET', '/cyber-rating').catch(() => ({})),
    ]);
    generateExecPDF(stats, posture, rating);
    setStatus(status, 'ok', 'PDF downloaded');
  } catch (e) {
    setStatus(status, 'error', e.message);
  }
}

function generateExecPDF(stats, posture, rating) {
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const W = 210; let y = 20;

  // ── Page 1: Text summary ─────────────────────────────────────────
  // Header band
  doc.setFillColor(25, 25, 27);
  doc.rect(0, 0, W, 35, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFontSize(22); doc.setFont('helvetica', 'bold');
  doc.text('QuantumSentry', 14, 16);
  doc.setFontSize(11); doc.setFont('helvetica', 'normal');
  doc.text('PQC readiness — executive summary', 14, 24);
  doc.setFontSize(9);
  doc.text(`Generated: ${new Date().toLocaleString('en-IN')}`, 14, 31);
  doc.text('PSB Cybersecurity Hackathon 2026', W - 14, 31, { align: 'right' });

  doc.setTextColor(0, 0, 0); y = 48;

  // ── KPI section ──────────────────────────────────────────────────
  const sectionHeader = (title) => {
    doc.setFillColor(76, 195, 138);
    doc.rect(14, y - 2, W - 28, 0.5, 'F');
    doc.setFont('helvetica', 'bold'); doc.setFontSize(13);
    doc.text(title, 14, y + 4); y += 12;
  };

  sectionHeader('Enterprise KPIs');
  doc.setFont('helvetica', 'normal'); doc.setFontSize(10);
  const total = posture.total || 1;
  const pct   = n => total ? Math.round((n || 0) / total * 100) : 0;
  [
    ['Total Assets Scanned',   stats.total_scans   || 0],
    ['Post-Quantum Safe',      stats.safe_count    || 0],
    ['Hybrid PQ',              stats.hybrid_count  || 0],
    ['Quantum Vulnerable',     stats.vuln_count    || 0],
    ['TLS 1.3 Adoption',       stats.tls13_count   || 0],
    ['Enterprise Cyber Score', (rating.enterprise_score || 0) + ' / 1000'],
    ['Cyber Rating Tier',      rating.tier || '—'],
  ].forEach(([k, v]) => {
    doc.setFont('helvetica', 'bold'); doc.text(k + ':', 14, y);
    doc.setFont('helvetica', 'normal'); doc.text(String(v), 90, y);
    y += 6;
  }); y += 4;

  // ── Posture table ────────────────────────────────────────────────
  sectionHeader('Posture of PQC');
  doc.setFont('helvetica', 'normal'); doc.setFontSize(10);
  [
    ['Elite-PQC Ready',  pct(posture.elite)    + '%  (' + (posture.elite    || 0) + ' assets)', '#4cc38a'],
    ['Standard',         pct(posture.standard) + '%  (' + (posture.standard || 0) + ' assets)', '#8e9cb4'],
    ['Legacy',           pct(posture.legacy)   + '%  (' + (posture.legacy   || 0) + ' assets)', '#e0a350'],
    ['Critical',         (posture.critical || 0) + ' assets requiring immediate action',         '#e5484d'],
  ].forEach(([k, v, col]) => {
    const [r, g, b] = col.match(/\w\w/g).map(h => parseInt(h, 16));
    doc.setFillColor(r, g, b); doc.rect(12, y - 3.5, 2, 4, 'F');
    doc.setFont('helvetica', 'bold'); doc.text(k + ':', 17, y);
    doc.setFont('helvetica', 'normal'); doc.text(v, 70, y);
    y += 7;
  }); y += 4;

  // ── Recommendations ──────────────────────────────────────────────
  sectionHeader('Priority Recommendations');
  doc.setFont('helvetica', 'normal'); doc.setFontSize(10);
  [
    '1. Upgrade all endpoints to TLS 1.3 with PQC key exchange immediately.',
    '2. Implement X25519MLKEM768 (NIST ML-KEM) for key establishment.',
    '3. Replace weak ciphers (CBC, DES, RC4) with AES-256-GCM / ChaCha20-Poly1305.',
    '4. Renew certificates with keys ≥ 3072-bit RSA or P-384 ECDSA.',
    '5. Develop and execute a PQC Migration Plan per NIST SP 800-208 guidance.',
  ].forEach(r => { doc.text(r, 14, y, { maxWidth: W - 28 }); y += 8; }); y += 4;

  // ── CBOM Snapshot ────────────────────────────────────────────────
  if (y < 240) {
    sectionHeader('CBOM Snapshot');
    doc.setFont('helvetica', 'normal'); doc.setFontSize(9);
    const cbomEl = document.getElementById('cbomSurveyed');
    const weakEl = document.getElementById('cbomWeak');
    const certsEl = document.getElementById('cbomCerts');
    doc.text(`Sites Surveyed: ${cbomEl?.textContent || '—'}`, 14, y); y += 6;
    doc.text(`Active Certificates: ${certsEl?.textContent || '—'}`, 14, y); y += 6;
    doc.text(`Weak Cryptography Instances: ${weakEl?.textContent || '—'}`, 14, y); y += 6;
  }

  // ── Page 1 footer ────────────────────────────────────────────────
  doc.setFillColor(25, 25, 27);
  doc.rect(0, 282, W, 15, 'F');
  doc.setTextColor(255, 255, 255); doc.setFontSize(8);
  doc.text('QuantumSentry · Confidential · Page 1', W / 2, 290, { align: 'center' });

  // ── Page 2: Charts ───────────────────────────────────────────────
  doc.addPage();
  doc.setFillColor(25, 25, 27);
  doc.rect(0, 0, W, 20, 'F');
  doc.setTextColor(255, 255, 255); doc.setFontSize(16); doc.setFont('helvetica', 'bold');
  doc.text('Visual Analytics — Charts & Graphs', 14, 13);
  doc.setTextColor(0, 0, 0); y = 28;

  // Helper: capture a canvas and add to PDF
  const addChart = (canvasId, title, imgY, imgH) => {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    try {
      const imgData = canvas.toDataURL('image/png');
      doc.setFont('helvetica', 'bold'); doc.setFontSize(11);
      doc.setFillColor(76, 195, 138); doc.rect(14, imgY - 2, W - 28, 0.4, 'F');
      doc.text(title, 14, imgY + 4);
      doc.addImage(imgData, 'PNG', 14, imgY + 8, 85, imgH);
    } catch (_) {}
  };

  // Only charts already drawn (pages the user has opened) have content
  addChart('posGradeChart', 'Posture of PQC — assets by tier',      28, 52);
  addChart('cbomKeyChart',  'CBOM — key lengths',                   90, 52);
  addChart('cbomCAChart',   'CBOM — top certificate authorities',  152, 52);
  addChart('cbomTLSChart',  'CBOM — TLS versions',                 214, 52);

  // ── Page 2 footer ────────────────────────────────────────────────
  doc.setFillColor(25, 25, 27);
  doc.rect(0, 282, W, 15, 'F');
  doc.setTextColor(255, 255, 255); doc.setFontSize(8);
  doc.text('QuantumSentry · Confidential · Page 2', W / 2, 290, { align: 'center' });

  doc.save('QuantumSentry_Executive_Report.pdf');
}

// ── Utilities ─────────────────────────────────────────────────────
function esc(s) {
  if (s == null) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function relativeTime(ts) {
  if (!ts) return '—';
  const diff = Math.floor((Date.now() - new Date(ts)) / 1000);
  if (diff < 60)   return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff/60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff/3600)}h ago`;
  return `${Math.floor(diff/86400)}d ago`;
}

function setStatus(el, type, msg) {
  el.className = 'scan-status ' + type;  // loading | ok | error, styled in style.css
  el.textContent = msg;
}

// ── Boot on load ──────────────────────────────────────────────────
// A saved token (from this page or the story page) reopens that session.
// Without one, start a guest session straight away, unless the visitor came
// to sign in (/app#signin) or guests are off on this server.
(async function init() {
  if (TOKEN) {
    await bootApp();
    if (CURRENT_USER) {
      if (location.hash === '#signin' && isGuest()) showLogin();
      return;
    }
  }
  if (location.hash !== '#signin') await startGuest();
})();
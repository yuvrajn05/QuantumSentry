// QuantumSentry story page: the live scan in the hero.
//
// A visitor gets a throwaway viewer account from POST /auth/demo on their
// first scan. The token is stored as "qs_token", the same key the dashboard
// (/app) reads, so the dashboard then opens on this visitor's own scans.

const form = document.getElementById('scanForm');
const hostInput = document.getElementById('scanHost');
const btn = document.getElementById('scanBtn');
const statusEl = document.getElementById('scanStatus');
const resultEl = document.getElementById('scanResult');

// Turn "https://Example.com/path", "example.com" or "example.com:443" into
// "example.com:443". Returns "" for input that is not a host name or IP.
function toTarget(raw) {
  let s = raw.trim().toLowerCase();
  s = s.replace(/^[a-z]+:\/\//, '').split(/[/?#]/)[0];
  if (!s) return '';
  if (!/^[a-z0-9.\-:\[\]]+$/.test(s)) return '';
  const hasPort = /:\d+$/.test(s) && !s.startsWith('[');
  return hasPort ? s : `${s}:443`;
}

async function getToken(fresh) {
  let token = localStorage.getItem('qs_token');
  if (token && !fresh) return token;
  const res = await fetch('/auth/demo', { method: 'POST' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'The demo is not accepting new visitors right now');
  localStorage.setItem('qs_token', data.token);
  return data.token;
}

// GET with the visitor's token; on 401 (expired or missing) start a new session once.
async function apiGet(path) {
  for (const fresh of [false, true]) {
    const token = await getToken(fresh);
    const res = await fetch(path, { headers: { Authorization: 'Bearer ' + token } });
    if (res.status === 401 && !fresh) continue;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }
}

const TIER_KEY = { 'Elite-PQC': 'elite', Standard: 'standard', Legacy: 'legacy', Critical: 'critical' };
const WHY = {
  'Elite-PQC': 'ML-KEM alone protects this key exchange. Traffic recorded today stays private after quantum computers arrive.',
  Standard: 'A hybrid key exchange: an attacker must break both X25519 and ML-KEM, so recorded traffic stays private as long as ML-KEM holds.',
  Legacy: 'A classical key exchange only. Traffic recorded today could be decrypted by a future quantum computer.',
  Critical: 'An old TLS version with a classical key exchange. Upgrade to TLS 1.3 first, then add ML-KEM.',
};

// "CN=R11,O=Let's Encrypt,C=US" -> "Let's Encrypt"
function issuerName(dn) {
  if (!dn) return '';
  const part = key => (dn.match(new RegExp('(?:^|,)\\s*' + key + '=([^,]+)')) || [])[1];
  return part('O') || part('CN') || dn;
}

function daysUntil(iso) {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.round((t - Date.now()) / 86400000);
}

function setStatus(msg, state) {
  statusEl.textContent = msg;
  if (state) statusEl.dataset.state = state; else delete statusEl.dataset.state;
}

// Build the result card with textContent only: every value comes from a
// remote server's certificate and must never be parsed as HTML.
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}

function renderResult(a) {
  resultEl.replaceChildren();

  const head = el('div', 'result-head');
  const left = el('div');
  left.append(el('div', 'result-host', a.target.replace(/:443$/, '')));
  const tier = el('div', 'result-tier tier-' + (TIER_KEY[a.tier] || 'standard'), `${a.tier}: ${a.verdict_label}`);
  left.append(tier);
  const score = el('div', 'result-score', String(a.score));
  score.append(el('small', null, ' / 1000'));
  head.append(left, score);

  const grid = el('dl', 'result-grid');
  const days = a.cert ? daysUntil(a.cert.valid_to) : null;
  const rows = [
    ['TLS version', a.tls_version || 'not reported'],
    ['Key exchange', a.kem_group || 'not reported'],
    ['Cipher suite', a.cipher_suite || 'not reported'],
    ['Server IP', a.ip || 'not reported'],
    ['Certificate issuer', a.cert ? issuerName(a.cert.issuer) : 'not reported'],
    ['Certificate expires', days == null ? 'not reported' : days < 0 ? `${-days} days ago` : `in ${days} days`],
  ];
  for (const [k, v] of rows) {
    const wrap = el('div');
    wrap.append(el('dt', null, k), el('dd', null, v));
    grid.append(wrap);
  }

  const next = el('p', 'result-next');
  const link = el('a', null, 'See this scan in the dashboard');
  link.href = '/app';
  next.append(link);

  resultEl.append(head, grid, el('p', 'result-why', WHY[a.tier] || ''), next);
  resultEl.hidden = false;
}

form.addEventListener('submit', async e => {
  e.preventDefault();
  const target = toTarget(hostInput.value);
  if (!target) {
    hostInput.setAttribute('aria-invalid', 'true');
    setStatus('Enter a host name such as example.com', 'error');
    hostInput.focus();
    return;
  }
  hostInput.removeAttribute('aria-invalid');
  btn.disabled = true;
  btn.textContent = 'Scanning';
  setStatus(`Running a TLS handshake with ${target.replace(/:443$/, '')}. This can take up to 20 seconds.`);
  try {
    await apiGet('/scan?target=' + encodeURIComponent(target));
    const { assets } = await apiGet('/assets');
    const a = (assets || []).find(x => x.target === target);
    if (!a) throw new Error('The scan finished but no result was stored');
    renderResult(a);
    setStatus(`Scanned ${a.target.replace(/:443$/, '')} just now.`);
  } catch (err) {
    setStatus(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Scan';
  }
});

hostInput.addEventListener('input', () => hostInput.removeAttribute('aria-invalid'));

// Examples fill the box; the visitor still presses Scan.
document.querySelectorAll('.chip').forEach(chip => {
  chip.addEventListener('click', () => {
    hostInput.value = chip.dataset.host;
    hostInput.focus();
  });
});

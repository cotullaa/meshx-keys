// MeshX Keys Dashboard Frontend

const $ = (id) => document.getElementById(id);

const state = {
  apis: [],
  keys: [],
  logs: [],
  plans: [],
  stats: {},
  lang: 'curl',
  lastCreatedKey: ''
};

function toast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove('show'), 2500);
}

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function switchView(view) {
  document.querySelectorAll('.nav-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.view === view);
    if (b.dataset.view === view) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('hidden', v.id !== `view-${view}`));
}

async function refresh() {
  const d = await api('/api/state');
  Object.assign(state, d);
  $('verifyUrlLabel').textContent = `${location.origin}/v1/keys/verify`;
  renderOverview();
  renderKeys();
  renderApis();
  renderSnippet();
  renderPlans();
}

function renderOverview() {
  const s = state.stats;
  $('kActiveKeys').textContent = `${s.activeKeys}/${s.totalKeys}`;
  $('kVerifies').textContent = s.totalVerifications;
  $('kBlocked').textContent = s.blockedCount;
  $('kLatency').textContent = `${s.avgLatencyMs} ms`;
  $('kRevenue').textContent = `₹${Number(s.revenueInr || 0).toLocaleString()}`;

  const recent = [...state.logs].sort((a, b) => new Date(a.ts) - new Date(b.ts)).slice(-32);
  const chart = $('decisionChart');
  chart.innerHTML = recent.length ? recent.map((entry) =>
    `<span class="decision-bar ${entry.valid ? 'allow' : 'deny'}" title="${entry.valid ? 'Allowed' : 'Denied'}"></span>`
  ).join('') : '<span class="chart-empty">Run a verification in Playground to see activity here.</span>';
  chart.setAttribute('aria-label', recent.length
    ? `Last ${recent.length} decisions, ${recent.filter((entry) => entry.valid).length} allowed`
    : 'No verification decisions yet');

  $('logsTableBody').innerHTML = state.logs.length
    ? state.logs.map((l) => `
        <tr>
          <td class="mono">${new Date(l.ts).toLocaleTimeString()}</td>
          <td>${esc(l.keyName)}</td>
          <td><span class="pill ${l.valid ? 'green' : 'red'}">${l.valid ? 'ALLOW' : 'DENY'}</span></td>
          <td class="mono">${esc(l.code)}</td>
          <td class="mono">-${l.cost}</td>
          <td class="mono">${l.latencyMs} ms</td>
        </tr>`).join('')
    : '<tr><td colspan="6" class="muted">No verifications yet. Open Playground and click "Verify Key Now"!</td></tr>';
}

function renderKeys() {
  const q = $('keySearch').value.trim().toLowerCase();
  const list = state.keys.filter((k) => !q || k.name.toLowerCase().includes(q) || k.ownerId.toLowerCase().includes(q));
  $('keysList').innerHTML = list.length
    ? list.map((k) => {
        const pct = k.totalCredits > 0 ? Math.max(0, Math.min(100, (k.remaining / k.totalCredits) * 100)) : 0;
        const cls = k.status === 'active' ? 'green' : k.status === 'revoked' ? 'red' : 'warn';
        const apiName = state.apis.find((a) => a.id === k.apiId)?.name || k.apiId;
        return `
          <div class="key-row">
            <div class="key-top">
              <div>
                <strong>${esc(k.name)}</strong>
                <span class="pill ${cls}">${esc(k.status.toUpperCase())}</span>
                <span class="pill cyan">${esc(k.plan)}</span>
                <span class="pill">${esc(apiName)}</span>
              </div>
              <div class="actions">
                <button class="btn btn-secondary btn-xs" data-topup="${esc(k.id)}">+100 Credits</button>
                <button class="btn btn-ghost btn-xs" data-toggle="${esc(k.id)}" data-enabled="${k.enabled}">${k.enabled ? 'Revoke' : 'Enable'}</button>
                <button class="btn btn-danger btn-xs" data-del="${esc(k.id)}">Delete</button>
              </div>
            </div>
            <div class="mono small muted">${esc(k.preview)} · owner: ${esc(k.ownerId)} · ${k.rateLimit.limit} req/${k.rateLimit.windowSec}s · ${k.verifications} checks</div>
            <div class="bal-track"><div class="bal-fill" style="width:${pct}%"></div></div>
            <div class="mono small muted">Credits remaining: <strong>${k.remaining}</strong> / ${k.totalCredits}</div>
          </div>`;
      }).join('')
    : '<div class="card muted">No keys match your search.</div>';

  $('keysList').querySelectorAll('[data-topup]').forEach((b) => b.addEventListener('click', async () => {
    await api('/v1/keys/update', { method: 'POST', body: JSON.stringify({ keyId: b.dataset.topup, addCredits: 100 }) });
    toast('Added +100 credits');
    await refresh();
  }));
  $('keysList').querySelectorAll('[data-toggle]').forEach((b) => b.addEventListener('click', async () => {
    await api('/v1/keys/update', { method: 'POST', body: JSON.stringify({ keyId: b.dataset.toggle, enabled: b.dataset.enabled !== 'true' }) });
    toast('Key status updated');
    await refresh();
  }));
  $('keysList').querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', async () => {
    const key = state.keys.find((item) => item.id === b.dataset.del);
    pendingDeleteKey = b.dataset.del;
    $('deleteKeyDescription').textContent = `Delete ${key?.name || 'this key'}? This permanently removes the key and cannot be undone.`;
    $('deleteKeyModal').classList.remove('hidden');
  }));

  $('ckApi').innerHTML = state.apis.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('');
}

function renderApis() {
  $('apisGrid').innerHTML = state.apis.map((a) => {
    const count = state.keys.filter((k) => k.apiId === a.id).length;
    return `
      <div class="card">
        <div class="key-top mb-12"><strong>${esc(a.name)}</strong><span class="pill cyan">${count} ${count === 1 ? 'key' : 'keys'}</span></div>
        <div class="mono small muted mb-12">${esc(a.id)}</div>
        <div class="muted small">${esc(a.description)}</div>
      </div>`;
  }).join('');
}

function renderSnippet() {
  const url = `${location.origin}/v1/keys/verify`;
  const key = $('pgKey').value.trim() || 'mx_live_YOUR_KEY';
  const map = {
    curl: `curl ${url} \\\n  -H "Content-Type: application/json" \\\n  -d '{"key":"${key}","cost":1}'`,
    node: `const res = await fetch("${url}", {\n  method: "POST",\n  headers: { "Content-Type": "application/json" },\n  body: JSON.stringify({ key: req.headers["x-api-key"], cost: 1 })\n});\nconst check = await res.json();\nif (!check.valid) return res.status(401).json(check);`,
    py: `import requests\n\nr = requests.post("${url}", json={\n    "key": "${key}",\n    "cost": 1\n}).json()\nif not r["valid"]:\n    raise PermissionError(r["code"])`
  };
  $('snippetBox').textContent = map[state.lang] || map.curl;
}

let rzpConfig = { enabled: false, keyId: null, webhookConfigured: false };

async function loadPaymentConfig() {
  try {
    rzpConfig = await api('/api/payments/config');
  } catch {}
  const st = $('rzpStatusText');
  if (st) {
    st.textContent = rzpConfig.enabled
      ? `Razorpay LIVE / TEST configured (${rzpConfig.keyId}). Clicking a pack opens real Razorpay UPI Checkout.`
      : 'Razorpay keys not set yet — add RAZORPAY_KEY_ID & RAZORPAY_KEY_SECRET in .env.local for real UPI checkout (demo mode active below).';
  }
  const wh = $('rzpWebhookUrl');
  if (wh) wh.textContent = `${location.origin}/api/webhooks/razorpay`;
}

function renderPlans() {
  const btnLabel = rzpConfig.enabled ? 'Pay with Razorpay / UPI' : 'Buy with UPI (Demo)';
  $('plansGrid').innerHTML = state.plans.map((p, i) => `
    <div class="price-card ${i === 0 ? 'featured' : ''}">
      <div class="card-lbl">${esc(p.name.toUpperCase())}</div>
      <div class="p-amount">₹${p.priceInr}</div>
      <div class="muted small">${p.credits.toLocaleString()} prepaid credits · ${p.rateLimitPerMin} req/min · 1 yr expiry</div>
      <button class="btn btn-primary btn-sm mt-10" data-buy="${esc(p.id)}">${btnLabel}</button>
    </div>`).join('');

  $('plansGrid').querySelectorAll('[data-buy]').forEach((b) => b.addEventListener('click', async () => {
    const planId = b.dataset.buy;
    if (rzpConfig.enabled && typeof window.Razorpay === 'function') {
      try {
        const order = await api('/api/payments/order', {
          method: 'POST',
          body: JSON.stringify({ planId, buyer: 'Web Checkout' })
        });
        const rzp = new window.Razorpay({
          key: order.keyId,
          amount: order.amountPaise,
          currency: order.currency,
          name: 'MeshX Keys',
          description: `${order.plan.name} (${order.plan.credits.toLocaleString()} credits)`,
          order_id: order.orderId,
          theme: { color: '#1b64da' },
          handler: async (resp) => {
            try {
              const verified = await api('/api/payments/verify', { method: 'POST', body: JSON.stringify(resp) });
              if (verified.key) showRevealKey(verified.key);
              toast(`Payment verified! Issued ${order.plan.name} key.`);
              await refresh();
            } catch (err) { toast(err.message); }
          }
        });
        rzp.open();
      } catch (err) { toast(err.message); }
      return;
    }

    const res = await api('/api/checkout/razorpay-sim', { method: 'POST', body: JSON.stringify({ planId, buyer: 'Web Checkout' }) });
    showRevealKey(res.key);
    toast(`Issued ${res.plan.name} key (${res.orderId})`);
    await refresh();
  }));
}
loadPaymentConfig();

function showRevealKey(rawKey) {
  state.lastCreatedKey = rawKey;
  $('revealKeyBox').textContent = rawKey;
  $('revealModal').classList.remove('hidden');
}

// Events
document.querySelectorAll('.nav-btn').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
document.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => $(b.dataset.close).classList.add('hidden')));
$('openCreateKeyBtn').addEventListener('click', () => $('createKeyModal').classList.remove('hidden'));
$('openCreateKeyBtn2').addEventListener('click', () => $('createKeyModal').classList.remove('hidden'));
$('openCreateApiBtn').addEventListener('click', () => $('createApiModal').classList.remove('hidden'));
$('goPlaygroundBtn').addEventListener('click', () => switchView('playground'));
$('keySearch').addEventListener('input', renderKeys);
$('pgKey').addEventListener('input', renderSnippet);

$('createKeyForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const res = await api('/v1/keys/create', {
    method: 'POST',
    body: JSON.stringify({
      name: $('ckName').value,
      apiId: $('ckApi').value,
      ownerId: $('ckOwner').value,
      prefix: $('ckPrefix').value,
      remaining: Number($('ckCredits').value),
      rateLimit: { limit: Number($('ckRpm').value), windowSec: 60 },
      expiresInDays: Number($('ckDays').value),
      plan: 'Custom'
    })
  });
  $('createKeyModal').classList.add('hidden');
  e.target.reset();
  showRevealKey(res.key);
  await refresh();
});

$('copyRevealKeyBtn').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(state.lastCreatedKey); } catch {}
  toast('Raw API key copied');
});
$('testRevealKeyBtn').addEventListener('click', () => {
  $('pgKey').value = state.lastCreatedKey;
  $('revealModal').classList.add('hidden');
  renderSnippet();
  switchView('playground');
});

$('createApiForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  await api('/api/apis', { method: 'POST', body: JSON.stringify({ name: $('naName').value, description: $('naDesc').value }) });
  $('createApiModal').classList.add('hidden');
  e.target.reset();
  toast('API namespace created');
  await refresh();
});

$('pgVerifyBtn').addEventListener('click', async () => {
  const res = await api('/v1/keys/verify', {
    method: 'POST',
    body: JSON.stringify({ key: $('pgKey').value.trim(), cost: Number($('pgCost').value || 1) })
  });
  $('pgOutput').textContent = JSON.stringify(res, null, 2);
  await refresh();
});

document.querySelectorAll('.stab').forEach((b) => b.addEventListener('click', () => {
  state.lang = b.dataset.lang;
  document.querySelectorAll('.stab').forEach((x) => x.classList.toggle('active', x === b));
  renderSnippet();
}));
$('copySnippetBtn').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('snippetBox').textContent); } catch {}
  toast('Snippet copied');
});

// Live SSE stream updates (opened only after admin authentication)
let es = null;
function startEventStream() {
  if (es) return;
  es = new EventSource('/api/events');
  es.addEventListener('state_changed', () => refresh().catch(() => {}));
}
function stopEventStream() {
  if (es) { es.close(); es = null; }
}

// Check auth status without throwing console 401 on initial homepage visit
api('/api/auth/status').then((s) => {
  if (s.authenticated) startEventStream();
}).catch(() => {});

// Marketing Homepage <-> Console navigation (with Admin Auth gate)
let pendingTab = 'overview';

async function openConsole(targetTab = 'overview') {
  pendingTab = targetTab;
  try {
    const auth = await api('/api/auth/status');
    if (!auth.authenticated) {
      $('loginError').textContent = '';
      $('loginPassword').value = '';
      $('loginModal').classList.remove('hidden');
      setTimeout(() => $('loginPassword').focus(), 50);
      return;
    }
    $('marketingSite').classList.add('hidden');
    $('consoleApp').classList.remove('hidden');
    document.body.classList.add('in-console');
    switchView(targetTab);
    startEventStream();
    await refresh();
  } catch (err) {
    toast(err.message);
  }
}

function openHome() {
  $('consoleApp').classList.add('hidden');
  $('marketingSite').classList.remove('hidden');
  document.body.classList.remove('in-console');
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

$('loginForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  $('loginError').textContent = '';
  try {
    await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password: $('loginPassword').value })
    });
    $('loginModal').classList.add('hidden');
    toast('Signed in to MeshX Keys Console');
    await openConsole(pendingTab);
  } catch (err) {
    $('loginError').textContent = err.message;
  }
});

$('logoutBtn')?.addEventListener('click', async () => {
  try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
  stopEventStream();
  openHome();
  toast('Signed out');
});

$('navOpenConsoleBtn')?.addEventListener('click', () => openConsole('overview'));
$('navStartBtn')?.addEventListener('click', () => openConsole('overview'));
$('heroStartBtn')?.addEventListener('click', () => openConsole('overview'));
$('heroPlaygroundBtn')?.addEventListener('click', () => openConsole('playground'));
$('backToHomeBtn')?.addEventListener('click', openHome);
$('siteHomeLogo')?.addEventListener('click', openHome);
document.querySelectorAll('[data-lp-console]').forEach((b) => {
  b.addEventListener('click', () => openConsole(b.dataset.lpConsole || 'overview'));
});

$('heroRunDemoBtn')?.addEventListener('click', async () => {
  const button = $('heroRunDemoBtn');
  const panel = button.closest('.hero-visual');
  const status = $('engineStatus');
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const start = performance.now();
  button.disabled = true;
  button.innerHTML = '<span aria-hidden="true">◌</span> Checking';
  panel.dataset.phase = 'checking';
  status.textContent = 'Verifying';
  $('heroDemoOutput').textContent = '// Sending verification request…';
  window.dispatchEvent(new CustomEvent('meshx:verification', { detail: { phase: 'checking' } }));
  let result, error;
  try {
    result = await api('/api/demo/verify', { method: 'POST' });
  } catch (err) {
    error = err;
  }
  const remaining = reducedMotion ? 0 : Math.max(0, 1100 - (performance.now() - start));
  if (remaining) await new Promise((resolve) => setTimeout(resolve, remaining));
  const allowed = !error && result?.valid !== false;
  const phase = allowed ? 'success' : 'error';
  panel.dataset.phase = phase;
  status.textContent = error ? 'Request failed' : allowed ? 'Verified' : 'Denied';
  $('heroDemoOutput').textContent = error ? `// Error: ${error.message}` : JSON.stringify(result, null, 2);
  button.disabled = false;
  button.innerHTML = '<span aria-hidden="true">▶</span> Run check';
  window.dispatchEvent(new CustomEvent('meshx:verification', { detail: { phase } }));
});

let pendingDeleteKey = null;
$('confirmDeleteKeyBtn').addEventListener('click', async () => {
  if (!pendingDeleteKey) return;
  const button = $('confirmDeleteKeyBtn');
  button.disabled = true;
  try {
    await api(`/v1/keys/${encodeURIComponent(pendingDeleteKey)}`, { method: 'DELETE' });
    pendingDeleteKey = null;
    $('deleteKeyModal').classList.add('hidden');
    toast('Key deleted');
    await refresh();
  } catch (err) {
    toast(err.message);
  } finally {
    button.disabled = false;
  }
});

// Give each dialog a name and keep keyboard focus inside it while open.
let activeDialog = null;
let returnFocus = null;
const dialogs = [...document.querySelectorAll('.modal-backdrop')];
dialogs.forEach((backdrop) => {
  const dialog = backdrop.querySelector('.modal');
  const title = dialog.querySelector('h3');
  title.id = `${backdrop.id}-title`;
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-labelledby', title.id);
  dialog.querySelectorAll('.icon-btn').forEach((button) => button.setAttribute('aria-label', 'Close dialog'));
  backdrop.addEventListener('click', (event) => {
    if (event.target === backdrop) backdrop.classList.add('hidden');
  });
});
function syncDialogFocus() {
  const visible = dialogs.find((dialog) => !dialog.classList.contains('hidden')) || null;
  if (visible === activeDialog) return;
  if (visible) {
    if (!activeDialog) returnFocus = document.activeElement;
    activeDialog = visible;
    const focus = visible.querySelector('input, select, .modal-actions button');
    focus?.focus();
  } else {
    activeDialog = null;
    if (returnFocus?.isConnected) returnFocus.focus();
    returnFocus = null;
  }
}
const dialogObserver = new MutationObserver(syncDialogFocus);
dialogs.forEach((dialog) => dialogObserver.observe(dialog, { attributes: true, attributeFilter: ['class'] }));
document.addEventListener('keydown', (event) => {
  if (!activeDialog) return;
  if (event.key === 'Escape') {
    activeDialog.classList.add('hidden');
    return;
  }
  if (event.key !== 'Tab') return;
  const items = [...activeDialog.querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled), a[href]')];
  if (!items.length) return;
  if (event.shiftKey && document.activeElement === items[0]) {
    event.preventDefault();
    items.at(-1).focus();
  } else if (!event.shiftKey && document.activeElement === items.at(-1)) {
    event.preventDefault();
    items[0].focus();
  }
});
window.addEventListener('unhandledrejection', (event) => {
  if (event.reason instanceof Error) {
    toast(event.reason.message);
    event.preventDefault();
  }
});

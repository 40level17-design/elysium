const state = {
  tab: 'overview',
  role: 'admin',
  assignedAppId: 0,
  activeAppId: 1,
  apps: [],
  resellers: [],
  users: [],
  userFilter: 'all',
  keys: [],
  keyFilter: 'all',
  hwids: [],
  hwidFilter: 'all',
  blockedHwids: [],
  logs: [],
  tamperEvents: [],
  watermarks: [],
  app: null,
  secretVisible: false,
  livePoll: true,
  pollTimer: null
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function toast(msg, type = 'ok') {
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<div class="toast-body"><span class="toast-dot"></span><span>${escapeHtml(msg)}</span></div><button class="toast-close" aria-label="Dismiss">&times;</button>`;
  const dismiss = () => {
    if (el.classList.contains('closing')) return;
    el.classList.add('closing');
    setTimeout(() => el.remove(), 160);
  };
  el.querySelector('.toast-close').addEventListener('click', dismiss);
  $('toast-container').appendChild(el);
  setTimeout(dismiss, 3400);
}

function fmtDate(unix) {
  if (!unix) return 'Never';
  return new Date(unix * 1000).toLocaleString();
}

function daysLeftText(expiresAt) {
  if (!expiresAt) return 'Lifetime';
  const diff = expiresAt - Math.floor(Date.now() / 1000);
  if (diff <= 0) return 'Expired';
  const days = Math.ceil(diff / 86400);
  return `${days}d left`;
}

function randomPassword(len = 10) {
  const chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#';
  let out = '';
  for (let i = 0; i < len; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

function getAuthHeaders() {
  const tok = sessionStorage.getItem('elysiumx_admin_token');
  return tok ? { Authorization: `Bearer ${tok}` } : {};
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...getAuthHeaders(), ...(opts.headers || {}) }
  });
  if (res.status === 401) {
    sessionStorage.removeItem('elysiumx_admin_token');
    stopPolling();
    showLogin();
    throw new Error('Unauthorized');
  }
  const text = await res.text();
  const data = text ? JSON.parse(text) : {};
  if (!res.ok) throw new Error(data.message || `Request failed (${res.status})`);
  return data;
}

function showLogin() {
  $('login-view').classList.remove('hidden');
  $('app-view').classList.add('hidden');
}

function showApp() {
  $('login-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');
}

function startPolling() {
  stopPolling();
  if (!state.livePoll) return;
  state.pollTimer = setInterval(async () => {
    if (document.hidden || $('app-view').classList.contains('hidden')) return;
    try {
      if (state.tab === 'overview') await loadOverview();
      else if (state.tab === 'blocked-hwids') await loadBlockedHwids();
      else if (state.tab === 'logs') await loadLogs();
    } catch { }
  }, 8000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function applyRoleVisibility() {
  const isAdmin = state.role === 'admin';
  document.querySelectorAll('.admin-only').forEach(el => {
    el.classList.toggle('hidden', !isAdmin);
  });
  document.querySelectorAll('.reseller-only').forEach(el => {
    el.classList.toggle('hidden', isAdmin);
  });
  const roleLabel = $('actor-role-label');
  if (roleLabel) {
    if (isAdmin) {
      roleLabel.textContent = 'Administrator';
    } else {
      const myApp = state.apps.find(a => a.id === state.assignedAppId);
      roleLabel.textContent = myApp ? `Reseller · ${myApp.appName}` : 'Reseller';
    }
  }
}

function syncAppSelectors() {
  const isAdmin = state.role === 'admin';
  const apps = state.apps || [];
  if (!apps.length) return;
  if (!isAdmin && state.assignedAppId > 0) {
    state.activeAppId = state.assignedAppId;
  } else if (!apps.some(a => a.id === state.activeAppId)) {
    state.activeAppId = apps[0].id;
  }

  ['users-app-select', 'keys-app-select', 'hwids-app-select', 'logs-app-select'].forEach(selId => {
    const sel = $(selId);
    if (!sel) return;
    sel.innerHTML = apps.map(a => `<option value="${a.id}">${escapeHtml(a.appName)}</option>`).join('');
    sel.value = String(state.activeAppId);
    sel.disabled = !isAdmin;
  });

  const active = apps.find(a => a.id === state.activeAppId) || apps[0];
  if (active && $('app-name-crumb')) {
    $('app-name-crumb').textContent = active.appName;
  }
}

async function boot() {
  try {
    const me = await fetch('/api/admin/me', { headers: getAuthHeaders() });
    if (!me.ok) {
      sessionStorage.removeItem('elysiumx_admin_token');
      stopPolling();
      showLogin();
      return;
    }
    const info = await me.json();
    state.role = info.role || 'admin';
    state.assignedAppId = info.assignedAppId || 0;
    if (state.role !== 'admin' && state.assignedAppId > 0)
      state.activeAppId = state.assignedAppId;
    $('admin-name-label').textContent = info.username;
    $('admin-avatar').textContent = (info.username || 'A')[0].toUpperCase();
    $('db-badge').textContent = info.provider;
    showApp();
    await loadOverview();
    startPolling();
  } catch {
    showLogin();
  }
}

// Mobile Drawer
function openDrawer() {
  $('sidebar').classList.add('open');
  $('drawer-backdrop').classList.remove('hidden');
}
function closeDrawer() {
  $('sidebar').classList.remove('open');
  $('drawer-backdrop').classList.add('hidden');
}
$('open-drawer-btn').addEventListener('click', openDrawer);
$('close-drawer-btn').addEventListener('click', closeDrawer);
$('drawer-backdrop').addEventListener('click', closeDrawer);

// Live Toggle
$('live-poll-btn').addEventListener('click', () => {
  state.livePoll = !state.livePoll;
  $('live-poll-btn').classList.toggle('active', state.livePoll);
  if (state.livePoll) {
    startPolling();
    toast('Live auto-refresh enabled');
  } else {
    stopPolling();
    toast('Live auto-refresh paused');
  }
});

// Login password toggle
$('toggle-login-pass').addEventListener('click', () => {
  const input = $('login-pass');
  const hidden = input.type === 'password';
  input.type = hidden ? 'text' : 'password';
  $('toggle-login-pass').textContent = hidden ? 'Hide' : 'Show';
});

// Accent switcher (top-right swatch)
const ACCENTS = ['', 'emerald', 'violet', 'crimson'];
const savedAccent = localStorage.getItem('elysiumx_accent') || '';
if (savedAccent) document.documentElement.setAttribute('data-accent', savedAccent);
$('accent-cycle-btn').addEventListener('click', () => {
  const cur = document.documentElement.getAttribute('data-accent') || '';
  const next = ACCENTS[(ACCENTS.indexOf(cur) + 1) % ACCENTS.length];
  if (next) document.documentElement.setAttribute('data-accent', next);
  else document.documentElement.removeAttribute('data-accent');
  localStorage.setItem('elysiumx_accent', next);
});

// Quick authorize HWID banner on Dashboard
$('quick-hwid-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const hwid = $('qh-hwid').value.trim();
    const days = parseInt($('qh-days').value || '30', 10);
    const note = $('qh-note').value.trim();
    await api('/api/admin/hwids', {
      method: 'POST',
      body: JSON.stringify({
        hwid,
        role: 'client',
        durationDays: days,
        note,
        appId: state.activeAppId
      })
    });
    $('qh-hwid').value = '';
    $('qh-note').value = '';
    toast(`HWID authorized: ${hwid}`);
    await loadOverview();
  } catch (err) {
    toast(err.message, 'err');
  }
});

// Quick issue single key banner on Dashboard
$('quick-issue-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const days = parseInt($('qi-days').value || '30', 10);
    const note = $('qi-note').value.trim();
    const created = await api('/api/admin/keys/generate', {
      method: 'POST',
      body: JSON.stringify({
        count: 1,
        prefix: 'ELYSIUM',
        role: 'client',
        durationDays: days,
        hwidLock: state.app ? state.app.hwidLockDefault : true,
        note,
        appId: state.activeAppId
      })
    });
    const key = created[0]?.key || '';
    $('qi-note').value = '';
    if (key) {
      try { await navigator.clipboard.writeText(key); } catch { }
      toast(`Issued & copied: ${key}`);
    } else {
      toast('License key issued');
    }
    await loadOverview();
  } catch (err) {
    toast(err.message, 'err');
  }
});

// Navigation
async function switchTab(tab) {
  if (state.role !== 'admin' && ['custom-clients', 'blocked-hwids', 'settings'].includes(tab)) {
    tab = 'overview';
  }
  state.tab = tab;
  closeDrawer();
  document.querySelectorAll('.nav-item').forEach(btn => btn.classList.toggle('active', btn.dataset.tab === tab));
  document.querySelectorAll('.top-link').forEach(btn => btn.classList.toggle('active', btn.dataset.tab === tab));
  document.querySelectorAll('.mnav-item').forEach(btn => btn.classList.toggle('active', btn.dataset.tab === tab));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === `tab-${tab}`));

  if (tab === 'overview') await loadOverview();
  if (tab === 'custom-clients') await loadCustomClients();
  if (tab === 'users') await loadUsers();
  if (tab === 'keys') await loadKeys();
  if (tab === 'hwids') await loadHwids();
  if (tab === 'blocked-hwids') await loadBlockedHwids();
  if (tab === 'logs') await loadLogs();
  if (tab === 'settings') await loadOverview();
}

document.querySelectorAll('.nav-item, .top-link, .mnav-item').forEach(btn => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});
document.querySelectorAll('[data-goto]').forEach(btn => {
  btn.addEventListener('click', () => switchTab(btn.dataset.goto));
});

// Snippet Switcher
$('snippet-tabs').addEventListener('click', (e) => {
  const btn = e.target.closest('.seg');
  if (!btn) return;
  const lang = btn.dataset.lang;
  document.querySelectorAll('#snippet-tabs .seg').forEach(s => s.classList.toggle('active', s === btn));
  $('snippet-creds').classList.toggle('hidden', lang !== 'creds');
  $('snippet-csharp').classList.toggle('hidden', lang !== 'csharp');
  $('snippet-curl').classList.toggle('hidden', lang !== 'curl');
});

// Admin Login / Logout
$('admin-login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('login-error').classList.add('hidden');
  const btn = $('login-submit-btn');
  btn.disabled = true;
  btn.textContent = 'Signing in...';
  try {
    const res = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: $('login-user').value.trim(),
        password: $('login-pass').value
      })
    });
    if (!res.ok) {
      $('login-error').textContent = 'Invalid username or password.';
      $('login-error').classList.remove('hidden');
      return;
    }
    try {
      const data = await res.json();
      if (data && data.token) sessionStorage.setItem('elysiumx_admin_token', data.token);
    } catch { }
    await boot();
  } catch (err) {
    $('login-error').textContent = err.message;
    $('login-error').classList.remove('hidden');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Sign In';
  }
});

$('logout-btn').addEventListener('click', async () => {
  stopPolling();
  sessionStorage.removeItem('elysiumx_admin_token');
  await fetch('/api/admin/logout', { method: 'POST', headers: getAuthHeaders() });
  showLogin();
});

function renderSecretMask() {
  if (!state.app) return;
  const sec = state.app.appSecret || '';
  $('cred-secret').textContent = state.secretVisible ? sec : `${sec.slice(0, 6)}••••••••••••${sec.slice(-4)}`;
  $('toggle-secret-btn').textContent = state.secretVisible ? 'Hide' : 'Show';
}

$('toggle-secret-btn').addEventListener('click', () => {
  state.secretVisible = !state.secretVisible;
  renderSecretMask();
});

function getCSharpSnippet() {
  if (!state.app) return '';
  return `public static api KeyAuthApp = new api(\n    name: "${state.app.appName}",\n    ownerid: "${state.app.ownerId}",\n    version: "${state.app.version}",\n    endpoint: "${window.location.origin}/api/v1"\n);`;
}

function getCurlSnippet() {
  if (!state.app) return '';
  return `curl -X POST ${window.location.origin}/api/v1/hwid \\\n  -H "Content-Type: application/json" \\\n  -d '{"name":"${state.app.appName}","ownerId":"${state.app.ownerId}","secret":"${state.app.appSecret}","version":"${state.app.version}","hwid":"PC-HWID-HERE"}'`;
}

// Overview & Settings Hydration
async function loadOverview() {
  const qApp = state.role === 'admin' ? '' : `?appId=${state.assignedAppId}`;
  const data = await api(`/api/admin/overview${qApp}`);
  state.role = data.role || state.role || 'admin';
  state.assignedAppId = data.assignedAppId ?? state.assignedAppId;
  state.apps = data.apps || [];
  state.app = data.app;
  applyRoleVisibility();
  syncAppSelectors();

  $('db-badge').textContent = data.provider;
  $('app-ver-badge').textContent = `v${data.app.version}`;
  $('admin-name-label').textContent = data.app.adminUsername;
  $('admin-avatar').textContent = (data.app.adminUsername || 'A')[0].toUpperCase();
  if ($('nav-apps-count')) $('nav-apps-count').textContent = state.apps.length;
  if ($('ov-apps-num')) $('ov-apps-num').textContent = state.apps.length;
  if ($('ov-blocked-num')) $('ov-blocked-num').textContent = data.stats.blockedHwids ?? 0;

  const statusPill = $('server-status-pill');
  if (data.app.maintenanceMode) {
    statusPill.className = 'state-pill warn';
    statusPill.textContent = 'Maintenance';
  } else {
    statusPill.className = 'state-pill ok';
    statusPill.textContent = 'Operational';
  }

  const s = data.stats;
  $('nav-users-count').textContent = s.totalUsers;
  $('nav-keys-count').textContent = s.unusedKeys;
  if ($('nav-hwids-count')) $('nav-hwids-count').textContent = s.activeHwids ?? 0;
  if ($('nav-blocked-count')) $('nav-blocked-count').textContent = s.blockedHwids ?? 0;
  if ($('sidebar-active-num')) $('sidebar-active-num').textContent = s.activeUsers;

  $('stat-active-users').textContent = s.activeUsers;
  $('stat-total-users').textContent = `${s.totalUsers} registered accounts`;

  $('stat-unused-keys').textContent = s.unusedKeys;
  $('stat-total-keys').textContent = `${s.totalKeys} total · ${s.usedKeys} redeemed`;

  if ($('stat-active-hwids')) $('stat-active-hwids').textContent = s.activeHwids ?? 0;
  if ($('stat-total-hwids')) $('stat-total-hwids').textContent = `${s.totalHwids ?? 0} registered PCs`;

  const recent = data.recentLogs || [];
  const okCount = recent.filter(l => l.success).length;
  const rate = recent.length ? Math.round((okCount / recent.length) * 100) : 100;
  $('stat-logins-24h').textContent = s.loginsLast24h;
  $('stat-success-rate').textContent = recent.length ? `${rate}% recent success rate` : 'No recent requests';

  const restricted = s.bannedUsers + s.expiredUsers;
  $('stat-banned-expired').textContent = restricted;
  $('stat-restricted-sub').textContent = `${s.bannedUsers} banned · ${s.expiredUsers} expired`;

  $('cred-url').textContent = `${window.location.origin}/api/v1`;
  $('cred-name').textContent = data.app.appName;
  $('cred-owner').textContent = data.app.ownerId;
  renderSecretMask();
  $('cred-version').textContent = data.app.version;
  $('csharp-code-pre').textContent = getCSharpSnippet();
  $('curl-code-pre').textContent = getCurlSnippet();

  syncHwidPolicyCheckboxes(data.app);

  // Settings sync (only overwrite if user isn't currently editing settings tab)
  if (state.tab !== 'settings') {
    $('set-app-name').value = data.app.appName;
    $('set-version').value = data.app.version;
    $('set-webhook').value = data.app.discordWebhook || '';
    $('set-maint-msg').value = data.app.maintenanceMessage || '';
    $('set-maint-mode').checked = !!data.app.maintenanceMode;
    $('set-hwid-default').checked = !!data.app.hwidLockDefault;
    $('set-hwid-whitelist').checked = !!data.app.hwidWhitelistOnly;
    $('set-hwid-startup').checked = !!data.app.hwidStartupEnforce;
    $('set-hwid-autodel').checked = data.app.autoDeleteOnHwidFail !== false;
    $('set-admin-user').value = data.app.adminUsername;
  }

  // Traffic mini chart
  const chart = $('traffic-chart');
  const bars = recent.slice(0, 18).reverse();
  if (!bars.length) {
    chart.innerHTML = `<span class="muted text-xs" style="margin:auto;">Waiting for client authentication events</span>`;
  } else {
    chart.innerHTML = bars.map(l => {
      const h = l.success ? 82 : 44;
      return `<div class="chart-bar-wrap" title="${escapeHtml(l.action)}: ${escapeHtml(l.username || 'N/A')} (${l.success ? 'OK' : 'FAIL'})"><div class="chart-bar ${l.success ? 'ok' : 'fail'}" style="height:${h}%"></div></div>`;
    }).join('');
  }

  // Recent stream
  const list = $('recent-logs-list');
  if (!recent.length) {
    list.innerHTML = `<div class="muted text-xs" style="padding:6px 0;">No authentication events recorded yet.</div>`;
  } else {
    list.innerHTML = recent.slice(0, 5).map(l => `
      <div class="feed-row">
        <div class="feed-left">
          <span class="tag ${l.success ? 'tag-green' : 'tag-red'}">${l.success ? 'OK' : 'FAIL'}</span>
          <strong>${escapeHtml(l.username || 'N/A')}</strong>
          <span class="feed-msg">${escapeHtml(l.action)} · ${escapeHtml(l.message)}</span>
        </div>
        <span class="muted text-xs">${new Date(l.createdAt * 1000).toLocaleTimeString()}</span>
      </div>
    `).join('');
  }
}

document.querySelectorAll('.mini-btn[data-copy]').forEach(btn => {
  btn.addEventListener('click', () => {
    const id = btn.dataset.copy;
    const val = id === 'cred-secret' && state.app ? state.app.appSecret : $(id).textContent;
    navigator.clipboard.writeText(val);
    const prev = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = prev; }, 1200);
  });
});

$('copy-csharp-btn').addEventListener('click', () => {
  navigator.clipboard.writeText(getCSharpSnippet());
  toast('C# config copied');
});

$('copy-curl-btn').addEventListener('click', () => {
  navigator.clipboard.writeText(getCurlSnippet());
  toast('cURL command copied');
});

// Users
async function loadUsers() {
  syncAppSelectors();
  const q = encodeURIComponent($('users-search').value.trim());
  state.users = await api(`/api/admin/users?search=${q}&appId=${state.activeAppId}`);
  $('nav-users-count').textContent = state.users.length;
  renderUsers();
}

function renderUsers() {
  const now = Math.floor(Date.now() / 1000);
  const filtered = state.users.filter(u => {
    const expired = u.expiresAt && u.expiresAt <= now;
    if (state.userFilter === 'active') return !u.banned && !expired;
    if (state.userFilter === 'admin') return u.role === 'admin';
    if (state.userFilter === 'expired') return !u.banned && expired;
    if (state.userFilter === 'banned') return u.banned;
    return true;
  });

  const tbody = $('users-tbody');
  if (!filtered.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty-state"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/></svg><div class="empty-title">No Users Yet</div><div class="empty-sub">Create a user account or adjust your filters.</div></div></td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(u => {
    const expired = u.expiresAt && u.expiresAt <= now;
    let statusTag = `<span class="tag tag-green">Active</span>`;
    if (u.banned) statusTag = `<span class="tag tag-red">Banned</span>`;
    else if (expired) statusTag = `<span class="tag tag-amber">Expired</span>`;

    const roleTag = u.role === 'admin'
      ? `<span class="tag tag-blue">Admin</span>`
      : `<span class="tag tag-neutral">Client</span>`;

    const hwidCell = u.hwid
      ? `<code class="truncate" title="${escapeHtml(u.hwid)}">${escapeHtml(u.hwid)}</code>`
      : `<span class="muted text-xs">${u.hwidLock ? 'Unbound' : 'Unlocked'}</span>`;

    return `
      <tr>
        <td data-label="Username">
          <div>
            <strong>${escapeHtml(u.username)}</strong>
            ${u.note ? `<div class="muted text-xs">${escapeHtml(u.note)}</div>` : ''}
          </div>
        </td>
        <td data-label="Role">${roleTag}</td>
        <td data-label="Status">${statusTag}</td>
        <td data-label="Expires">
          <div>${escapeHtml(u.expiryText)} <span class="muted text-xs">(${escapeHtml(daysLeftText(u.expiresAt))})</span></div>
        </td>
        <td data-label="HWID">${hwidCell}</td>
        <td data-label="Last Login" class="muted text-xs">${u.lastLoginAt ? fmtDate(u.lastLoginAt) : 'Never'}</td>
        <td data-label="Actions">
          <div class="row-actions">
            <button class="btn btn-secondary btn-xs" onclick="openEditUser(${u.id})">Edit</button>
            <button class="btn btn-secondary btn-xs" onclick="resetUserHwid(${u.id})">Reset HWID</button>
            <button class="btn ${u.banned ? 'btn-secondary' : 'btn-danger'} btn-xs" onclick="toggleBanUser(${u.id}, ${!u.banned})">${u.banned ? 'Unban' : 'Ban'}</button>
            <button class="btn btn-danger btn-xs" onclick="deleteUser(${u.id}, '${escapeHtml(u.username)}')">Del</button>
          </div>
        </td>
      </tr>`;
  }).join('');
}

$('users-search').addEventListener('input', loadUsers);
$('users-filter').addEventListener('click', (e) => {
  const seg = e.target.closest('.seg');
  if (!seg) return;
  state.userFilter = seg.dataset.filter;
  document.querySelectorAll('#users-filter .seg').forEach(s => s.classList.toggle('active', s === seg));
  renderUsers();
});

// Modal helpers
function openModal(title, html) {
  $('modal-title').textContent = title;
  $('modal-body').innerHTML = html;
  $('modal-backdrop').classList.remove('hidden');
}
function closeModal() {
  $('modal-backdrop').classList.add('hidden');
  $('modal-body').innerHTML = '';
}
$('modal-close').addEventListener('click', closeModal);
$('modal-backdrop').addEventListener('click', (e) => { if (e.target === $('modal-backdrop')) closeModal(); });
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (!$('modal-backdrop').classList.contains('hidden')) closeModal();
    else closeDrawer();
  }
});

function confirmDialog({ title, message, warning = '', confirmText = 'Confirm', danger = true }) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      closeModal();
      resolve(val);
    };

    openModal(title, `
      <div>
        ${warning ? `<div class="confirm-warn">${escapeHtml(warning)}</div>` : ''}
        <p class="confirm-desc">${escapeHtml(message)}</p>
        <div class="modal-actions">
          <button type="button" id="dlg-cancel" class="btn btn-secondary btn-sm">Cancel</button>
          <button type="button" id="dlg-confirm" class="btn ${danger ? 'btn-danger' : 'btn-primary'} btn-sm">${escapeHtml(confirmText)}</button>
        </div>
      </div>
    `);

    $('dlg-cancel').addEventListener('click', () => finish(false));
    $('dlg-confirm').addEventListener('click', () => finish(true));
  });
}

function promptBanReason(username) {
  return new Promise((resolve) => {
    openModal('Ban User', `
      <form id="ban-reason-form" class="stack">
        <p class="confirm-desc" style="margin-bottom:4px;">Block login access for <strong>${escapeHtml(username || 'this user')}</strong>?</p>
        <div class="field">
          <label for="ban-reason-input">Ban Reason (shown to client on login)</label>
          <input id="ban-reason-input" type="text" value="Violation of terms" placeholder="Optional reason" />
        </div>
        <div class="modal-actions">
          <button type="button" id="ban-cancel" class="btn btn-secondary btn-sm">Cancel</button>
          <button type="submit" class="btn btn-danger btn-sm">Ban User</button>
        </div>
      </form>
    `);
    $('ban-cancel').addEventListener('click', () => { closeModal(); resolve(null); });
    $('ban-reason-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const reason = $('ban-reason-input').value.trim();
      closeModal();
      resolve(reason);
    });
  });
}

function bindPresets(containerId, inputId) {
  const container = $(containerId);
  const input = $(inputId);
  container.addEventListener('click', (e) => {
    const btn = e.target.closest('.preset-btn');
    if (!btn) return;
    container.querySelectorAll('.preset-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    input.value = btn.dataset.days;
  });
}

function openCreateUserModal() {
  const defaultLock = state.app ? state.app.hwidLockDefault : true;
  const activeAppObj = state.apps.find(a => a.id === state.activeAppId);
  const roleOptions = state.role === 'admin'
    ? `<option value="client">Client (Safe Only)</option><option value="admin">Admin (Safe + Private)</option>`
    : `<option value="client">Client (Safe Only)</option>`;
  openModal(`Create User${activeAppObj ? ` — ${activeAppObj.appName}` : ''}`, `
    <form id="create-user-form" class="stack">
      <div class="field">
        <label>Username</label>
        <input id="cu-user" type="text" required placeholder="e.g. player123" />
      </div>
      <div class="field">
        <div class="field-top">
          <label>Password</label>
          <button type="button" id="cu-gen-pass" class="mini-btn">Generate</button>
        </div>
        <input id="cu-pass" type="text" required placeholder="Enter password" />
      </div>
      <div class="field">
        <label>Role</label>
        <select id="cu-role">${roleOptions}</select>
      </div>
      <div class="field">
        <label>Duration (Days, 0 = Lifetime)</label>
        <div id="cu-presets" class="preset-row">
          <button type="button" class="preset-btn" data-days="1">1D</button>
          <button type="button" class="preset-btn" data-days="7">7D</button>
          <button type="button" class="preset-btn active" data-days="30">30D</button>
          <button type="button" class="preset-btn" data-days="90">90D</button>
          <button type="button" class="preset-btn" data-days="0">Lifetime</button>
        </div>
        <input id="cu-duration" type="number" min="0" value="30" required />
      </div>
      <div class="field">
        <label>Pre-assign HWID (Optional)</label>
        <input id="cu-hwid-val" type="text" placeholder="Leave blank to bind on first login" />
      </div>
      <div class="field">
        <label>Note (Optional)</label>
        <input id="cu-note" type="text" placeholder="Buyer note" />
      </div>
      <label class="check-row">
        <input id="cu-hwid" type="checkbox" ${defaultLock ? 'checked' : ''} />
        <span>Lock account to PC HWID</span>
      </label>
      <button type="submit" class="btn btn-primary btn-full">Create User</button>
    </form>
  `);

  bindPresets('cu-presets', 'cu-duration');
  $('cu-gen-pass').addEventListener('click', () => { $('cu-pass').value = randomPassword(10); });

  $('create-user-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/users', {
        method: 'POST',
        body: JSON.stringify({
          username: $('cu-user').value.trim(),
          password: $('cu-pass').value,
          role: $('cu-role').value,
          durationDays: parseInt($('cu-duration').value || '0', 10),
          hwidLock: $('cu-hwid').checked,
          hwid: $('cu-hwid-val').value.trim() || null,
          note: $('cu-note').value.trim(),
          appId: state.activeAppId
        })
      });
      closeModal();
      toast('User created');
      if (state.tab === 'users') await loadUsers();
      else await loadOverview();
    } catch (err) {
      toast(err.message, 'err');
    }
  });
}

window.openEditUser = (id) => {
  const u = state.users.find(x => x.id === id);
  if (!u) return;
  openModal(`Edit User — ${u.username}`, `
    <form id="edit-user-form" class="stack">
      <div class="field">
        <div class="field-top">
          <label>New Password (optional)</label>
          <button type="button" id="eu-gen-pass" class="mini-btn">Generate</button>
        </div>
        <input id="eu-pass" type="text" placeholder="Leave blank to keep current" />
      </div>
      <div class="grid-2">
        <div class="field">
          <label>Role</label>
          <select id="eu-role">
            <option value="client" ${u.role === 'client' ? 'selected' : ''}>Client (Safe Only)</option>
            ${state.role === 'admin' || u.role === 'admin' ? `<option value="admin" ${u.role === 'admin' ? 'selected' : ''}>Admin (Safe + Private)</option>` : ''}
          </select>
        </div>
        <div class="field">
          <label>Add Days (${escapeHtml(u.expiryText)})</label>
          <input id="eu-add-days" type="number" value="0" />
        </div>
      </div>
      <div class="field">
        <label>Bound HWID (Optional)</label>
        <input id="eu-hwid-val" type="text" value="${escapeHtml(u.hwid || '')}" placeholder="Leave blank to unbind" />
      </div>
      <div class="field">
        <label>Note</label>
        <input id="eu-note" type="text" value="${escapeHtml(u.note)}" />
      </div>
      <label class="check-row">
        <input id="eu-lifetime" type="checkbox" ${!u.expiresAt ? 'checked' : ''} />
        <span>Set Lifetime subscription</span>
      </label>
      <label class="check-row">
        <input id="eu-hwid" type="checkbox" ${u.hwidLock ? 'checked' : ''} />
        <span>Enable HWID Lock</span>
      </label>
      <button type="submit" class="btn btn-primary btn-full">Save Changes</button>
    </form>
  `);

  $('eu-gen-pass').addEventListener('click', () => { $('eu-pass').value = randomPassword(10); });

  $('edit-user-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const addDays = parseInt($('eu-add-days').value || '0', 10);
      await api(`/api/admin/users/${id}`, {
        method: 'PUT',
        body: JSON.stringify({
          password: $('eu-pass').value || null,
          role: $('eu-role').value,
          addDays: addDays !== 0 ? addDays : null,
          makeLifetime: $('eu-lifetime').checked,
          hwid: $('eu-hwid-val').value.trim(),
          hwidLock: $('eu-hwid').checked,
          note: $('eu-note').value
        })
      });
      closeModal();
      toast('User updated');
      await loadUsers();
    } catch (err) {
      toast(err.message, 'err');
    }
  });
};

window.resetUserHwid = async (id) => {
  try {
    await api(`/api/admin/users/${id}/reset-hwid`, { method: 'POST' });
    toast('HWID cleared');
    await loadUsers();
  } catch (err) { toast(err.message, 'err'); }
};

window.toggleBanUser = async (id, banned) => {
  const u = state.users.find(x => x.id === id);
  let banReason = '';
  if (banned) {
    const reason = await promptBanReason(u ? u.username : '');
    if (reason === null) return;
    banReason = reason;
  }
  try {
    await api(`/api/admin/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ banned, banReason })
    });
    toast(banned ? 'User banned' : 'User unbanned');
    await loadUsers();
  } catch (err) { toast(err.message, 'err'); }
};

window.deleteUser = async (id, name) => {
  const ok = await confirmDialog({
    title: 'Delete User',
    warning: 'This action cannot be undone.',
    message: `Are you sure you want to permanently delete "${name}"?`,
    confirmText: 'Delete User',
    danger: true
  });
  if (!ok) return;
  try {
    await api(`/api/admin/users/${id}`, { method: 'DELETE' });
    toast('User deleted');
    await loadUsers();
  } catch (err) { toast(err.message, 'err'); }
};

$('btn-new-user').addEventListener('click', openCreateUserModal);
$('quick-create-user').addEventListener('click', openCreateUserModal);

// Keys
async function loadKeys() {
  syncAppSelectors();
  const q = encodeURIComponent($('keys-search').value.trim());
  state.keys = await api(`/api/admin/keys?search=${q}&appId=${state.activeAppId}`);
  const unused = state.keys.filter(k => !k.used && !k.banned).length;
  $('nav-keys-count').textContent = unused;
  renderKeys();
}

function renderKeys() {
  const filtered = state.keys.filter(k => {
    if (state.keyFilter === 'unused') return !k.used && !k.banned;
    if (state.keyFilter === 'used') return k.used;
    if (state.keyFilter === 'banned') return k.banned;
    return true;
  });

  const tbody = $('keys-tbody');
  if (!filtered.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty-state"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3"/></svg><div class="empty-title">No License Keys Yet</div><div class="empty-sub">Generated license keys will appear here.</div></div></td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(k => {
    let statusTag = `<span class="tag tag-green">Unused</span>`;
    if (k.banned) statusTag = `<span class="tag tag-red">Banned</span>`;
    else if (k.used) statusTag = `<span class="tag tag-neutral">Used</span>`;

    const roleTag = k.role === 'admin'
      ? `<span class="tag tag-blue">Admin</span>`
      : `<span class="tag tag-neutral">Client</span>`;

    return `
      <tr>
        <td data-label="License Key">
          <div>
            <code>${escapeHtml(k.key)}</code>
            <button class="mini-btn" onclick="copyText('${escapeHtml(k.key)}')">Copy</button>
            ${k.note ? `<div class="muted text-xs">${escapeHtml(k.note)}</div>` : ''}
          </div>
        </td>
        <td data-label="Role">${roleTag}</td>
        <td data-label="Duration">${escapeHtml(k.expiryText)}</td>
        <td data-label="Status">${statusTag}</td>
        <td data-label="Redeemed By" class="muted text-xs">${k.usedBy ? escapeHtml(k.usedBy) : '-'}</td>
        <td data-label="HWID">${k.hwid ? `<code class="truncate">${escapeHtml(k.hwid)}</code>` : '<span class="muted text-xs">-</span>'}</td>
        <td data-label="Actions">
          <div class="row-actions">
            <button class="btn btn-secondary btn-xs" onclick="resetKeyHwid(${k.id})">Reset HWID</button>
            <button class="btn ${k.banned ? 'btn-secondary' : 'btn-danger'} btn-xs" onclick="banKey(${k.id}, ${!k.banned})">${k.banned ? 'Unban' : 'Ban'}</button>
            <button class="btn btn-danger btn-xs" onclick="deleteKey(${k.id})">Del</button>
          </div>
        </td>
      </tr>`;
  }).join('');
}

window.copyText = (text) => {
  navigator.clipboard.writeText(text);
  toast('Copied');
};

$('keys-search').addEventListener('input', loadKeys);
$('keys-filter').addEventListener('click', (e) => {
  const seg = e.target.closest('.seg');
  if (!seg) return;
  state.keyFilter = seg.dataset.filter;
  document.querySelectorAll('#keys-filter .seg').forEach(s => s.classList.toggle('active', s === seg));
  renderKeys();
});

$('export-keys-btn').addEventListener('click', () => {
  const unused = state.keys.filter(k => !k.used && !k.banned).map(k => `${k.key} | ${k.role} | ${k.expiryText}`);
  if (!unused.length) {
    toast('No unused keys to export', 'err');
    return;
  }
  const blob = new Blob([unused.join('\n')], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'elysiumx-auth-unused-keys.txt';
  a.click();
  URL.revokeObjectURL(a.href);
  toast(`Exported ${unused.length} unused keys`);
});

function openGenerateKeysModal() {
  const defaultLock = state.app ? state.app.hwidLockDefault : true;
  const activeAppObj = state.apps.find(a => a.id === state.activeAppId);
  const roleOptions = state.role === 'admin'
    ? `<option value="client">Client (Safe Only)</option><option value="admin">Admin (Safe + Private)</option>`
    : `<option value="client">Client (Safe Only)</option>`;
  openModal(`Generate License Keys${activeAppObj ? ` — ${activeAppObj.appName}` : ''}`, `
    <form id="gen-keys-form" class="stack">
      <div class="grid-2">
        <div class="field">
          <label>Count (1 - 100)</label>
          <input id="gk-count" type="number" min="1" max="100" value="5" required />
        </div>
        <div class="field">
          <label>Prefix</label>
          <input id="gk-prefix" type="text" value="ELYSIUM" maxlength="10" required />
        </div>
      </div>
      <div class="field">
        <label>Role</label>
        <select id="gk-role">${roleOptions}</select>
      </div>
      <div class="field">
        <label>Duration (Days, 0 = Lifetime)</label>
        <div id="gk-presets" class="preset-row">
          <button type="button" class="preset-btn" data-days="1">1D</button>
          <button type="button" class="preset-btn" data-days="7">7D</button>
          <button type="button" class="preset-btn active" data-days="30">30D</button>
          <button type="button" class="preset-btn" data-days="90">90D</button>
          <button type="button" class="preset-btn" data-days="0">Lifetime</button>
        </div>
        <input id="gk-duration" type="number" min="0" value="30" required />
      </div>
      <div class="field">
        <label>Pre-bind HWID (Optional)</label>
        <input id="gk-hwid-val" type="text" placeholder="Leave blank to bind on activation" />
      </div>
      <div class="field">
        <label>Note (Optional)</label>
        <input id="gk-note" type="text" placeholder="Reseller / batch note" />
      </div>
      <label class="check-row">
        <input id="gk-hwid" type="checkbox" ${defaultLock ? 'checked' : ''} />
        <span>Enable HWID Lock</span>
      </label>
      <button type="submit" class="btn btn-primary btn-full">Generate Keys</button>
    </form>
  `);

  bindPresets('gk-presets', 'gk-duration');

  $('gen-keys-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const created = await api('/api/admin/keys/generate', {
        method: 'POST',
        body: JSON.stringify({
          count: parseInt($('gk-count').value, 10),
          prefix: $('gk-prefix').value.trim(),
          role: $('gk-role').value,
          durationDays: parseInt($('gk-duration').value || '0', 10),
          hwidLock: $('gk-hwid').checked,
          hwid: $('gk-hwid-val').value.trim() || null,
          note: $('gk-note').value.trim(),
          appId: state.activeAppId
        })
      });
      const text = created.map(k => k.key).join('\n');
      openModal(`Generated ${created.length} Keys`, `
        <div class="stack">
          <textarea rows="8" readonly style="font-family:'JetBrains Mono',monospace;font-size:12px;">${escapeHtml(text)}</textarea>
          <button id="copy-all-keys-btn" class="btn btn-primary btn-full">Copy All Keys</button>
        </div>
      `);
      $('copy-all-keys-btn').addEventListener('click', () => {
        navigator.clipboard.writeText(text);
        toast('All keys copied');
      });
      if (state.tab === 'keys') await loadKeys();
      else await loadOverview();
    } catch (err) {
      toast(err.message, 'err');
    }
  });
}

window.resetKeyHwid = async (id) => {
  try {
    await api(`/api/admin/keys/${id}/reset-hwid`, { method: 'POST' });
    toast('Key HWID cleared');
    await loadKeys();
  } catch (err) { toast(err.message, 'err'); }
};

window.banKey = async (id, banned) => {
  try {
    await api(`/api/admin/keys/${id}/ban?banned=${banned}`, { method: 'POST' });
    toast(banned ? 'Key banned' : 'Key unbanned');
    await loadKeys();
  } catch (err) { toast(err.message, 'err'); }
};

window.deleteKey = async (id) => {
  const ok = await confirmDialog({
    title: 'Delete License Key',
    warning: 'This key will stop working immediately.',
    message: 'Are you sure you want to permanently delete this license key?',
    confirmText: 'Delete Key',
    danger: true
  });
  if (!ok) return;
  try {
    await api(`/api/admin/keys/${id}`, { method: 'DELETE' });
    toast('License key deleted');
    await loadKeys();
  } catch (err) { toast(err.message, 'err'); }
};

$('btn-gen-keys').addEventListener('click', openGenerateKeysModal);
$('quick-gen-keys').addEventListener('click', openGenerateKeysModal);

// HWIDs
function syncHwidPolicyCheckboxes(app) {
  if (!app) return;
  if ($('hwid-pol-startup')) $('hwid-pol-startup').checked = !!app.hwidStartupEnforce;
  if ($('hwid-pol-whitelist')) $('hwid-pol-whitelist').checked = !!app.hwidWhitelistOnly;
  if ($('hwid-pol-autodel')) $('hwid-pol-autodel').checked = app.autoDeleteOnHwidFail !== false;
}

async function saveHwidPolicyFromTab() {
  try {
    const body = {
      hwidStartupEnforce: $('hwid-pol-startup').checked,
      hwidWhitelistOnly: $('hwid-pol-whitelist').checked,
      autoDeleteOnHwidFail: $('hwid-pol-autodel').checked
    };
    await api('/api/admin/settings/hwid-policy', {
      method: 'PUT',
      body: JSON.stringify(body)
    });
    if (state.app) Object.assign(state.app, body);
    $('set-hwid-startup').checked = body.hwidStartupEnforce;
    $('set-hwid-whitelist').checked = body.hwidWhitelistOnly;
    $('set-hwid-autodel').checked = body.autoDeleteOnHwidFail;
    toast('HWID policy updated');
  } catch (err) {
    toast(err.message, 'err');
  }
}

$('hwid-pol-startup').addEventListener('change', saveHwidPolicyFromTab);
$('hwid-pol-whitelist').addEventListener('change', saveHwidPolicyFromTab);
$('hwid-pol-autodel').addEventListener('change', saveHwidPolicyFromTab);

async function loadHwids() {
  syncAppSelectors();
  const q = encodeURIComponent($('hwids-search').value.trim());
  state.hwids = await api(`/api/admin/hwids?search=${q}&appId=${state.activeAppId}`);
  const now = Math.floor(Date.now() / 1000);
  const activeCount = state.hwids.filter(h => !h.banned && (!h.expiresAt || h.expiresAt > now)).length;
  if ($('nav-hwids-count')) $('nav-hwids-count').textContent = activeCount;
  renderHwids();
}

function renderHwids() {
  const now = Math.floor(Date.now() / 1000);
  const filtered = state.hwids.filter(h => {
    const expired = h.expiresAt && h.expiresAt <= now;
    if (state.hwidFilter === 'active') return !h.banned && !expired;
    if (state.hwidFilter === 'admin') return h.role === 'admin';
    if (state.hwidFilter === 'expired') return !h.banned && expired;
    if (state.hwidFilter === 'banned') return h.banned;
    return true;
  });

  const tbody = $('hwids-tbody');
  if (!filtered.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="6"><div class="empty-state"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg><div class="empty-title">No HWIDs Added Yet</div><div class="empty-sub">Add a user's PC HWID so they can log in without failing verification.</div></div></td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(h => {
    const expired = h.expiresAt && h.expiresAt <= now;
    let statusTag = `<span class="tag tag-green">Active</span>`;
    if (h.banned) statusTag = `<span class="tag tag-red">Banned</span>`;
    else if (expired) statusTag = `<span class="tag tag-amber">Expired</span>`;

    const roleTag = h.role === 'admin'
      ? `<span class="tag tag-blue">Admin</span>`
      : `<span class="tag tag-neutral">Client</span>`;

    const secBadges = [
      h.deviceAssurance === 'tpm2' ? `<span class="tag tag-green" title="Hardware TPM 2.0 bound">TPM2</span>`
        : (h.deviceAssurance === 'dpapi' ? `<span class="tag tag-blue" title="Software DPAPI bound">DPAPI</span>` : ''),
      h.hasProof ? `<span class="tag tag-neutral" title="Hardware CPU+Disk proof bound">Proof</span>` : '',
      h.shadowBanned ? `<span class="tag tag-amber" title="Shadow-banned: receives decoy key">Shadow</span>` : ''
    ].filter(Boolean).join(' ');

    return `
      <tr>
        <td data-label="HWID">
          <div>
            <code class="truncate" title="${escapeHtml(h.hwid)}">${escapeHtml(h.hwid)}</code>
            <button class="mini-btn" onclick="copyText('${escapeHtml(h.hwid)}')">Copy</button>
            ${secBadges ? `<div style="margin-top:4px;display:flex;gap:4px;flex-wrap:wrap;">${secBadges}</div>` : ''}
            ${h.note ? `<div class="muted text-xs">${escapeHtml(h.note)}</div>` : ''}
          </div>
        </td>
        <td data-label="Role">${roleTag}</td>
        <td data-label="Status">${statusTag}</td>
        <td data-label="Expires">
          <div>${escapeHtml(h.expiryText)} <span class="muted text-xs">(${escapeHtml(daysLeftText(h.expiresAt))})</span></div>
        </td>
        <td data-label="Last Login" class="muted text-xs">${h.lastLoginAt ? fmtDate(h.lastLoginAt) : 'Never'}</td>
        <td data-label="Actions">
          <div class="row-actions">
            <button class="btn btn-secondary btn-xs" onclick="openEditHwid(${h.id})">Edit</button>
            <button class="btn ${h.banned ? 'btn-secondary' : 'btn-danger'} btn-xs" onclick="toggleBanHwid(${h.id}, ${!h.banned})">${h.banned ? 'Unban' : 'Ban'}</button>
            <button class="btn btn-danger btn-xs" onclick="deleteHwid(${h.id}, '${escapeHtml(h.hwid)}')">Del</button>
          </div>
        </td>
      </tr>`;
  }).join('');
}

$('hwids-search').addEventListener('input', loadHwids);
$('hwids-filter').addEventListener('click', (e) => {
  const seg = e.target.closest('.seg');
  if (!seg) return;
  state.hwidFilter = seg.dataset.filter;
  document.querySelectorAll('#hwids-filter .seg').forEach(s => s.classList.toggle('active', s === seg));
  renderHwids();
});

// Blocked HWIDs
async function loadBlockedHwids() {
  const q = encodeURIComponent($('blocked-search').value.trim());
  state.blockedHwids = await api(`/api/admin/blocked-hwids?search=${q}`);
  if ($('nav-blocked-count')) $('nav-blocked-count').textContent = state.blockedHwids.length;
  renderBlockedHwids();
}

function renderBlockedHwids() {
  const tbody = $('blocked-tbody');
  if (!state.blockedHwids.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty-state"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><circle cx="12" cy="12" r="9"/><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"/></svg><div class="empty-title">No Blocked HWIDs</div><div class="empty-sub">Unauthorized HWIDs that attempt to log in or bypass checks will appear here automatically.</div></div></td></tr>`;
    return;
  }

  tbody.innerHTML = state.blockedHwids.map(b => `
    <tr>
      <td data-label="HWID">
        <div>
          <code class="truncate" title="${escapeHtml(b.hwid)}">${escapeHtml(b.hwid)}</code>
          <button class="mini-btn" onclick="copyText('${escapeHtml(b.hwid)}')">Copy</button>
        </div>
      </td>
      <td data-label="Attempted User">${escapeHtml(b.attemptedUser || '-')}</td>
      <td data-label="Block Reason"><span class="tag tag-red">${escapeHtml(b.reason || 'Unauthorized HWID')}</span></td>
      <td data-label="Attempts"><span class="mono-tag">${b.attemptCount}x</span></td>
      <td data-label="Last IP" class="muted text-xs">${escapeHtml(b.lastIp || '-')}</td>
      <td data-label="Blocked At" class="muted text-xs">${fmtDate(b.lastAttemptAt || b.blockedAt)}</td>
      <td data-label="Actions">
        <div class="row-actions">
          <button class="btn btn-secondary btn-xs" onclick="unblockHwid(${b.id}, false)">Unblock</button>
          <button class="btn btn-primary btn-xs" onclick="unblockHwid(${b.id}, true)">Unblock &amp; Append</button>
        </div>
      </td>
    </tr>
  `).join('');
}

window.unblockHwid = async (id, append) => {
  const b = state.blockedHwids.find(x => x.id === id);
  const ok = await confirmDialog({
    title: append ? 'Unblock & Append HWID' : 'Unblock HWID',
    warning: append
      ? 'This removes the server block and appends the HWID to the allowed list for 30 days.'
      : 'This removes the server block. Note: if whitelist-only is on, the HWID must still be appended in HWID Access.',
    message: `Proceed for HWID "${b ? b.hwid : id}"?`,
    confirmText: append ? 'Unblock & Append' : 'Unblock HWID',
    danger: false
  });
  if (!ok) return;
  try {
    await api(`/api/admin/blocked-hwids/${id}/unblock?append=${append}&appId=${state.activeAppId || 1}`, { method: 'POST' });
    toast(append ? 'HWID unblocked and appended (30d)' : 'HWID unblocked');
    await loadBlockedHwids();
    await loadOverview();
  } catch (err) {
    toast(err.message, 'err');
  }
};

$('blocked-search').addEventListener('input', loadBlockedHwids);
$('refresh-blocked-btn').addEventListener('click', loadBlockedHwids);

function openAddHwidModal() {
  const activeAppObj = state.apps.find(a => a.id === state.activeAppId);
  const roleOptions = state.role === 'admin'
    ? `<option value="client">Client (Safe Only)</option><option value="admin">Admin (Safe + Private)</option>`
    : `<option value="client">Client (Safe Only)</option>`;
  openModal(`Add Allowed HWID${activeAppObj ? ` — ${activeAppObj.appName}` : ''}`, `
    <form id="add-hwid-form" class="stack">
      <div class="field">
        <label>PC Hardware ID (HWID)</label>
        <input id="ah-hwid" type="text" required placeholder="e.g. a1b2c3d4-e5f6-..." />
      </div>
      <div class="field">
        <label>Role</label>
        <select id="ah-role">${roleOptions}</select>
      </div>
      <div class="field">
        <label>Duration (Days, 0 = Lifetime)</label>
        <div id="ah-presets" class="preset-row">
          <button type="button" class="preset-btn" data-days="1">1D</button>
          <button type="button" class="preset-btn" data-days="7">7D</button>
          <button type="button" class="preset-btn active" data-days="30">30D</button>
          <button type="button" class="preset-btn" data-days="90">90D</button>
          <button type="button" class="preset-btn" data-days="0">Lifetime</button>
        </div>
        <input id="ah-duration" type="number" min="0" value="30" required />
      </div>
      <div class="field">
        <label>Note / Name (Optional)</label>
        <input id="ah-note" type="text" placeholder="Buyer name or PC label" />
      </div>
      <button type="submit" class="btn btn-primary btn-full">Add HWID</button>
    </form>
  `);

  bindPresets('ah-presets', 'ah-duration');

  $('add-hwid-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/hwids', {
        method: 'POST',
        body: JSON.stringify({
          hwid: $('ah-hwid').value.trim(),
          role: $('ah-role').value,
          durationDays: parseInt($('ah-duration').value || '0', 10),
          note: $('ah-note').value.trim(),
          appId: state.activeAppId
        })
      });
      closeModal();
      toast('HWID added');
      if (state.tab === 'hwids') await loadHwids();
      else await loadOverview();
    } catch (err) {
      toast(err.message, 'err');
    }
  });
}

window.openEditHwid = (id) => {
  const h = state.hwids.find(x => x.id === id);
  if (!h) return;
  openModal('Edit HWID Entry', `
    <form id="edit-hwid-form" class="stack">
      <div class="field">
        <label>PC Hardware ID (HWID)</label>
        <input id="eh-hwid" type="text" required value="${escapeHtml(h.hwid)}" />
      </div>
      <div class="grid-2">
        <div class="field">
          <label>Role</label>
          <select id="eh-role">
            <option value="client" ${h.role === 'client' ? 'selected' : ''}>Client (Safe Only)</option>
            ${state.role === 'admin' || h.role === 'admin' ? `<option value="admin" ${h.role === 'admin' ? 'selected' : ''}>Admin (Safe + Private)</option>` : ''}
          </select>
        </div>
        <div class="field">
          <label>Add Days (${escapeHtml(h.expiryText)})</label>
          <input id="eh-add-days" type="number" value="0" />
        </div>
      </div>
      <div class="field">
        <label>Note</label>
        <input id="eh-note" type="text" value="${escapeHtml(h.note)}" />
      </div>
      <label class="check-row">
        <input id="eh-lifetime" type="checkbox" ${!h.expiresAt ? 'checked' : ''} />
        <span>Set Lifetime access</span>
      </label>
      <label class="check-row">
        <input id="eh-reset-proof" type="checkbox" />
        <span>Reset bound hardware proof (allow next login from a new PC/OS)</span>
      </label>
      <label class="check-row">
        <input id="eh-reset-device" type="checkbox" />
        <span>Reset bound TPM 2.0 device key</span>
      </label>
      ${state.role === 'admin' ? `<label class="check-row">
        <input id="eh-shadow-ban" type="checkbox" ${h.shadowBanned ? 'checked' : ''} />
        <span>Shadow-Ban (silently return decoy keys instead of explicit ban)</span>
      </label>` : ''}
      <button type="submit" class="btn btn-primary btn-full">Save Changes</button>
    </form>
  `);

  $('edit-hwid-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const addDays = parseInt($('eh-add-days').value || '0', 10);
      await api(`/api/admin/hwids/${id}`, {
        method: 'PUT',
        body: JSON.stringify({
          hwid: $('eh-hwid').value.trim(),
          role: $('eh-role').value,
          addDays: addDays !== 0 ? addDays : null,
          makeLifetime: $('eh-lifetime').checked,
          resetProof: $('eh-reset-proof').checked,
          resetDevice: $('eh-reset-device').checked,
          shadowBanned: $('eh-shadow-ban') ? $('eh-shadow-ban').checked : undefined,
          note: $('eh-note').value
        })
      });
      closeModal();
      toast('HWID updated');
      await loadHwids();
    } catch (err) {
      toast(err.message, 'err');
    }
  });
};

window.toggleBanHwid = async (id, banned) => {
  let banReason = '';
  if (banned) {
    const h = state.hwids.find(x => x.id === id);
    const reason = await promptBanReason(h ? (h.note || h.hwid) : '');
    if (reason === null) return;
    banReason = reason;
  }
  try {
    await api(`/api/admin/hwids/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ banned, banReason })
    });
    toast(banned ? 'HWID banned' : 'HWID unbanned');
    await loadHwids();
  } catch (err) { toast(err.message, 'err'); }
};

window.deleteHwid = async (id, hwid) => {
  const ok = await confirmDialog({
    title: 'Delete HWID',
    warning: 'This PC will immediately lose HWID authorization.',
    message: `Remove "${hwid}" from allowed HWIDs?`,
    confirmText: 'Delete HWID',
    danger: true
  });
  if (!ok) return;
  try {
    await api(`/api/admin/hwids/${id}`, { method: 'DELETE' });
    toast('HWID deleted');
    await loadHwids();
  } catch (err) { toast(err.message, 'err'); }
};

$('btn-add-hwid').addEventListener('click', openAddHwidModal);
$('quick-add-hwid').addEventListener('click', openAddHwidModal);

// Logs & Security Intel
async function loadLogs() {
  syncAppSelectors();
  state.logs = await api(`/api/admin/logs?limit=150&appId=${state.activeAppId}`);
  renderLogs();
  if (state.role === 'admin') {
    await Promise.all([loadWatermarks(), loadTamperEvents()]);
  }
}

async function loadWatermarks() {
  const q = encodeURIComponent($('watermark-search')?.value.trim() || '');
  state.watermarks = await api(`/api/admin/watermarks?q=${q}`);
  renderWatermarks();
}

function renderWatermarks() {
  const tbody = $('watermarks-tbody');
  if (!tbody) return;
  if (!state.watermarks.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="6"><div class="empty-state"><div class="empty-title">No Watermarks Recorded</div><div class="empty-sub">Delivered .so payloads and their EXWM leak-tracing canaries will appear here.</div></div></td></tr>`;
    return;
  }
  tbody.innerHTML = state.watermarks.map(w => `
    <tr>
      <td data-label="Issued" class="muted text-xs">${fmtDate(w.createdAt)}</td>
      <td data-label="Slot"><span class="mono-tag">slot_${w.slotId}</span></td>
      <td data-label="Subject"><strong>${escapeHtml(w.subject || '-')}</strong></td>
      <td data-label="HWID"><code class="truncate">${escapeHtml(w.hwid || '-')}</code></td>
      <td data-label="Canary"><code class="truncate" title="${escapeHtml(w.canary)}">${escapeHtml(w.canary)}</code> <button class="mini-btn" onclick="copyText('${escapeHtml(w.canary)}')">Copy</button></td>
      <td data-label="ELF SHA-256"><code class="truncate" title="${escapeHtml(w.elfSha256)}">${escapeHtml(w.elfSha256)}</code></td>
    </tr>
  `).join('');
}

async function loadTamperEvents() {
  state.tamperEvents = await api('/api/admin/tamper-events?limit=100');
  renderTamperEvents();
}

function renderTamperEvents() {
  const tbody = $('tamper-tbody');
  if (!tbody) return;
  if (!state.tamperEvents.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="6"><div class="empty-state"><div class="empty-title">No Tamper Alerts</div><div class="empty-sub">Runtime integrity / debugger / JIT tamper reports will appear here automatically.</div></div></td></tr>`;
    return;
  }
  tbody.innerHTML = state.tamperEvents.map(t => `
    <tr>
      <td data-label="Time" class="muted text-xs">${fmtDate(t.createdAt)}</td>
      <td data-label="Reason"><span class="tag tag-red">${escapeHtml(t.reason || 'tamper')}</span></td>
      <td data-label="Flags"><code>0x${(t.detailCode >>> 0).toString(16)}</code></td>
      <td data-label="IP" class="muted text-xs">${escapeHtml(t.ip || '-')}</td>
      <td data-label="HWID Hash"><code class="truncate" title="${escapeHtml(t.hwidHash)}">${escapeHtml(t.hwidHash || '-')}</code></td>
      <td data-label="Session"><code class="truncate">${escapeHtml(t.sessionId || '-')}</code></td>
    </tr>
  `).join('');
}

function renderLogs() {
  const q = $('logs-search').value.trim().toLowerCase();
  const filtered = q
    ? state.logs.filter(l =>
        (l.username || '').toLowerCase().includes(q) ||
        (l.action || '').toLowerCase().includes(q) ||
        (l.message || '').toLowerCase().includes(q) ||
        (l.ip || '').toLowerCase().includes(q) ||
        (l.hwid || '').toLowerCase().includes(q))
    : state.logs;

  const tbody = $('logs-tbody');
  if (!filtered.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty-state"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg><div class="empty-title">No Audit Logs Yet</div><div class="empty-sub">Authentication history will appear here once clients connect.</div></div></td></tr>`;
    return;
  }
  tbody.innerHTML = filtered.map(l => `
    <tr>
      <td data-label="Time" class="muted text-xs">${fmtDate(l.createdAt)}</td>
      <td data-label="Action"><code>${escapeHtml(l.action)}</code></td>
      <td data-label="Subject"><strong>${escapeHtml(l.username || 'N/A')}</strong></td>
      <td data-label="Status"><span class="tag ${l.success ? 'tag-green' : 'tag-red'}">${l.success ? 'Success' : 'Failed'}</span></td>
      <td data-label="Message">${escapeHtml(l.message)}</td>
      <td data-label="IP" class="muted text-xs">${escapeHtml(l.ip)}</td>
      <td data-label="HWID"><code class="truncate">${escapeHtml(l.hwid || '-')}</code></td>
    </tr>
  `).join('');
}

$('logs-search').addEventListener('input', renderLogs);
$('refresh-logs-btn').addEventListener('click', loadLogs);
$('watermark-search')?.addEventListener('input', loadWatermarks);
$('refresh-watermarks-btn')?.addEventListener('click', loadWatermarks);
$('refresh-tamper-btn')?.addEventListener('click', loadTamperEvents);
$('clear-logs-btn').addEventListener('click', async () => {
  const ok = await confirmDialog({
    title: 'Clear Audit Logs',
    warning: 'All recorded login and activation history will be erased.',
    message: 'Do you want to clear all authentication logs?',
    confirmText: 'Clear Logs',
    danger: true
  });
  if (!ok) return;
  await api('/api/admin/logs', { method: 'DELETE' });
  toast('Audit logs cleared');
  await loadLogs();
});

// Settings
$('app-settings-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/admin/settings', {
      method: 'PUT',
      body: JSON.stringify({
        appName: $('set-app-name').value.trim(),
        version: $('set-version').value.trim(),
        discordWebhook: $('set-webhook').value.trim(),
        maintenanceMessage: $('set-maint-msg').value.trim(),
        maintenanceMode: $('set-maint-mode').checked,
        hwidLockDefault: $('set-hwid-default').checked,
        hwidWhitelistOnly: $('set-hwid-whitelist').checked,
        hwidStartupEnforce: $('set-hwid-startup').checked,
        autoDeleteOnHwidFail: $('set-hwid-autodel').checked
      })
    });
    toast('Settings saved');
    await loadOverview();
  } catch (err) {
    toast(err.message, 'err');
  }
});

$('regen-secret-btn').addEventListener('click', async () => {
  const ok = await confirmDialog({
    title: 'Rotate App Secret',
    warning: 'Existing client builds using the old secret will fail to connect until updated.',
    message: 'Generate a new App Secret now?',
    confirmText: 'Rotate Secret',
    danger: true
  });
  if (!ok) return;
  try {
    await api('/api/admin/settings/regenerate-secret', { method: 'POST' });
    toast('App Secret rotated');
    await loadOverview();
  } catch (err) {
    toast(err.message, 'err');
  }
});

$('admin-pass-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/admin/settings/password', {
      method: 'POST',
      body: JSON.stringify({
        newUsername: $('set-admin-user').value.trim(),
        currentPassword: $('set-curr-pass').value,
        newPassword: $('set-new-pass').value
      })
    });
    $('set-curr-pass').value = '';
    $('set-new-pass').value = '';
    toast('Admin credentials updated');
    await loadOverview();
  } catch (err) {
    toast(err.message, 'err');
  }
});

// Custom Clients (Applications + Resellers)
async function loadCustomClients() {
  const [apps, resellers] = await Promise.all([
    api('/api/admin/apps'),
    api('/api/admin/resellers')
  ]);
  state.apps = apps;
  state.resellers = resellers;
  if ($('nav-apps-count')) $('nav-apps-count').textContent = apps.length;
  syncAppSelectors();
  renderApps();
  renderResellers();
}

function renderApps() {
  const tbody = $('apps-tbody');
  if (!tbody) return;
  if (!state.apps.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="7"><div class="empty-state"><div class="empty-title">No Applications</div><div class="empty-sub">Create a custom client application to isolate users, keys, and resellers.</div></div></td></tr>`;
    return;
  }
  tbody.innerHTML = state.apps.map(a => `
    <tr>
      <td data-label="Application">
        <div>
          <strong>${escapeHtml(a.appName)}</strong>
          ${a.isDefault ? `<span class="tag tag-blue" style="margin-left:6px;">Default</span>` : ''}
        </div>
      </td>
      <td data-label="Owner ID"><code>${escapeHtml(a.ownerId)}</code> <button class="mini-btn" onclick="copyText('${escapeHtml(a.ownerId)}')">Copy</button></td>
      <td data-label="App Secret"><code class="truncate">${escapeHtml((a.appSecret || '').slice(0, 8))}••••${escapeHtml((a.appSecret || '').slice(-4))}</code> <button class="mini-btn" onclick="copyText('${escapeHtml(a.appSecret)}')">Copy</button></td>
      <td data-label="Version"><code>v${escapeHtml(a.version)}</code></td>
      <td data-label="Status"><span class="tag ${a.maintenanceMode ? 'tag-amber' : 'tag-green'}">${a.maintenanceMode ? 'Maintenance' : 'Active'}</span></td>
      <td data-label="Counts" class="muted text-xs">${a.totalUsers ?? 0} Users · ${a.unusedKeys ?? 0}/${a.totalKeys ?? 0} Keys · ${a.activeHwids ?? 0} HWIDs</td>
      <td data-label="Actions">
        <div class="row-actions">
          <button class="btn btn-primary btn-xs" onclick="openAppWorkspace(${a.id})">Open App</button>
          <button class="btn btn-secondary btn-xs" onclick="openAppCredsModal(${a.id})">Config</button>
          <button class="btn btn-secondary btn-xs" onclick="openEditAppModal(${a.id})">Edit</button>
          ${a.isDefault ? '' : `<button class="btn btn-danger btn-xs" onclick="deleteCustomApp(${a.id}, '${escapeHtml(a.appName)}')">Del</button>`}
        </div>
      </td>
    </tr>
  `).join('');
}

function renderResellers() {
  const tbody = $('resellers-tbody');
  if (!tbody) return;
  if (!state.resellers.length) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="6"><div class="empty-state"><div class="empty-title">No Resellers Yet</div><div class="empty-sub">Create a reseller account assigned to any Custom Client application.</div></div></td></tr>`;
    return;
  }
  tbody.innerHTML = state.resellers.map(r => `
    <tr>
      <td data-label="Reseller"><strong>${escapeHtml(r.username)}</strong></td>
      <td data-label="Application"><span class="tag tag-blue">${escapeHtml(r.appName || `App #${r.appId}`)}</span></td>
      <td data-label="Status"><span class="tag ${r.banned ? 'tag-red' : 'tag-green'}">${r.banned ? 'Banned' : 'Active'}</span></td>
      <td data-label="Note" class="muted text-xs">${escapeHtml(r.note || '-')}</td>
      <td data-label="Created" class="muted text-xs">${fmtDate(r.createdAt)}</td>
      <td data-label="Actions">
        <div class="row-actions">
          <button class="btn btn-secondary btn-xs" onclick="openEditResellerModal(${r.id})">Edit</button>
          <button class="btn ${r.banned ? 'btn-secondary' : 'btn-danger'} btn-xs" onclick="toggleBanReseller(${r.id}, ${!r.banned})">${r.banned ? 'Unban' : 'Ban'}</button>
          <button class="btn btn-danger btn-xs" onclick="deleteReseller(${r.id}, '${escapeHtml(r.username)}')">Del</button>
        </div>
      </td>
    </tr>
  `).join('');
}

window.openAppWorkspace = async (appId) => {
  state.activeAppId = appId;
  syncAppSelectors();
  await switchTab('users');
};

window.openAppCredsModal = (id) => {
  const a = state.apps.find(x => x.id === id);
  if (!a) return;
  const csharp = `public static api KeyAuthApp = new api(\n    name: "${a.appName}",\n    ownerid: "${a.ownerId}",\n    version: "${a.version}",\n    endpoint: "${window.location.origin}/api/v1"\n);`;
  openModal(`Application Config — ${a.appName}`, `
    <div class="stack">
      <div class="kv-list">
        <div class="kv-row"><span class="kv-k">Endpoint</span><div class="kv-v"><code>${escapeHtml(window.location.origin)}/api/v1</code></div></div>
        <div class="kv-row"><span class="kv-k">App Name</span><div class="kv-v"><code>${escapeHtml(a.appName)}</code> <button class="mini-btn" onclick="copyText('${escapeHtml(a.appName)}')">Copy</button></div></div>
        <div class="kv-row"><span class="kv-k">Owner ID</span><div class="kv-v"><code>${escapeHtml(a.ownerId)}</code> <button class="mini-btn" onclick="copyText('${escapeHtml(a.ownerId)}')">Copy</button></div></div>
        <div class="kv-row"><span class="kv-k">App Secret</span><div class="kv-v"><code class="truncate">${escapeHtml(a.appSecret)}</code> <button class="mini-btn" onclick="copyText('${escapeHtml(a.appSecret)}')">Copy</button></div></div>
      </div>
      <div class="field">
        <label>C# Client Snippet</label>
        <textarea rows="6" readonly style="font-family:'JetBrains Mono',monospace;font-size:12px;">${escapeHtml(csharp)}</textarea>
      </div>
      <div class="btn-group">
        <button type="button" class="btn btn-primary btn-sm" onclick="copyText(${JSON.stringify(csharp)})">Copy C# Config</button>
        <button type="button" class="btn btn-danger btn-sm" onclick="rotateCustomAppSecret(${a.id})">Rotate Secret</button>
      </div>
    </div>
  `);
};

window.rotateCustomAppSecret = async (id) => {
  try {
    await api(`/api/admin/apps/${id}/regenerate-secret`, { method: 'POST' });
    toast('Application secret rotated');
    closeModal();
    await loadCustomClients();
  } catch (err) { toast(err.message, 'err'); }
};

window.openEditAppModal = (id) => {
  const a = state.apps.find(x => x.id === id);
  if (!a) return;
  openModal(`Edit Application — ${a.appName}`, `
    <form id="edit-app-form" class="stack">
      <div class="grid-2">
        <div class="field">
          <label>Application Name</label>
          <input id="ea-name" type="text" value="${escapeHtml(a.appName)}" required />
        </div>
        <div class="field">
          <label>Version</label>
          <input id="ea-ver" type="text" value="${escapeHtml(a.version)}" required />
        </div>
      </div>
      <div class="field">
        <label>Discord Webhook (Optional)</label>
        <input id="ea-webhook" type="url" value="${escapeHtml(a.discordWebhook || '')}" placeholder="https://discord.com/api/webhooks/..." />
      </div>
      <div class="field">
        <label>Maintenance Notice</label>
        <input id="ea-maint-msg" type="text" value="${escapeHtml(a.maintenanceMessage || '')}" />
      </div>
      <label class="check-row">
        <input id="ea-maint" type="checkbox" ${a.maintenanceMode ? 'checked' : ''} />
        <span>Enable Maintenance Mode for this application</span>
      </label>
      <button type="submit" class="btn btn-primary btn-full">Save Application</button>
    </form>
  `);
  $('edit-app-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/admin/apps/${id}`, {
        method: 'PUT',
        body: JSON.stringify({
          appName: $('ea-name').value.trim(),
          version: $('ea-ver').value.trim(),
          discordWebhook: $('ea-webhook').value.trim(),
          maintenanceMessage: $('ea-maint-msg').value.trim(),
          maintenanceMode: $('ea-maint').checked
        })
      });
      closeModal();
      toast('Application updated');
      await loadCustomClients();
    } catch (err) { toast(err.message, 'err'); }
  });
};

window.deleteCustomApp = async (id, name) => {
  const ok = await confirmDialog({
    title: 'Delete Application',
    warning: 'All users, license keys, HWIDs, and resellers inside this application will be deleted permanently.',
    message: `Delete application "${name}"?`,
    confirmText: 'Delete Application',
    danger: true
  });
  if (!ok) return;
  try {
    await api(`/api/admin/apps/${id}`, { method: 'DELETE' });
    if (state.activeAppId === id) state.activeAppId = state.apps[0]?.id || 1;
    toast('Application deleted');
    await loadCustomClients();
  } catch (err) { toast(err.message, 'err'); }
};

function openCreateAppModal() {
  openModal('Create Custom Application', `
    <form id="create-app-form" class="stack">
      <div class="field">
        <label>Application Name</label>
        <input id="ca-name" type="text" required placeholder="e.g. ElysiumVIP" />
      </div>
      <div class="field">
        <label>Client Version</label>
        <input id="ca-ver" type="text" value="1.0" required />
      </div>
      <div class="field">
        <label>Discord Webhook (Optional)</label>
        <input id="ca-webhook" type="url" placeholder="Uses global webhook if blank" />
      </div>
      <button type="submit" class="btn btn-primary btn-full">Create Application</button>
    </form>
  `);
  $('create-app-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const created = await api('/api/admin/apps', {
        method: 'POST',
        body: JSON.stringify({
          appName: $('ca-name').value.trim(),
          version: $('ca-ver').value.trim(),
          discordWebhook: $('ca-webhook').value.trim()
        })
      });
      closeModal();
      state.activeAppId = created.id;
      toast(`Created application: ${created.appName}`);
      await loadCustomClients();
    } catch (err) { toast(err.message, 'err'); }
  });
}

function openCreateResellerModal() {
  if (!state.apps.length) { toast('Create an application first', 'err'); return; }
  const appOpts = state.apps.map(a => `<option value="${a.id}">${escapeHtml(a.appName)}</option>`).join('');
  openModal('Create Reseller Account', `
    <form id="create-reseller-form" class="stack">
      <div class="field">
        <label>Reseller Username</label>
        <input id="cr-user" type="text" required placeholder="e.g. reseller_john" />
      </div>
      <div class="field">
        <div class="field-top">
          <label>Password</label>
          <button type="button" id="cr-gen-pass" class="mini-btn">Generate</button>
        </div>
        <input id="cr-pass" type="text" required placeholder="Min 4 characters" />
      </div>
      <div class="field">
        <label>Assign Application</label>
        <select id="cr-app">${appOpts}</select>
      </div>
      <div class="field">
        <label>Note (Optional)</label>
        <input id="cr-note" type="text" placeholder="Reseller contact / plan" />
      </div>
      <button type="submit" class="btn btn-primary btn-full">Create Reseller</button>
    </form>
  `);
  $('cr-gen-pass').addEventListener('click', () => { $('cr-pass').value = randomPassword(10); });
  $('create-reseller-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/admin/resellers', {
        method: 'POST',
        body: JSON.stringify({
          username: $('cr-user').value.trim(),
          password: $('cr-pass').value,
          appId: parseInt($('cr-app').value, 10),
          note: $('cr-note').value.trim()
        })
      });
      closeModal();
      toast('Reseller account created');
      await loadCustomClients();
    } catch (err) { toast(err.message, 'err'); }
  });
}

window.openEditResellerModal = (id) => {
  const r = state.resellers.find(x => x.id === id);
  if (!r) return;
  const appOpts = state.apps.map(a => `<option value="${a.id}" ${a.id === r.appId ? 'selected' : ''}>${escapeHtml(a.appName)}</option>`).join('');
  openModal(`Edit Reseller — ${r.username}`, `
    <form id="edit-reseller-form" class="stack">
      <div class="field">
        <div class="field-top">
          <label>New Password (Optional)</label>
          <button type="button" id="er-gen-pass" class="mini-btn">Generate</button>
        </div>
        <input id="er-pass" type="text" placeholder="Leave blank to keep current" />
      </div>
      <div class="field">
        <label>Assigned Application</label>
        <select id="er-app">${appOpts}</select>
      </div>
      <div class="field">
        <label>Note</label>
        <input id="er-note" type="text" value="${escapeHtml(r.note || '')}" />
      </div>
      <button type="submit" class="btn btn-primary btn-full">Save Changes</button>
    </form>
  `);
  $('er-gen-pass').addEventListener('click', () => { $('er-pass').value = randomPassword(10); });
  $('edit-reseller-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api(`/api/admin/resellers/${id}`, {
        method: 'PUT',
        body: JSON.stringify({
          password: $('er-pass').value || null,
          appId: parseInt($('er-app').value, 10),
          note: $('er-note').value.trim()
        })
      });
      closeModal();
      toast('Reseller updated');
      await loadCustomClients();
    } catch (err) { toast(err.message, 'err'); }
  });
};

window.toggleBanReseller = async (id, banned) => {
  try {
    await api(`/api/admin/resellers/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ banned })
    });
    toast(banned ? 'Reseller banned' : 'Reseller unbanned');
    await loadCustomClients();
  } catch (err) { toast(err.message, 'err'); }
};

window.deleteReseller = async (id, name) => {
  const ok = await confirmDialog({
    title: 'Delete Reseller',
    warning: 'This reseller will immediately lose dashboard access.',
    message: `Remove reseller "${name}"?`,
    confirmText: 'Delete Reseller',
    danger: true
  });
  if (!ok) return;
  try {
    await api(`/api/admin/resellers/${id}`, { method: 'DELETE' });
    toast('Reseller deleted');
    await loadCustomClients();
  } catch (err) { toast(err.message, 'err'); }
};

$('btn-new-app')?.addEventListener('click', openCreateAppModal);
$('btn-new-reseller')?.addEventListener('click', openCreateResellerModal);

['users-app-select', 'keys-app-select', 'hwids-app-select', 'logs-app-select'].forEach(selId => {
  const sel = $(selId);
  if (!sel) return;
  sel.addEventListener('change', async () => {
    state.activeAppId = parseInt(sel.value, 10) || 1;
    syncAppSelectors();
    if (state.tab === 'users') await loadUsers();
    else if (state.tab === 'keys') await loadKeys();
    else if (state.tab === 'hwids') await loadHwids();
    else if (state.tab === 'logs') await loadLogs();
  });
});

boot();

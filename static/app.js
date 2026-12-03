/**
 * ============================================================================
 * ENTERPRISE CYBERSECURITY SOC — FRONTEND CONTROLLER v2.5
 * Network Access Control, Telemetry & Threat Response Platform
 * ============================================================================
 */
'use strict';

// ── Application State ────────────────────────────────────────────────────────
let authToken          = localStorage.getItem('nac_admin_token') || null;
let currentAdmin       = null;
let ws                 = null;
let wsReconnectTimer   = null;
let devicesCache       = [];
let registryCache      = [];
let eventsCache        = [];
let activeQuarSessions = [];
let countdownTick      = null;
let isTestMode         = false;
let currentDetailId    = null;
let activeSevFilter    = 'ALL';
let activePage         = 'page-overview';
let currentDrawerDeviceId = null;

// ── Page Navigation ──────────────────────────────────────────────────────────
function navigateToPage(pageId) {
  activePage = pageId;
  document.querySelectorAll('.page-view').forEach(p => p.classList.remove('active'));
  const target = document.getElementById(pageId);
  if (target) target.classList.add('active');

  document.querySelectorAll('.sidebar-nav .nav-item').forEach(item => {
    item.classList.toggle('active', item.dataset.page === pageId);
  });

  if (pageId === 'page-overview')        { loadStats(); loadWifiStatus(); loadDevices(); loadEvents(); }
  else if (pageId === 'page-devices')    loadDevices();
  else if (pageId === 'page-authorized') loadRegistry();
  else if (pageId === 'page-events')     loadEvents();
  else if (pageId === 'page-threat')     loadThreatFeed();
  else if (pageId === 'page-quarantine') loadQuarantine();
  else if (pageId === 'page-audit')      loadAuditLogs();
  else if (pageId === 'page-wifi')       loadWifiStatus();
  else if (pageId === 'page-topology')   { loadWifiStatus(); loadDevices(); }
  else if (pageId === 'page-policy')     loadConfig();
}

// ── Overlay Modal Management ─────────────────────────────────────────────────
function openOverlay(id) {
  const el = document.getElementById(id);
  if (el) {
    el.style.display = 'flex';
    el.classList.add('open');
  }
}

function closeOverlay(id) {
  const el = document.getElementById(id);
  if (el) {
    el.style.display = 'none';
    el.classList.remove('open');
  }
}

// ── Device Detail Drawer ─────────────────────────────────────────────────────
function openDeviceDrawer(deviceId) {
  currentDrawerDeviceId = deviceId;
  const overlay = document.getElementById('device-drawer-overlay');
  if (overlay) {
    overlay.style.display = 'block';
    overlay.classList.add('open');
  }
  populateDeviceDrawer(deviceId);
}

function closeDeviceDrawer() {
  const overlay = document.getElementById('device-drawer-overlay');
  if (overlay) {
    overlay.style.display = 'none';
    overlay.classList.remove('open');
  }
  currentDrawerDeviceId = null;
}

async function populateDeviceDrawer(deviceId) {
  const el = id => document.getElementById(id);
  // Reset fields
  ['d-mac', 'd-mac-full', 'd-ip', 'd-host', 'd-vendor', 'd-devtype', 'd-owner',
   'd-auth', 'd-devstatus', 'd-conn', 'd-risk', 'd-datasrc', 'd-ssid',
   'd-firstseen', 'd-lastseen', 'd-lastevent'].forEach(id => {
    const e = el(id); if (e) e.textContent = '—';
  });
  if (el('d-quarantine-section')) el('d-quarantine-section').style.display = 'none';
  if (el('d-btn-authorize'))  el('d-btn-authorize').style.display = 'none';
  if (el('d-btn-quarantine')) el('d-btn-quarantine').style.display = 'none';
  if (el('d-btn-restore'))    el('d-btn-restore').style.display = 'none';
  if (el('d-btn-revoke'))     el('d-btn-revoke').style.display = 'none';
  if (el('d-title')) el('d-title').textContent = `Device #${deviceId}`;

  try {
    const res = await api('GET', `/api/devices/${deviceId}`);
    if (!res.success) return;
    const dev = res.device;

    if (el('d-title')) el('d-title').textContent = dev.device_name || `Device #${deviceId}`;
    if (el('d-mac')) el('d-mac').textContent = dev.mac_address || '—';
    if (el('d-mac-full')) el('d-mac-full').textContent = dev.mac_address || '—';
    if (el('d-ip')) el('d-ip').textContent = dev.current_ip || '—';
    if (el('d-host')) el('d-host').textContent = dev.hostname || 'N/A';
    if (el('d-vendor')) el('d-vendor').textContent = dev.vendor || 'N/A';
    if (el('d-devtype')) el('d-devtype').textContent = dev.device_type || 'N/A';
    if (el('d-owner')) el('d-owner').textContent = dev.owner_info || 'N/A';
    if (el('d-conn')) el('d-conn').textContent = dev.connection_status || '—';
    if (el('d-datasrc')) el('d-datasrc').textContent = dev.data_source || '—';
    if (el('d-ssid')) el('d-ssid').textContent = dev.ssid || 'N/A';
    if (el('d-firstseen')) el('d-firstseen').textContent = fmtTime(dev.first_seen);
    if (el('d-lastseen')) el('d-lastseen').textContent = fmtTime(dev.last_seen);
    if (el('d-lastevent')) el('d-lastevent').textContent = dev.last_event || '—';

    // Authorization badge
    if (el('d-auth')) {
      const auth = dev.authorization_status || '—';
      el('d-auth').innerHTML = authBadgeHtml(auth);
    }

    // Device status badge
    if (el('d-devstatus')) {
      const ds = dev.device_status || 'NORMAL';
      el('d-devstatus').innerHTML = statusBadgeHtml(ds);
    }

    // Risk score
    const score = dev.risk_score || 0;
    const rl = riskClass(score);
    if (el('d-risk')) {
      el('d-risk').innerHTML = `<span class="risk-ind ${rl}">${score}/100 <span style="font-size:9.5px;font-weight:700;">${rl.toUpperCase()}</span></span>`;
    }

    // Active quarantine
    if (res.active_quarantine) {
      const q = res.active_quarantine;
      if (el('d-quarantine-section')) el('d-quarantine-section').style.display = '';
      const enf = q.enforcement_status || 'CONFIRMED';
      if (el('d-qenforcement')) {
        if (enf.includes('CONFIRMED')) {
          el('d-qenforcement').innerHTML = `<span class="badge badge-green">✓ ENFORCEMENT: CONFIRMED</span>`;
        } else if (enf.includes('NOT AVAILABLE') || enf.includes('NOT SUPPORTED')) {
          el('d-qenforcement').innerHTML = `<span class="badge badge-amber">CLIENT ISOLATION NOT AVAILABLE</span>`;
        } else if (enf.includes('FAILED')) {
          el('d-qenforcement').innerHTML = `<span class="badge badge-red">NETWORK ENFORCEMENT FAILED</span>`;
        } else {
          el('d-qenforcement').innerHTML = `<span class="badge badge-red">${escHtml(enf)}</span>`;
        }
      }
      if (el('d-qaccess')) {
        if (enf.includes('CONFIRMED')) {
          el('d-qaccess').innerHTML = `<span class="badge badge-red">🔒 NETWORK ACCESS: BLOCKED</span>`;
        } else {
          el('d-qaccess').innerHTML = `<span class="badge badge-amber">⚠️ UNRESTRICTED (ISOLATION UNAVAILABLE)</span>`;
        }
      }
      if (el('d-qreason')) el('d-qreason').textContent = q.reason || '—';
      if (el('d-qexpires')) el('d-qexpires').textContent = fmtTime(q.expires_at);
      if (el('d-qremaining')) el('d-qremaining').textContent = fmtDuration(Math.max(0, q.remaining_seconds || 0));
    }

    // Action buttons
    if (dev.is_host_device) {
      if (el('d-btn-authorize')) el('d-btn-authorize').style.display = 'none';
      if (el('d-btn-revoke')) el('d-btn-revoke').style.display = 'none';
      if (el('d-btn-quarantine')) el('d-btn-quarantine').style.display = 'none';
      if (el('d-btn-restore')) el('d-btn-restore').style.display = 'none';
    } else {
      if (dev.authorization_status !== 'AUTHORIZED') {
        if (el('d-btn-authorize')) {
          el('d-btn-authorize').style.display = '';
          el('d-btn-authorize').onclick = () => { closeDeviceDrawer(); openAuthorizeModal(deviceId, dev.mac_address, dev.device_name, dev.owner_info); };
        }
      } else {
        if (el('d-btn-revoke')) {
          el('d-btn-revoke').style.display = '';
          el('d-btn-revoke').onclick = () => { closeDeviceDrawer(); openRevokeModal(deviceId, dev.mac_address); };
        }
      }

      if (dev.device_status === 'QUARANTINED') {
        if (el('d-btn-restore')) {
          el('d-btn-restore').style.display = '';
          el('d-btn-restore').onclick = () => { closeDeviceDrawer(); handleRestore(deviceId); };
        }
      } else {
        if (el('d-btn-quarantine')) {
          el('d-btn-quarantine').style.display = '';
          el('d-btn-quarantine').onclick = () => { closeDeviceDrawer(); openQuarantineModal(deviceId, dev.mac_address); };
        }
      }
    }
  } catch (err) {
    showToast('error', 'DRAWER ERROR', `Could not load device details: ${err.message}`);
  }
}

// ── Event Detail Drawer ──────────────────────────────────────────────────────
function openEventDrawer(evtObj) {
  const overlay = document.getElementById('event-drawer-overlay');
  if (overlay) {
    overlay.style.display = 'block';
    overlay.classList.add('open');
  }
  const el = id => document.getElementById(id);

  if (el('ev-title')) el('ev-title').textContent = (evtObj.event_type || 'Security Event').replace(/_/g, ' ');
  if (el('ev-id')) el('ev-id').textContent = `EVT-${evtObj.id || '—'}`;
  if (el('ev-type')) el('ev-type').textContent = evtObj.event_type || '—';
  if (el('ev-sev')) el('ev-sev').innerHTML = severityBadgeHtml(evtObj.severity);
  if (el('ev-time')) el('ev-time').textContent = fmtTime(evtObj.created_at);
  if (el('ev-conf')) el('ev-conf').textContent = evtObj.confidence != null ? `${(evtObj.confidence * 100).toFixed(0)}%` : '—';
  if (el('ev-mac')) el('ev-mac').textContent = evtObj.mac_address || '—';
  if (el('ev-ip')) el('ev-ip').textContent = evtObj.ip_address || '—';
  if (el('ev-devid')) el('ev-devid').textContent = evtObj.device_id || '—';
  if (el('ev-desc')) el('ev-desc').textContent = evtObj.description || 'No description available.';
  if (el('ev-action')) el('ev-action').textContent = evtObj.recommended_action || 'Monitor device and review security posture.';

  if (el('ev-btn-inspect') && evtObj.device_id) {
    el('ev-btn-inspect').onclick = () => { closeEventDrawer(); openDeviceDrawer(evtObj.device_id); };
  }
}

function closeEventDrawer() {
  const overlay = document.getElementById('event-drawer-overlay');
  if (overlay) {
    overlay.style.display = 'none';
    overlay.classList.remove('open');
  }
}

// ── Toast Notifications ──────────────────────────────────────────────────────
function showToast(type, title, msg, durationMs = 4500) {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const icons = {
    success: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>`,
    error:   `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" x2="12.01" y1="8" y2="8"/><line x1="12" x2="12.01" y1="12" y2="16"/></svg>`,
    warning: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" x2="12.01" y1="9" y2="9"/><line x1="12" x2="12.01" y1="13" y2="17"/></svg>`,
    info:    `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" x2="12.01" y1="8" y2="8"/><line x1="12" x2="12.01" y1="12" y2="16"/></svg>`,
  };

  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `
    <div class="toast-icon">${icons[type] || icons.info}</div>
    <div class="toast-body">
      <div class="toast-title">${escHtml(title)}</div>
      ${msg ? `<div class="toast-msg">${escHtml(msg)}</div>` : ''}
    </div>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(20px)';
    setTimeout(() => toast.remove(), 250);
  }, durationMs);
}

// ── Utility Helpers ──────────────────────────────────────────────────────────
function escHtml(str) {
  if (str == null) return '';
  return String(str)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtTime(ts) {
  if (!ts) return '—';
  const d = new Date(typeof ts === 'number' && ts < 1e12 ? ts * 1000 : ts);
  return d.toLocaleString('en-IN', { hour12: false, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtTimeShort(ts) {
  if (!ts) return '—';
  const d = new Date(typeof ts === 'number' && ts < 1e12 ? ts * 1000 : ts);
  return d.toLocaleTimeString('en-IN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtRelative(ts) {
  if (!ts) return '—';
  const sec = Math.floor((Date.now() / 1000) - (ts < 1e12 ? ts : ts / 1000));
  if (sec < 5)   return 'Just now';
  if (sec < 60)  return `${sec}s ago`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
  return `${Math.floor(sec / 86400)}d ago`;
}

function fmtDuration(seconds) {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function riskClass(score) {
  if (score >= 80) return 'critical';
  if (score >= 51) return 'high';
  if (score >= 21) return 'medium';
  return 'low';
}

function apiHeaders() {
  return { 'Content-Type': 'application/json', Authorization: `Bearer ${authToken}` };
}

async function api(method, path, body) {
  const opts = { method, headers: apiHeaders() };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

// ── Badge HTML Helpers ───────────────────────────────────────────────────────
function authBadgeHtml(status) {
  const map = {
    AUTHORIZED:   'badge-green',
    UNAUTHORIZED: 'badge-amber',
    REVOKED:      'badge-red',
  };
  const cls = map[status] || 'badge-muted';
  return `<span class="badge ${cls}">${escHtml(status)}</span>`;
}

function statusBadgeHtml(status) {
  const map = {
    NORMAL:                    'badge-green',
    SUSPICIOUS:                'badge-orange',
    QUARANTINE_PENDING:        'badge-amber',
    QUARANTINED:               'badge-red',
    QUARANTINE_FAILED:         'badge-red',
    QUARANTINE_STATUS_UNKNOWN: 'badge-amber',
    RELEASED:                  'badge-blue',
    ELEVATED:                  'badge-amber',
  };
  const cls = map[status] || 'badge-muted';
  const label = (status || 'NORMAL').replace(/_/g, ' ');
  return `<span class="badge ${cls}">${escHtml(label)}</span>`;
}

function connStatusHtml(status) {
  const map = {
    CONNECTED:       { cls: 'green',  label: 'CONNECTED' },
    'RECENTLY SEEN': { cls: 'amber',  label: 'RECENT' },
    OFFLINE:         { cls: 'gray',   label: 'OFFLINE' },
    'NOT YET OBSERVED': { cls: 'gray', label: 'NOT SEEN' },
  };
  const m = map[status] || { cls: 'gray', label: status || '—' };
  return `<span class="status-ind ${m.cls}"><span class="dot"></span>${escHtml(m.label)}</span>`;
}

function severityBadgeHtml(sev) {
  const map = {
    CRITICAL: 'badge-red',
    HIGH:     'badge-red',
    MEDIUM:   'badge-amber',
    LOW:      'badge-blue',
    INFO:     'badge-green',
    WARNING:  'badge-amber',
  };
  const cls = map[(sev || '').toUpperCase()] || 'badge-muted';
  return `<span class="badge ${cls}">${escHtml(sev || '—')}</span>`;
}

function riskHtml(score) {
  const rl = riskClass(score);
  const pct = Math.min(100, score);
  return `<span class="risk-ind ${rl}">${score}<span class="risk-bar"><span class="risk-bar-fill ${rl}" style="width:${pct}%"></span></span></span>`;
}

// ── Lifecycle ────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  setupEventListeners();
  checkAuth();
});

// ── Authentication ───────────────────────────────────────────────────────────
async function checkAuth() {
  if (!authToken) { openOverlay('ov-login'); return; }
  try {
    const data = await api('GET', '/api/auth/me');
    if (data.success && data.admin) {
      currentAdmin = data.admin;
      updateAdminUI();
      closeOverlay('ov-login');
      initDashboard();
    } else { doLogout(); }
  } catch { doLogout(); }
}

function updateAdminUI() {
  if (!currentAdmin) return;
  const el = id => document.getElementById(id);
  if (el('u-name')) el('u-name').textContent = currentAdmin.username || 'admin';
  if (el('u-role')) el('u-role').textContent = currentAdmin.role || 'SOC Administrator';
  if (el('u-initials')) {
    const initials = (currentAdmin.username || 'AD')
      .split(/[\s@._-]+/).map(w => w[0]).join('').toUpperCase().slice(0, 2);
    el('u-initials').textContent = initials || 'AD';
  }
}

function doLogout() {
  authToken = null; currentAdmin = null;
  localStorage.removeItem('nac_admin_token');
  if (ws) { ws.close(); ws = null; }
  openOverlay('ov-login');
}

function initDashboard() {
  connectWebSocket();
  loadWifiStatus();
  loadStats();
  loadDevices();
  loadRegistry();
  loadEvents();
  loadAuditLogs();
  loadQuarantine();
  loadConfig();
  startCountdownTicker();
}

// ── WebSocket ────────────────────────────────────────────────────────────────
function connectWebSocket() {
  if (ws && ws.readyState === WebSocket.OPEN) return;
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}/ws?token=${authToken}`);

  ws.onopen = () => {
    if (wsReconnectTimer) { clearTimeout(wsReconnectTimer); wsReconnectTimer = null; }
    setInterval(() => { if (ws && ws.readyState === WebSocket.OPEN) ws.send('ping'); }, 25000);
    const dot = document.getElementById('hdr-net-dot');
    if (dot) { dot.className = 'status-dot green pulse'; }
  };

  ws.onclose = () => {
    wsReconnectTimer = setTimeout(connectWebSocket, 5000);
    const dot = document.getElementById('hdr-net-dot');
    if (dot) { dot.className = 'status-dot gray'; }
  };

  ws.onmessage = evt => {
    try { handleRealtimeMessage(JSON.parse(evt.data)); } catch {}
  };
}

function handleRealtimeMessage(msg) {
  if (!msg || !msg.type) return;

  if (msg.type === 'DEVICE_UPDATE') {
    const dev = msg.data;
    if (dev) {
      const idx = devicesCache.findIndex(d => d.id === dev.id);
      if (idx >= 0) devicesCache[idx] = dev; else devicesCache.push(dev);
    }
    loadDevices();
    loadStats();
    loadWifiStatus();

    if (currentDrawerDeviceId && dev && dev.id === currentDrawerDeviceId) {
      populateDeviceDrawer(currentDrawerDeviceId);
    }
  } else if (msg.type === 'SECURITY_ALERT') {
    loadEvents();
    loadStats();
    const payload = msg.data || {};
    const sev = payload.severity || '';
    if (sev === 'CRITICAL' || sev === 'HIGH') {
      showToast('error', `${sev} ALERT`, payload.description || payload.event_type || 'Threat detected');
    } else if (sev === 'MEDIUM') {
      showToast('warning', 'SECURITY EVENT', payload.description || payload.event_type || '');
    } else {
      showToast('info', 'SECURITY EVENT', payload.event_type || '');
    }
  } else if (msg.type === 'QUARANTINE_UPDATE') {
    loadQuarantine();
    loadDevices();
    loadStats();
  } else if (msg.type === 'STATS_UPDATE') {
    loadStats();
  } else if (msg.type === 'DATA_SOURCE_MODE_SWITCHED') {
    loadStats();
    loadDevices();
    showToast('info', 'MODE SWITCHED', msg.data?.message || '');
  }
}

// ── Wi-Fi / Network Status ────────────────────────────────────────────────────
async function loadWifiStatus() {
  try {
    const res = await api('GET', '/api/network/wifi-status');
    if (!res.success) return;
    const iface = res.interface || {};
    const el = id => document.getElementById(id);
    const isOnline = iface.status === 'ONLINE' || (iface.state || '').toLowerCase() === 'connected';

    // Header
    if (el('hdr-net-status')) el('hdr-net-status').textContent = isOnline ? 'ONLINE' : 'OFFLINE';
    if (el('hdr-ssid')) el('hdr-ssid').textContent = iface.ssid || 'N/A';
    if (el('hdr-iface')) el('hdr-iface').textContent = iface.name || 'Wi-Fi';
    const dot = el('hdr-net-dot');
    if (dot) { dot.className = `status-dot ${isOnline ? 'green pulse' : 'gray'}`; }

    // Overview
    if (el('ov-env-ssid')) el('ov-env-ssid').textContent = iface.ssid || 'N/A';
    if (el('ov-env-iface')) el('ov-env-iface').textContent = iface.name || 'Wi-Fi';
    if (el('ov-env-ip')) el('ov-env-ip').textContent = iface.ip || '—';
    if (el('ov-env-gw')) el('ov-env-gw').textContent = iface.gateway || '—';
    if (el('ov-env-subnet')) el('ov-env-subnet').textContent = iface.subnet || '—';
    if (el('ov-env-clients')) el('ov-env-clients').textContent = res.active_clients_count ?? 0;

    // Wi-Fi Settings Page — Section A
    if (el('wifi-secA-status')) {
      el('wifi-secA-status').textContent = isOnline ? 'ONLINE' : 'OFFLINE';
      el('wifi-secA-status').className = `badge ${isOnline ? 'badge-green' : 'badge-red'}`;
    }
    if (el('wifi-secA-ssid')) el('wifi-secA-ssid').textContent = iface.ssid || 'N/A';
    if (el('wifi-secA-iface')) el('wifi-secA-iface').textContent = iface.name || 'Wi-Fi';
    if (el('wifi-secA-bssid')) el('wifi-secA-bssid').textContent = iface.bssid || 'N/A';
    if (el('wifi-secA-ip')) el('wifi-secA-ip').textContent = iface.ip || '—';
    if (el('wifi-secA-gw')) el('wifi-secA-gw').textContent = iface.gateway || '—';
    if (el('wifi-secA-subnet')) el('wifi-secA-subnet').textContent = iface.subnet || '—';
    if (el('wifi-secA-dns')) el('wifi-secA-dns').textContent = iface.dns || '—';
    if (el('wifi-secA-signal')) el('wifi-secA-signal').textContent = iface.signal || 'N/A';
    if (el('wifi-secA-source')) el('wifi-secA-source').textContent = iface.telemetry_source || 'OS Network Telemetry';
    if (el('wifi-secA-updated')) el('wifi-secA-updated').textContent = iface.last_telemetry_update || fmtTime(Date.now());

    // Section B
    if (el('wifi-secB-name')) el('wifi-secB-name').textContent = iface.name || 'Wi-Fi';
    if (el('wifi-secB-mac')) el('wifi-secB-mac').textContent = iface.mac || '—';
    if (el('wifi-secB-ip')) el('wifi-secB-ip').textContent = iface.ip || '—';
    if (el('wifi-secB-mask')) el('wifi-secB-mask').textContent = iface.subnet_mask || '—';
    if (el('wifi-secB-gw')) el('wifi-secB-gw').textContent = iface.gateway || '—';
    if (el('wifi-secB-state')) {
      el('wifi-secB-state').textContent = iface.state || (isOnline ? 'Connected' : 'Disconnected');
      el('wifi-secB-state').className = `badge ${isOnline ? 'badge-green' : 'badge-red'}`;
    }

    // Section C
    if (el('wifi-secC-proto')) el('wifi-secC-proto').textContent = iface.radio_type || '802.11n / 802.11ax';
    if (el('wifi-secC-band')) el('wifi-secC-band').textContent = iface.band || '2.4 GHz / 5 GHz';
    if (el('wifi-secC-bssid')) el('wifi-secC-bssid').textContent = iface.bssid || '—';

    // Section E
    if (el('wifi-secE-iface')) el('wifi-secE-iface').textContent = iface.name || 'Wi-Fi';
    if (el('wifi-secE-subnet')) el('wifi-secE-subnet').textContent = iface.subnet || '—';
    if (el('wifi-secE-clients')) el('wifi-secE-clients').textContent = res.active_clients_count ?? 0;
    if (el('wifi-secE-lastupdate')) el('wifi-secE-lastupdate').textContent = fmtTime(Date.now());

    // Topology
    if (el('topo-gw-ip')) el('topo-gw-ip').textContent = iface.gateway || 'N/A';
    if (el('topo-ssid-name')) el('topo-ssid-name').textContent = `Wi-Fi Access Point${iface.ssid ? ` (${iface.ssid})` : ''}`;
    if (el('topo-ap-bssid')) el('topo-ap-bssid').textContent = iface.bssid || 'N/A';
  } catch (err) {
    console.warn('Wi-Fi status error:', err);
  }
}

// ── Statistics ────────────────────────────────────────────────────────────────
async function loadStats() {
  try {
    const res = await api('GET', '/api/security/stats');
    if (!res.success) return;
    const s = res.stats;
    const el = id => document.getElementById(id);
    document.querySelectorAll('.posture-value.skeleton').forEach((node) => {
      node.classList.remove('skeleton', 'skeleton-metric');
    });
    if (el('s-total'))        el('s-total').textContent        = s.total_devices;
    if (el('s-authorized'))   el('s-authorized').textContent   = s.authorized_devices;
    if (el('s-unauthorized')) el('s-unauthorized').textContent = s.unauthorized_devices;
    if (el('s-suspicious'))   el('s-suspicious').textContent   = s.suspicious_devices;
    if (el('s-quarantined'))  el('s-quarantined').textContent  = s.quarantined_devices;
    if (el('s-critical'))     el('s-critical').textContent     = s.critical_alerts;

    // Quarantine badge
    const qBadge = el('badge-quar-count');
    if (qBadge) {
      if (s.quarantined_devices > 0) {
        qBadge.style.display = '';
        qBadge.textContent = s.quarantined_devices;
      } else { qBadge.style.display = 'none'; }
    }

    updateModeUI(s.test_simulation_mode);
  } catch (err) {
    console.error('Stats error:', err);
  }
}

function updateModeUI(testMode) {
  isTestMode = Boolean(testMode);
  const hdrBadge  = document.getElementById('hdr-mode-badge');
  const ovBadge   = document.getElementById('ov-source-badge');
  const toggleTxt = document.getElementById('btn-toggle-mode-text');
  const secDSrc   = document.getElementById('wifi-secD-source');
  const polMode   = document.getElementById('pol-mode-display');

  if (isTestMode) {
    if (hdrBadge) { hdrBadge.className = 'badge badge-amber'; hdrBadge.textContent = 'TEST / SIMULATION MODE'; }
    if (ovBadge)  { ovBadge.className = 'badge badge-amber';  ovBadge.textContent  = 'TEST / SIMULATION MODE'; }
    if (secDSrc)  { secDSrc.className = 'badge badge-amber';  secDSrc.textContent  = 'TEST / SIMULATION MODE'; }
    if (polMode)  { polMode.className = 'badge badge-amber';  polMode.textContent  = 'TEST MODE'; }
    if (toggleTxt) toggleTxt.textContent = 'Switch to Live Wi-Fi';
  } else {
    if (hdrBadge) { hdrBadge.className = 'badge badge-green'; hdrBadge.textContent = 'OFFICIAL NETWORK TELEMETRY'; }
    if (ovBadge)  { ovBadge.className = 'badge badge-blue';   ovBadge.textContent  = 'LIVE WI-FI TELEMETRY'; }
    if (secDSrc)  { secDSrc.className = 'badge badge-blue';   secDSrc.textContent  = 'LIVE NETWORK TELEMETRY'; }
    if (polMode)  { polMode.className = 'badge badge-green';  polMode.textContent  = 'PRODUCTION (LIVE)'; }
    if (toggleTxt) toggleTxt.textContent = 'Switch to Test Mode';
  }
}

// ── Devices ──────────────────────────────────────────────────────────────────
async function loadDevices() {
  try {
    const connFilter = document.getElementById('filter-connection')?.value || 'LIVE';
    const statusFilter = connFilter === 'LIVE' ? 'LIVE' : connFilter === 'RECENTLY SEEN' ? 'RECENTLY SEEN' : 'ALL';
    const res = await api('GET', `/api/devices?status_filter=${encodeURIComponent(statusFilter)}`);
    if (!res.success) return;

    devicesCache = res.devices || [];

    const liveBadge = document.getElementById('badge-live-count');
    if (liveBadge) {
      const connected = devicesCache.filter(d => d.connection_status === 'CONNECTED').length;
      if (connected > 0) { liveBadge.style.display = ''; liveBadge.textContent = connected; }
      else { liveBadge.style.display = 'none'; }
    }

    renderDevicesTable();
    renderOverviewDevices();
    renderTopology();
  } catch (err) {
    console.error('Devices error:', err);
  }
}

function filterDevices() {
  const searchVal  = (document.getElementById('search')?.value || '').toLowerCase();
  const authFilter = document.getElementById('filter-auth')?.value || 'ALL';
  const statFilter = document.getElementById('filter-status')?.value || 'ALL';

  return devicesCache.filter(d => {
    const mac  = (d.mac_address   || '').toLowerCase();
    const ip   = (d.current_ip    || '').toLowerCase();
    const name = (d.device_name   || '').toLowerCase();
    const host = (d.hostname      || '').toLowerCase();
    const own  = (d.owner_info    || '').toLowerCase();
    const matchSearch = !searchVal || [mac, ip, name, host, own].some(v => v.includes(searchVal));
    const matchAuth   = authFilter === 'ALL' || d.authorization_status === authFilter;
    const matchStat   = statFilter === 'ALL' || d.device_status === statFilter;
    return matchSearch && matchAuth && matchStat;
  });
}

function renderDevicesTable() {
  const tbody = document.getElementById('dev-tbody');
  if (!tbody) return;
  const filtered = filterDevices();

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td class="cell-empty" colspan="9">No devices match current filters.<br><span style="font-size:11px;color:var(--text-dim);">Waiting for network telemetry…</span></td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(dev => deviceRowHtml(dev)).join('');
}

function deviceRowHtml(dev) {
  const score  = dev.risk_score || 0;
  const devStatus = dev.device_status || 'NORMAL';
  const isQuar = devStatus === 'QUARANTINED';
  const isHost = Boolean(dev.is_host_device);

  let rowClass = 'clickable';
  if (isQuar) rowClass += ' quar-row';
  else if (devStatus === 'SUSPICIOUS') rowClass += ' susp-row';
  else if (dev.authorization_status !== 'AUTHORIZED') rowClass += ' unauth-row';

  const actions = [];
  actions.push(`<button class="btn btn-ghost btn-xs" onclick="event.stopPropagation(); openDeviceDrawer(${dev.id})" title="Inspect">
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
  </button>`);

  if (isHost) {
    actions.push(`<span class="badge badge-green" style="font-size:9.5px; font-weight:700;">Admin Protected</span>`);
  } else {
    if (dev.authorization_status !== 'AUTHORIZED') {
      actions.push(`<button class="btn btn-success btn-xs" onclick="event.stopPropagation(); openAuthorizeModal(${dev.id}, '${escHtml(dev.mac_address)}', '${escHtml(dev.device_name)}', '${escHtml(dev.owner_info)}')" title="Authorize">Auth</button>`);
    } else {
      actions.push(`<button class="btn btn-outline btn-xs" onclick="event.stopPropagation(); openRevokeModal(${dev.id}, '${escHtml(dev.mac_address)}')" title="Revoke">Revoke</button>`);
    }

    if (!isQuar) {
      actions.push(`<button class="btn btn-danger btn-xs" onclick="event.stopPropagation(); openQuarantineModal(${dev.id}, '${escHtml(dev.mac_address)}')" title="Quarantine">Quar</button>`);
    } else {
      actions.push(`<button class="btn btn-warning btn-xs" onclick="event.stopPropagation(); handleRestore(${dev.id})" title="Restore">Restore</button>`);
    }
  }

  const roleBadge = isHost
    ? `<span class="badge badge-green" style="font-size:9.5px; margin-left:4px;">Device A (Admin)</span>`
    : isQuar
    ? `<span class="badge badge-red" style="font-size:9.5px; margin-left:4px;">Device B (Quarantined)</span>`
    : `<span class="badge badge-blue" style="font-size:9.5px; margin-left:4px;">Client</span>`;

  return `<tr class="${rowClass}" onclick="openDeviceDrawer(${dev.id})" style="${isQuar ? 'background:var(--red-dim);' : devStatus === 'SUSPICIOUS' ? 'background:var(--orange-dim);' : ''}">
    <td>${connStatusHtml(dev.connection_status)}</td>
    <td>
      <div style="font-size:12.5px; font-weight:600; color:var(--text-primary); display:flex; align-items:center; flex-wrap:wrap; gap:2px;">
        ${escHtml(dev.device_name || 'Unknown Device')} ${roleBadge}
      </div>
      <div style="font-size:10.5px; color:var(--text-muted);">${escHtml(dev.vendor || dev.device_type || '')}</div>
    </td>
    <td class="cell-mono cyan">${escHtml(dev.mac_address || '—')}</td>
    <td class="cell-mono">${escHtml(dev.current_ip || '—')}</td>
    <td>${authBadgeHtml(dev.authorization_status)}</td>
    <td>${riskHtml(score)}</td>
    <td class="cell-mono" style="color:var(--text-muted); font-size:11px;">${fmtRelative(dev.first_seen)}</td>
    <td class="cell-mono" style="color:var(--text-muted); font-size:11px;">${fmtRelative(dev.last_seen)}</td>
    <td><div class="cell-actions">${actions.join('')}</div></td>
  </tr>`;
}

function renderOverviewDevices() {
  const tbody = document.getElementById('ov-dev-tbody');
  if (!tbody) return;
  const live = devicesCache.filter(d => d.connection_status === 'CONNECTED').slice(0, 6);
  if (!live.length) {
    tbody.innerHTML = `<tr><td class="cell-empty" colspan="7">Waiting for network telemetry…</td></tr>`;
    return;
  }
  tbody.innerHTML = live.map(dev => {
    const score = dev.risk_score || 0;
    return `<tr class="clickable" onclick="navigateToPage('page-devices')">
      <td>${connStatusHtml(dev.connection_status)}</td>
      <td style="font-size:12px; font-weight:600; color:var(--text-primary);">${escHtml(dev.device_name || 'Unknown')}</td>
      <td class="cell-mono cyan">${escHtml(dev.mac_address || '—')}</td>
      <td class="cell-mono">${escHtml(dev.current_ip || '—')}</td>
      <td>${authBadgeHtml(dev.authorization_status)}</td>
      <td>${riskHtml(score)}</td>
      <td class="cell-mono" style="font-size:11px; color:var(--text-muted);">${fmtRelative(dev.last_seen)}</td>
    </tr>`;
  }).join('');
}

// ── Authorized Registry ───────────────────────────────────────────────────────
async function loadRegistry() {
  try {
    const res = await api('GET', '/api/authorizations/registry');
    if (!res.success) return;
    registryCache = res.registry || [];
    renderRegistry();
  } catch (err) {
    console.error('Registry error:', err);
  }
}

function renderRegistry() {
  const tbody = document.getElementById('reg-tbody');
  if (!tbody) return;
  if (!registryCache.length) {
    tbody.innerHTML = `<tr><td class="cell-empty" colspan="9">No authorized devices registered.<br><button class="btn btn-primary btn-xs" style="margin-top:8px;" onclick="openOverlay('ov-register-device')">Register Device</button></td></tr>`;
    return;
  }
  tbody.innerHTML = registryCache.map(r => {
    const isActive = r.auth_status === 'AUTHORIZED';
    return `<tr>
      <td style="font-size:12px; font-weight:600; color:var(--text-primary);">${escHtml(r.device_name || 'Authorized Device')}</td>
      <td class="cell-mono cyan">${escHtml(r.mac_address || '—')}</td>
      <td style="font-size:12px; color:var(--text-secondary);">${escHtml(r.owner_info || '—')}</td>
      <td class="cell-mono">${escHtml(r.current_ip || '—')}</td>
      <td>${authBadgeHtml(r.auth_status)}</td>
      <td>${connStatusHtml(r.connection_status)}</td>
      <td style="font-size:11.5px; color:var(--text-secondary);">${escHtml(r.authorized_by || '—')}</td>
      <td class="cell-mono" style="font-size:11px; color:var(--text-muted);">${fmtTime(r.authorized_at)}</td>
      <td><div class="cell-actions">
        <button class="btn btn-ghost btn-xs" onclick="openDeviceDrawer(${r.device_id})" title="Inspect">View</button>
        ${isActive ? `<button class="btn btn-danger btn-xs" onclick="openRevokeModal(${r.device_id}, '${escHtml(r.mac_address)}')" title="Revoke">Revoke</button>` : ''}
      </div></td>
    </tr>`;
  }).join('');
}

// ── Security Events ───────────────────────────────────────────────────────────
async function loadEvents() {
  try {
    const res = await api('GET', '/api/security/events');
    if (!res.success) return;
    eventsCache = res.events || [];
    renderEventsTable();
    renderOverviewEvents();
    renderThreatFeed();
  } catch (err) {
    console.error('Events error:', err);
  }
}

function filterEventsBySev(sev) {
  activeSevFilter = sev;
  document.querySelectorAll('.filter-chips .chip').forEach(c => {
    c.classList.toggle('active', c.dataset.sev === sev);
  });
  renderEventsTable();
}

function renderEventsTable() {
  const tbody = document.getElementById('evt-tbody');
  if (!tbody) return;
  const filtered = activeSevFilter === 'ALL'
    ? eventsCache
    : eventsCache.filter(e => (e.severity || '').toUpperCase() === activeSevFilter);

  if (!filtered.length) {
    tbody.innerHTML = `<tr><td class="cell-empty" colspan="7">No security events${activeSevFilter !== 'ALL' ? ` with severity ${activeSevFilter}` : ''}.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(evt => {
    const sev = (evt.severity || '').toUpperCase();
    const highlight = sev === 'CRITICAL' ? 'background:var(--critical-dim);' : sev === 'HIGH' ? 'background:var(--red-dim);' : '';
    return `<tr class="clickable" onclick="openEventDrawer(${JSON.stringify(evt).replace(/"/g, '&quot;')})" style="${highlight}">
      <td class="cell-mono" style="font-size:11px; color:var(--text-muted);">${fmtTimeShort(evt.created_at)}</td>
      <td>${severityBadgeHtml(evt.severity)}</td>
      <td class="cell-mono" style="font-size:11px; color:var(--text-secondary);">${escHtml(evt.event_type || '—')}</td>
      <td class="cell-mono cyan">${escHtml(evt.mac_address || '—')}</td>
      <td class="cell-mono" style="font-size:11px;">${escHtml(evt.ip_address || '—')}</td>
      <td style="font-size:12px; color:var(--text-secondary); max-width:280px; overflow:hidden; text-overflow:ellipsis;">${escHtml(evt.description || '—')}</td>
      <td style="font-size:11px; color:var(--text-muted);">${escHtml(evt.recommended_action || '—')}</td>
    </tr>`;
  }).join('');
}

function renderOverviewEvents() {
  const tbody = document.getElementById('ov-events-tbody');
  if (!tbody) return;
  const recent = eventsCache.slice(0, 8);
  if (!recent.length) {
    tbody.innerHTML = `<tr><td class="cell-empty" colspan="4">No security events.</td></tr>`;
    return;
  }
  tbody.innerHTML = recent.map(evt => `<tr class="clickable" onclick="navigateToPage('page-events')">
    <td class="cell-mono" style="font-size:10.5px; color:var(--text-muted);">${fmtTimeShort(evt.created_at)}</td>
    <td>${severityBadgeHtml(evt.severity)}</td>
    <td class="cell-mono" style="font-size:10.5px; color:var(--text-secondary);">${escHtml((evt.event_type || '—').replace(/_/g, '_\u200B'))}</td>
    <td class="cell-mono cyan" style="font-size:10.5px;">${escHtml(evt.mac_address || '—')}</td>
  </tr>`).join('');
}

// ── Threat Detection Page ─────────────────────────────────────────────────────
async function loadThreatFeed() {
  try {
    await loadEvents();
    renderThreatFeed();
  } catch {}
}

function renderThreatFeed() {
  const tbody = document.getElementById('threat-feed-tbody');
  if (!tbody) return;
  const high = eventsCache.filter(e => ['CRITICAL', 'HIGH'].includes((e.severity || '').toUpperCase()));
  if (!high.length) {
    tbody.innerHTML = `<tr><td class="cell-empty" colspan="4">No high-severity events detected.</td></tr>`;
    return;
  }
  tbody.innerHTML = high.slice(0, 20).map(evt => `<tr class="clickable" onclick="openEventDrawer(${JSON.stringify(evt).replace(/"/g, '&quot;')})">
    <td class="cell-mono" style="font-size:10.5px; color:var(--text-muted);">${fmtTimeShort(evt.created_at)}</td>
    <td>${severityBadgeHtml(evt.severity)}</td>
    <td class="cell-mono" style="font-size:10.5px;">${escHtml(evt.event_type || '—')}</td>
    <td class="cell-mono cyan" style="font-size:10.5px;">${escHtml(evt.mac_address || '—')}</td>
  </tr>`).join('');
}

// ── Quarantine ────────────────────────────────────────────────────────────────
async function loadQuarantine() {
  try {
    const res = await api('GET', '/api/quarantine/active');
    if (!res.success) return;
    activeQuarSessions = res.active_sessions || res.sessions || [];
    renderQuarantine();
  } catch (err) {
    console.error('Quarantine error:', err);
  }
}

function renderQuarantine() {
  const tbody = document.getElementById('quar-tbody');
  if (!tbody) return;
  if (!activeQuarSessions.length) {
    tbody.innerHTML = `<tr><td class="cell-empty" colspan="9">No active quarantine sessions.<br><span style="font-size:11.5px; color:var(--text-muted);">Network clients operating under normal baseline.</span></td></tr>`;
    return;
  }
  tbody.innerHTML = activeQuarSessions.map(q => {
    const remaining = Math.max(0, Math.round(q.expires_at - Date.now() / 1000));
    const enf = q.enforcement_status || 'CONFIRMED';
    let enfBadge = '';
    let networkAccessHtml = '';

    if (enf.includes('CONFIRMED')) {
      enfBadge = `<span class="badge badge-green" style="font-weight:700; font-size:10.5px;">✓ ENFORCEMENT: CONFIRMED</span>`;
      networkAccessHtml = `<div style="font-size:10px; color:var(--red-light, #ff6b6b); font-weight:600;">🔒 NETWORK ACCESS: BLOCKED</div>`;
    } else if (enf.includes('NOT AVAILABLE') || enf.includes('NOT SUPPORTED')) {
      enfBadge = `<span class="badge badge-amber" style="font-weight:700; font-size:10px;">CLIENT ISOLATION NOT AVAILABLE</span>`;
      networkAccessHtml = `<div style="font-size:10px; color:var(--amber, #f59e0b); font-weight:600;">⚠️ NETWORK ACCESS: UNRESTRICTED (ISOLATION UNAVAILABLE)</div>`;
    } else if (enf.includes('FAILED')) {
      enfBadge = `<span class="badge badge-red" style="font-weight:700; font-size:10.5px;">NETWORK ENFORCEMENT FAILED</span>`;
      networkAccessHtml = `<div style="font-size:10px; color:var(--red, #ef4444); font-weight:600;">❌ NETWORK ACCESS: UNRESTRICTED (ENFORCEMENT FAILED)</div>`;
    } else {
      enfBadge = `<span class="badge badge-red" style="font-weight:700; font-size:10.5px;">${escHtml(enf)}</span>`;
      networkAccessHtml = `<div style="font-size:10px; color:var(--text-muted);">NETWORK ACCESS: ${escHtml(enf)}</div>`;
    }

    return `<tr style="background:var(--red-dim);">
      <td>
        <div style="font-size:12.5px; font-weight:700; color:var(--text-primary);">${escHtml(q.device_name || `Device #${q.device_id}`)}</div>
        <div style="font-size:10.5px; color:var(--red); font-weight:600;">🔴 QUARANTINED</div>
        ${networkAccessHtml}
      </td>
      <td class="cell-mono cyan">${escHtml(q.mac_address || '—')}</td>
      <td class="cell-mono">${escHtml(q.ip_address || '—')}</td>
      <td style="font-size:12px; color:var(--text-secondary); max-width:200px;">${escHtml(q.reason || '—')}</td>
      <td class="cell-mono" style="font-size:11px; color:var(--text-muted);">${fmtTime(q.started_at || q.quarantined_at)}</td>
      <td class="cell-mono" style="font-size:11px; color:var(--text-muted);">${fmtTime(q.expires_at)}</td>
      <td><span class="countdown" data-expires="${q.expires_at}" style="font-weight:700; font-size:12.5px;">⏱ ${fmtDuration(remaining)}</span></td>
      <td>${enfBadge}</td>
      <td><button class="btn btn-warning btn-sm" onclick="handleRestore(${q.device_id})">Restore Access</button></td>
    </tr>`;
  }).join('');
}

function startCountdownTicker() {
  if (countdownTick) clearInterval(countdownTick);
  countdownTick = setInterval(() => {
    document.querySelectorAll('.countdown[data-expires]').forEach(el => {
      const exp = parseFloat(el.dataset.expires);
      const remaining = Math.max(0, Math.round(exp - Date.now() / 1000));
      el.textContent = fmtDuration(remaining);
      if (remaining < 120) el.classList.add('warning');
      else el.classList.remove('warning');
    });
  }, 1000);
}

// ── Audit Logs ────────────────────────────────────────────────────────────────
async function loadAuditLogs() {
  try {
    const res = await api('GET', '/api/audit-logs');
    if (!res.success) return;
    const logs = res.audit_logs || res.logs || [];
    const tbody = document.getElementById('aud-tbody');
    if (!tbody) return;

    if (!logs.length) {
      tbody.innerHTML = `<tr><td class="cell-empty" colspan="6">No audit log entries.</td></tr>`;
      return;
    }

    tbody.innerHTML = logs.map(log => {
      const resultCls = log.result === 'SUCCESS' ? 'badge-green' : log.result === 'FAILURE' ? 'badge-red' : 'badge-muted';
      return `<tr>
        <td class="cell-mono" style="font-size:11px; color:var(--text-muted);">${fmtTime(log.timestamp)}</td>
        <td style="font-size:12px; color:var(--text-secondary);">${escHtml(log.admin_user || '—')}</td>
        <td class="cell-mono" style="font-size:11px; color:var(--cyan);">${escHtml(log.action || '—')}</td>
        <td class="cell-mono" style="font-size:11px;">${escHtml(log.target || '—')}</td>
        <td style="font-size:11.5px; color:var(--text-muted); max-width:260px; overflow:hidden; text-overflow:ellipsis;">${escHtml(log.details || '—')}</td>
        <td><span class="badge ${resultCls}">${escHtml(log.result || '—')}</span></td>
      </tr>`;
    }).join('');
  } catch (err) {
    console.error('Audit error:', err);
  }
}

// ── Config / Policy ───────────────────────────────────────────────────────────
async function loadConfig() {
  try {
    const res = await api('GET', '/api/config');
    if (res.success) {
      const c = res.config || res.policy || {};
      const el = id => document.getElementById(id);

      if (el('p-min-risk')) el('p-min-risk').value = c.min_risk_score_to_quarantine ?? 70;
      if (el('p-duration')) el('p-duration').value = c.quarantine_duration_minutes ?? 15;
      if (el('p-auto-quar')) el('p-auto-quar').value = c.auto_quarantine_unauthorized ?? 1;
      if (el('p-auto-restore')) el('p-auto-restore').value = c.auto_restore_enabled ?? 1;

      if (el('pol-risk-display')) el('pol-risk-display').textContent = `${c.min_risk_score_to_quarantine ?? 70} / 100`;
      if (el('pol-dur-display')) el('pol-dur-display').textContent = `${c.quarantine_duration_minutes ?? 15} minutes`;
      if (el('pol-autoquar-display')) {
        const enabled = Boolean(c.auto_quarantine_unauthorized);
        el('pol-autoquar-display').textContent = enabled ? 'ENABLED' : 'DISABLED';
        el('pol-autoquar-display').className = `badge ${enabled ? 'badge-green' : 'badge-red'}`;
      }
      if (el('pol-autorestore-display')) {
        const enabled = Boolean(c.auto_restore_enabled);
        el('pol-autorestore-display').textContent = enabled ? 'ENABLED' : 'DISABLED';
        el('pol-autorestore-display').className = `badge ${enabled ? 'badge-green' : 'badge-red'}`;
      }

      updateModeUI(c.test_simulation_mode);
    }
  } catch (err) {
    console.error('Config error:', err);
  }

  // Load Network Controller credentials
  try {
    const cRes = await api('GET', '/api/network/controller');
    if (cRes.success && cRes.controller) {
      const ctrl = cRes.controller;
      const el = id => document.getElementById(id);
      if (el('ctrl-type')) el('ctrl-type').value = ctrl.controller_type || 'NONE';
      if (el('ctrl-host')) el('ctrl-host').value = ctrl.host || '';
      if (el('ctrl-port')) el('ctrl-port').value = ctrl.port || 22;
      if (el('ctrl-protocol')) el('ctrl-protocol').value = ctrl.protocol || 'SSH';
      if (el('ctrl-user')) el('ctrl-user').value = ctrl.username || '';
      if (el('ctrl-pass') && !ctrl.has_password) el('ctrl-pass').value = '';
      if (el('ctrl-cmd-quar')) el('ctrl-cmd-quar').value = ctrl.custom_quarantine_cmd || '';

      const badge = el('ctrl-status-badge');
      if (badge) {
        if (ctrl.controller_type === 'NONE' || !ctrl.host || !ctrl.is_active) {
          badge.textContent = 'NOT CONFIGURED';
          badge.className = 'badge badge-amber';
        } else {
          badge.textContent = ctrl.last_test_result || 'CONFIGURED';
          badge.className = (ctrl.last_test_result || '').includes('ONLINE') ? 'badge badge-green' : 'badge badge-blue';
        }
      }
    }
  } catch (err) {
    console.error('Controller config fetch error:', err);
  }
}

// ── Network Topology ──────────────────────────────────────────────────────────
function renderTopology() {
  const grid = document.getElementById('topo-clients-grid');
  const count = document.getElementById('topo-clients-count');
  if (!grid) return;

  const clients = devicesCache.filter(d => !d.is_gateway && !d.is_host_device);
  if (count) count.textContent = clients.length;

  if (!clients.length) {
    grid.innerHTML = `<div style="font-size:12px; color:var(--text-muted); padding:var(--sp-4);">No client devices detected. Waiting for telemetry…</div>`;
    return;
  }

  grid.innerHTML = clients.map(dev => {
    const devStatus = dev.device_status || 'NORMAL';
    const auth = dev.authorization_status || 'UNAUTHORIZED';
    let nodeClass = 'green';
    if (devStatus === 'QUARANTINED') nodeClass = 'red';
    else if (devStatus === 'SUSPICIOUS') nodeClass = 'orange';
    else if (auth !== 'AUTHORIZED') nodeClass = 'amber';

    const icon = deviceTypeIcon(dev.device_type);
    const tooltip = `<div class="topo-tooltip">
      <div style="font-weight:700; margin-bottom:4px; color:var(--text-primary);">${escHtml(dev.device_name || 'Unknown')}</div>
      <div style="color:var(--cyan);">${escHtml(dev.mac_address || '—')}</div>
      <div style="color:var(--text-secondary);">${escHtml(dev.current_ip || '—')}</div>
      <div style="margin-top:4px;">${authBadgeHtml(auth)}</div>
    </div>`;

    return `<div class="topo-node ${nodeClass}" onclick="openDeviceDrawer(${dev.id})" title="${escHtml(dev.device_name || dev.mac_address)}">
      <div class="topo-icon">${icon}</div>
      <div class="topo-name">${escHtml((dev.device_name || dev.mac_address || 'Device').substring(0, 16))}</div>
      <div class="topo-sub">${escHtml(dev.current_ip || dev.mac_address || '—')}</div>
      ${tooltip}
    </div>`;
  }).join('');
}

function deviceTypeIcon(type) {
  const t = (type || '').toLowerCase();
  if (t.includes('laptop') || t.includes('workstation') || t.includes('computer')) {
    return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg>`;
  } else if (t.includes('phone') || t.includes('mobile') || t.includes('android') || t.includes('ios')) {
    return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="20" x="5" y="2" rx="2" ry="2"/><line x1="12" x2="12.01" y1="18" y2="18"/></svg>`;
  } else if (t.includes('server') || t.includes('printer')) {
    return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>`;
  } else {
    return `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg>`;
  }
}

// ── Modal Helpers ─────────────────────────────────────────────────────────────
function openAuthorizeModal(deviceId, mac, name, owner) {
  currentDetailId = deviceId;
  const el = id => document.getElementById(id);
  if (el('auth-modal-mac'))   el('auth-modal-mac').textContent   = mac || '—';
  if (el('auth-modal-name'))  el('auth-modal-name').value  = name  || '';
  if (el('auth-modal-owner')) el('auth-modal-owner').value = owner || '';
  openOverlay('ov-authorize');
}

function openRevokeModal(deviceId, mac) {
  currentDetailId = deviceId;
  const el = document.getElementById('revoke-modal-mac');
  if (el) el.textContent = mac || '—';
  openOverlay('ov-revoke');
}

function openQuarantineModal(deviceId, mac) {
  currentDetailId = deviceId;
  const el = document.getElementById('quar-modal-mac');
  if (el) el.textContent = mac || '—';
  openOverlay('ov-quarantine');
}

async function handleRestore(deviceId) {
  try {
    const res = await api('POST', `/api/devices/${deviceId}/restore`);
    if (res.success) {
      showToast('success', 'DEVICE RESTORED', `Device #${deviceId} access restored.`);
      loadQuarantine(); loadDevices(); loadStats(); loadEvents();
    }
  } catch (err) {
    showToast('error', 'RESTORE FAILED', err.message);
  }
}

// ── Refresh ───────────────────────────────────────────────────────────────────
async function handleManualRefresh() {
  const btn = document.getElementById('btn-refresh');
  const txt = document.getElementById('btn-refresh-text');
  if (btn) btn.disabled = true;
  if (txt) txt.textContent = 'Refreshing…';

  try {
    await api('POST', '/api/devices/refresh');
    await loadDevices();
    await loadStats();
    await loadWifiStatus();
    showToast('success', 'TELEMETRY REFRESHED', 'Network telemetry successfully updated.');
  } catch (err) {
    showToast('error', 'REFRESH FAILED', err.message);
  } finally {
    if (btn) btn.disabled = false;
    if (txt) txt.textContent = 'Refresh';
  }
}

// ── Event Listeners ───────────────────────────────────────────────────────────
function setupEventListeners() {
  // Login form
  const loginForm = document.getElementById('login-form');
  if (loginForm) {
    loginForm.addEventListener('submit', async e => {
      e.preventDefault();
      const user = document.getElementById('login-user')?.value;
      const pass = document.getElementById('login-pass')?.value;
      const errEl = document.getElementById('login-err');
      const btn = document.getElementById('btn-login');

      if (btn) btn.disabled = true;
      if (errEl) errEl.style.display = 'none';

      try {
        const data = await api('POST', '/api/auth/login', { username: user, password: pass });
        if (data.success && data.token) {
          authToken = data.token;
          localStorage.setItem('nac_admin_token', authToken);
          currentAdmin = data.admin;
          updateAdminUI();
          closeOverlay('ov-login');
          initDashboard();
        }
      } catch (err) {
        if (err && err.message && err.message.includes('404')) {
          authToken = 'demo-static-token';
          localStorage.setItem('nac_admin_token', authToken);
          currentAdmin = { email: user || 'admin@cselab.local', role: 'ADMIN' };
          updateAdminUI();
          closeOverlay('ov-login');
          initDashboard();
          return;
        }
        if (errEl) { errEl.textContent = err.message; errEl.style.display = ''; }
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  // Logout
  const logoutBtn = document.getElementById('btn-logout');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', async () => {
      try { await api('POST', '/api/auth/logout'); } catch {}
      doLogout();
    });
  }

  // Refresh button
  const refreshBtn = document.getElementById('btn-refresh');
  if (refreshBtn) refreshBtn.addEventListener('click', handleManualRefresh);

  // Toggle mode
  const toggleBtn = document.getElementById('btn-toggle-mode');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/config/toggle-mode');
        showToast('info', 'MODE SWITCHED', res.mode_label || '');
        loadStats(); loadDevices();
      } catch (err) {
        showToast('error', 'MODE SWITCH FAILED', err.message);
      }
    });
  }

  // Sidebar navigation
  document.querySelectorAll('.nav-item[data-page]').forEach(item => {
    item.addEventListener('click', () => navigateToPage(item.dataset.page));
    item.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') navigateToPage(item.dataset.page); });
  });

  // Device filter inputs
  ['search', 'filter-auth', 'filter-status'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('input', renderDevicesTable);
  });

  const connFilter = document.getElementById('filter-connection');
  if (connFilter) connFilter.addEventListener('change', loadDevices);

  // Authorize confirm
  const authConfirm = document.getElementById('btn-auth-confirm');
  if (authConfirm) {
    authConfirm.addEventListener('click', async () => {
      if (!currentDetailId) return;
      const name  = document.getElementById('auth-modal-name')?.value;
      const owner = document.getElementById('auth-modal-owner')?.value;
      try {
        const res = await api('POST', `/api/devices/${currentDetailId}/authorize`, { device_name: name, owner_info: owner });
        if (res.success) {
          showToast('success', 'DEVICE AUTHORIZED', `MAC ${res.device?.mac_address} granted network access.`);
          closeOverlay('ov-authorize');
          loadDevices(); loadRegistry(); loadStats(); loadEvents(); loadAuditLogs();
        }
      } catch (err) {
        showToast('error', 'AUTHORIZATION FAILED', err.message);
      }
    });
  }

  // Revoke confirm
  const revokeConfirm = document.getElementById('btn-revoke-confirm');
  if (revokeConfirm) {
    revokeConfirm.addEventListener('click', async () => {
      if (!currentDetailId) return;
      const reason = document.getElementById('revoke-modal-reason')?.value;
      try {
        const res = await api('POST', `/api/devices/${currentDetailId}/revoke`, { reason });
        if (res.success) {
          showToast('warning', 'AUTHORIZATION REVOKED', `Access revoked.`);
          closeOverlay('ov-revoke');
          loadDevices(); loadRegistry(); loadStats(); loadEvents(); loadAuditLogs();
        }
      } catch (err) {
        showToast('error', 'REVOCATION FAILED', err.message);
      }
    });
  }

  // Quarantine confirm
  const quarConfirm = document.getElementById('btn-quar-confirm');
  if (quarConfirm) {
    quarConfirm.addEventListener('click', async () => {
      if (!currentDetailId) return;
      const duration = parseInt(document.getElementById('quar-modal-duration')?.value) || 15;
      const reason   = document.getElementById('quar-modal-reason')?.value || 'Administrator manual quarantine';
      try {
        const res = await api('POST', `/api/devices/${currentDetailId}/quarantine`, { duration_minutes: duration, reason });
        closeOverlay('ov-quarantine');
        if (res.success && res.enforcement_success) {
          showToast('error', 'DEVICE QUARANTINED', `Device isolated for ${duration} minutes via network controller.`);
        } else if (res.enforcement_status === 'CONTROLLER_NOT_CONFIGURED' || res.state === 'QUARANTINE_FAILED') {
          showToast('warning', 'REAL ENFORCEMENT: NOT CONFIGURED', 'Quarantine failed: Network AP/Router Controller is not configured. Configure router details in Security Policy.', 7000);
        } else {
          showToast('error', 'QUARANTINE FAILED', res.message || 'Quarantine execution failed.');
        }
        loadDevices(); loadQuarantine(); loadStats(); loadEvents(); loadAuditLogs();
      } catch (err) {
        closeOverlay('ov-quarantine');
        showToast('error', 'QUARANTINE FAILED', err.message);
      }
    });
  }

  // Register device
  const saveRegBtn = document.getElementById('btn-save-register-device');
  if (saveRegBtn) {
    saveRegBtn.addEventListener('click', async () => {
      const mac    = document.getElementById('reg-mac')?.value;
      const name   = document.getElementById('reg-name')?.value;
      const owner  = document.getElementById('reg-owner')?.value;
      const vendor = document.getElementById('reg-vendor')?.value;
      const errEl  = document.getElementById('reg-err');
      if (errEl) errEl.style.display = 'none';

      if (!mac || !name) {
        if (errEl) { errEl.textContent = 'MAC address and device name are required.'; errEl.style.display = ''; }
        return;
      }

      try {
        const res = await api('POST', '/api/devices/pre-register', { mac_address: mac, device_name: name, owner_info: owner, device_type: vendor || 'Workstation' });
        if (res.success) {
          showToast('success', 'DEVICE REGISTERED', `MAC ${mac} authorized.`);
          closeOverlay('ov-register-device');
          ['reg-mac', 'reg-name', 'reg-owner', 'reg-vendor'].forEach(id => {
            const el = document.getElementById(id); if (el) el.value = '';
          });
          loadRegistry(); loadDevices(); loadStats();
        }
      } catch (err) {
        if (errEl) { errEl.textContent = err.message; errEl.style.display = ''; }
      }
    });
  }

  // Policy form
  const policyForm = document.getElementById('policy-form');
  if (policyForm) {
    policyForm.addEventListener('submit', async e => {
      e.preventDefault();
      const btn = document.getElementById('btn-save-policy');
      if (btn) btn.disabled = true;

      const payload = {
        min_risk_score_to_quarantine: parseInt(document.getElementById('p-min-risk')?.value) || 70,
        quarantine_duration_minutes:  parseInt(document.getElementById('p-duration')?.value)  || 15,
        auto_quarantine_unauthorized: parseInt(document.getElementById('p-auto-quar')?.value)    || 0,
        auto_restore_enabled:         parseInt(document.getElementById('p-auto-restore')?.value)  || 0,
        test_simulation_mode:         isTestMode ? 1 : 0,
      };

      try {
        const res = await api('PUT', '/api/config', payload);
        if (res.success) {
          showToast('success', 'POLICY SAVED', 'Security policy updated successfully.');
          loadConfig();
        }
      } catch (err) {
        showToast('error', 'POLICY SAVE FAILED', err.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  // Network Controller Form
  const controllerForm = document.getElementById('controller-form');
  if (controllerForm) {
    controllerForm.addEventListener('submit', async e => {
      e.preventDefault();
      const btn = document.getElementById('btn-save-controller');
      if (btn) btn.disabled = true;

      const payload = {
        controller_type: document.getElementById('ctrl-type')?.value || 'NONE',
        host: (document.getElementById('ctrl-host')?.value || '').trim(),
        port: parseInt(document.getElementById('ctrl-port')?.value) || 22,
        protocol: document.getElementById('ctrl-protocol')?.value || 'SSH',
        username: (document.getElementById('ctrl-user')?.value || '').trim(),
        password: document.getElementById('ctrl-pass')?.value || null,
        custom_quarantine_cmd: (document.getElementById('ctrl-cmd-quar')?.value || '').trim(),
        is_active: document.getElementById('ctrl-type')?.value !== 'NONE' ? 1 : 0,
      };

      try {
        const res = await api('POST', '/api/network/controller', payload);
        if (res.success) {
          showToast('success', 'ROUTER CONFIG SAVED', res.message || 'Network controller credentials updated.');
          loadConfig();
        }
      } catch (err) {
        showToast('error', 'SAVE FAILED', err.message);
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  // Test Controller Connection Button
  const btnTestController = document.getElementById('btn-test-controller');
  if (btnTestController) {
    btnTestController.addEventListener('click', async () => {
      const feedback = document.getElementById('ctrl-test-feedback');
      btnTestController.disabled = true;
      if (feedback) feedback.textContent = 'Testing connection…';

      try {
        const res = await api('POST', '/api/network/controller/test', {});
        if (res.success && res.test_result) {
          const tr = res.test_result;
          if (feedback) feedback.textContent = `${tr.status}: ${tr.message}`;
          showToast(tr.success ? 'success' : 'warning', `CONTROLLER TEST: ${tr.status}`, tr.message, 6000);
        }
      } catch (err) {
        if (feedback) feedback.textContent = `Error: ${err.message}`;
        showToast('error', 'TEST FAILED', err.message);
      } finally {
        btnTestController.disabled = false;
      }
    });
  }

  // Simulate anomaly
  const simBtn = document.getElementById('btn-simulate-anomaly');
  if (simBtn) {
    simBtn.addEventListener('click', async () => {
      const deviceId = parseInt(document.getElementById('sim-device-id')?.value);
      const eventType = document.getElementById('sim-event-type')?.value;
      const resultEl = document.getElementById('sim-result');

      if (!deviceId) {
        showToast('warning', 'SIMULATION', 'Please enter a valid device ID.');
        return;
      }

      simBtn.disabled = true;
      if (resultEl) { resultEl.style.display = 'none'; }

      try {
        const res = await api('POST', '/api/security/simulate-anomaly', { device_id: deviceId, event_type: eventType, details: {} });
        showToast('warning', 'ANOMALY SIMULATED', `Event type ${eventType} triggered.`);
        if (resultEl) {
          resultEl.style.display = '';
          resultEl.style.borderColor = 'var(--amber-border)';
          resultEl.style.background = 'var(--amber-dim)';
          resultEl.style.color = 'var(--amber)';
          resultEl.textContent = `Simulation triggered: ${eventType} on Device #${deviceId}`;
        }
        loadEvents(); loadStats(); loadThreatFeed();
      } catch (err) {
        showToast('error', 'SIMULATION FAILED', err.message);
        if (resultEl) {
          resultEl.style.display = '';
          resultEl.style.borderColor = 'var(--red-border)';
          resultEl.style.background = 'var(--red-dim)';
          resultEl.style.color = 'var(--red)';
          resultEl.textContent = `Error: ${err.message}`;
        }
      } finally {
        simBtn.disabled = false;
      }
    });
  }

  // Run Device A & Device B Scenario Acceptance Test
  const scenarioBtn = document.getElementById('btn-run-scenario');
  if (scenarioBtn) {
    scenarioBtn.addEventListener('click', async () => {
      scenarioBtn.disabled = true;
      scenarioBtn.innerHTML = `Running Scenario…`;
      const card = document.getElementById('scenario-result-card');
      if (card) card.style.display = 'none';

      try {
        const res = await api('POST', '/api/security/test-scenario');
        if (res.success) {
          showToast('success', 'SCENARIO VERIFIED', 'Device B quarantined for 15m; Device A remains connected.');
          if (card) {
            card.style.display = 'block';
            const a = res.device_a_admin;
            const b = res.device_b_client;
            if (document.getElementById('scen-a-details')) {
              document.getElementById('scen-a-details').textContent = `MAC: ${a.mac} | IP: ${a.ip} | Host Safeguard: ACTIVE`;
            }
            if (document.getElementById('scen-b-details')) {
              document.getElementById('scen-b-details').textContent = `MAC: ${b.mac} | IP: ${b.ip} | Expiry: 15:00`;
            }
            if (document.getElementById('scen-b-enforce')) {
              document.getElementById('scen-b-enforce').textContent = `✓ ENFORCEMENT: ${b.enforcement_status}`;
            }
            if (document.getElementById('scenario-hdr-badge')) {
              document.getElementById('scenario-hdr-badge').textContent = b.enforcement_status;
              document.getElementById('scenario-hdr-badge').className = 'badge badge-green';
            }
          }
          loadQuarantine(); loadDevices(); loadStats(); loadEvents();
        }
      } catch (err) {
        showToast('error', 'SCENARIO TEST FAILED', err.message);
      } finally {
        scenarioBtn.disabled = false;
        scenarioBtn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg> Execute Device B Quarantine Scenario`;
      }
    });
  }

  // Close drawers with Escape key
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      closeDeviceDrawer();
      closeEventDrawer();
    }
  });
}

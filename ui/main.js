import { invoke } from '@tauri-apps/api/core';
import { applyAppearance, setupAppearance } from './appearance.js';
import { setupInventory } from './inventory.js';
import { setupIncidents } from './incidents.js';
import { setupMaintenance } from './maintenance.js';
import { setupAgents } from './agents.js';
import { setupTwoFactor } from './two-factor.js';
import { setupTickets } from './tickets.js';
import { setupKpi } from './kpi.js';
import { setupUsers } from './users.js';
import { setupAudit } from './audit.js';
import { setupBackup } from './backup.js';
import { setupPhones } from './phones.js';
import { setupExport, csvDate } from './csv-export.js';
import { setupChannels } from './channels.js';
import { t, setLanguage, getLanguage, languages, locale, translateMessage, translateDetail, applyTranslations } from './i18n.js';

const $ = (selector) => document.querySelector(selector);
const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (char) => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[char]));
const expanded = new Set();
let localMetrics = null;
let clients = [];
let incidents = [];
let auth = { accountExists: false, authenticated: false, username: null, language: 'en', autoLockMinutes: 15 };
let currentView = 'overview';
const ROLE_RANK = { viewer: 0, technician: 1, admin: 2 };
/** Signed in with nothing left to do first (new password, two-factor setup). */
const ready = () => auth.authenticated && !auth.pending;
const hasRole = (role) => (ROLE_RANK[auth.role] ?? -1) >= ROLE_RANK[role];
// CPU/RAM history for the mini chart: this PC is sampled here, clients on the Rust side.
const HISTORY_SECONDS = 30 * 60;
const localHistory = [];
const histories = new Map();

const now = () => Math.floor(Date.now() / 1000);
const number = (value, digits = 1) => Number(value).toLocaleString(locale(), { maximumFractionDigits: digits });
const bytes = (value) => {
  if (!value) return getLanguage() === 'fr' ? '0 o' : '0 B';
  const units = getLanguage() === 'fr' ? ['o', 'Ko', 'Mo', 'Go', 'To'] : ['B', 'KB', 'MB', 'GB', 'TB'];
  const step = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return `${number(value / 1024 ** step)} ${units[step]}`;
};
const uptime = (seconds) => {
  const days = Math.floor(seconds / 86400), hours = Math.floor((seconds % 86400) / 3600), minutes = Math.floor((seconds % 3600) / 60);
  const dayUnit = getLanguage() === 'fr' ? 'j' : 'd';
  return `${days ? `${days} ${dayUnit} ` : ''}${hours} h ${minutes} min`;
};
const textMetric = (label, value) => `<div><div class="metric-label">${label}</div><div class="metric-value muted-value">${value}</div><div class="track"></div></div>`;
const percentBar = (label, value, color) => `<div><div class="metric-label">${label}</div><div class="metric-value">${value}%</div><div class="track"><div class="fill" style="--bar:${color};width:${value}%"></div></div></div>`;
const percentPair = (p95, p99) => `${p95}% / ${p99}%`;
const localDate = (seconds) => new Date(seconds * 1000).toLocaleString(locale());
const duration = (seconds) => `${Math.floor(seconds / 60)} min`;
const errorText = (error) => translateMessage(error);

/** Calls a backend command; a missing or expired session sends the user back to the sign-in screen. */
async function call(command, args) {
  try { return await invoke(command, args); }
  catch (error) {
    if (String(error) === 'auth.required' && auth.authenticated) { auth.authenticated = false; showAuth(t('auth.required')); }
    throw error;
  }
}

// ---------- Language ----------

function fillLanguageSelects() {
  document.querySelectorAll('.language-select:not(.period-select)').forEach((select) => {
    select.innerHTML = languages.map((language) => `<option value="${language.code}">${language.label}</option>`).join('');
    select.value = getLanguage();
  });
}
async function changeLanguage(code) {
  setLanguage(code);
  fillLanguageSelects();
  refreshDynamicText();
  try { await invoke('set_language', { language: code }); } catch { /* the choice still applies to this session */ }
}
function refreshDynamicText() {
  $('#pageTitle').textContent = t(titles[currentView] || titles.overview);
  if (!auth.authenticated) renderAuth();
  else { applyRole(); usersUi.render(); inventory.fillFilters(); renderAccount(); render(); incidentsUi.render(); ticketsUi.render(); if (notificationSettings) channelsUi.renderList(); auditUi.render(); renderReportSecurity(); if (currentView === 'performance') refreshPerformance(); kpiUi.render(); }
}

// ---------- Admin account ----------

function renderAuth(message = '') {
  const creating = !auth.accountExists;
  $('#authTitle').textContent = creating ? t('auth.welcome') : t('auth.signInTitle');
  $('#authIntro').textContent = creating ? t('auth.createIntro') : t('auth.signInIntro');
  $('#authSubmit').textContent = creating ? t('auth.createButton') : t('auth.signInButton');
  $('#authConfirmField').hidden = !creating;
  $('#authRule').hidden = !creating;
  $('#authForgotten').hidden = creating;
  $('#authConfirm').required = creating;
  $('#authRule').textContent = t('auth.passwordRule', { count: auth.minPasswordLength || 12 });
  // Shown once the console answers that this account needs a code (or after a session with one).
  $('#authCodeField').hidden = creating || !auth.twoFactor;
  $('#authPassword').autocomplete = creating ? 'new-password' : 'current-password';
  if (message) $('#authStatus').textContent = message;
}
function showAuth(message = '') {
  document.body.classList.add('locked');
  $('#authPassword').value = ''; $('#authConfirm').value = ''; $('#authCode').value = '';
  $('#authStatus').textContent = '';
  renderAuth(message);
  setTimeout(() => ($('#authUsername').value ? $('#authPassword') : $('#authUsername')).focus(), 0);
}
function renderAccount() {
  const name = auth.username || '';
  $('#sidebarUser').textContent = t('sidebar.signedInAs', { name });
  $('#helloTitle').textContent = name ? t('overview.helloUser', { name }) : t('overview.hello');
  $('#accountHelp').textContent = t('settings.accountHelp', { name });
  $('#autoLockMinutes').value = auth.autoLockMinutes;
  twoFactor.render();
  appearance.render();
}
/** Hides what the role cannot use, and everything but Settings while a first step is required. */
function applyRole() {
  document.body.dataset.role = auth.role || 'viewer';
  document.body.classList.toggle('gated', Boolean(auth.pending));
  $('#gateNotice').hidden = !auth.pending;
  $('#tfaSection').hidden = auth.pending === 'auth.mustChangePassword';
  if (auth.pending) {
    const key = auth.pending === 'auth.twoFactorRequired' ? 'gate.twoFactor' : 'gate.password';
    $('#gateTitle').textContent = t(`${key}Title`);
    $('#gateText').textContent = t(`${key}Text`, { count: auth.minPasswordLength });
  }
}
async function openConsole() {
  auth = await invoke('get_auth_status');
  applyAppearance(auth);
  document.body.classList.remove('locked');
  applyRole();
  renderAccount();
  if (auth.pending) { showView('settings'); return; }
  showView(currentView);
  refreshLocal(); refreshClients(); loadToken(); incidentsUi.refresh(); ticketsUi.load(); agents.load().then(render); usersUi.load();
}
/** After a new password or a two-factor setup: opens the console once nothing else is required. */
async function refreshAuth() {
  const wasPending = auth.pending;
  auth = await invoke('get_auth_status');
  applyRole();
  if (wasPending && !auth.pending) await openConsole();
}
async function submitAuth(event) {
  event.preventDefault();
  const username = $('#authUsername').value.trim(), password = $('#authPassword').value;
  if (!auth.accountExists && password !== $('#authConfirm').value) { $('#authStatus').textContent = t('auth.passwordMismatch'); return; }
  const button = $('#authSubmit'); button.disabled = true; $('#authStatus').textContent = t('auth.working');
  try {
    const code = $('#authCode').value;
    await invoke(auth.accountExists ? 'login' : 'create_admin_account', auth.accountExists ? { username, password, code } : { username, password });
    $('#authPassword').value = ''; $('#authConfirm').value = ''; $('#authCode').value = ''; $('#authStatus').textContent = '';
    await openConsole();
  } catch (error) {
    // 2FA turned on since this screen was shown: ask for the code.
    if (String(error) === 'error.totpRequired') { auth.twoFactor = true; renderAuth(); $('#authCode').focus(); }
    $('#authStatus').textContent = errorText(error);
  }
  finally { button.disabled = false; }
}
async function lockConsole() {
  try { await invoke('logout'); } catch { /* already closed */ }
  auth.authenticated = false;
  localMetrics = null; clients = []; incidents = []; histories.clear();
  $('#token').textContent = '';
  showAuth();
}
// Keyboard/mouse activity postpones the automatic lock (reported at most every 30 s).
let lastTouch = 0;
function reportActivity() {
  if (!auth.authenticated || Date.now() - lastTouch < 30_000) return;
  lastTouch = Date.now();
  call('touch_session').catch(() => {});
}
async function saveAutoLock(event) {
  event.preventDefault();
  const minutes = Number($('#autoLockMinutes').value);
  try { await call('set_auto_lock', { minutes }); auth.autoLockMinutes = minutes; setStatus('#lockStatus', t('settings.lockSaved')); }
  catch (error) { setStatus('#lockStatus', errorText(error), true); }
}
async function changePassword(event) {
  event.preventDefault();
  const currentPassword = $('#currentPassword').value, newPassword = $('#newPassword').value;
  if (newPassword !== $('#confirmNewPassword').value) { setStatus('#passwordStatus', t('auth.passwordMismatch'), true); return; }
  try {
    await call('change_password', { currentPassword, newPassword });
    event.target.reset();
    setStatus('#passwordStatus', t('settings.passwordChanged'));
    await refreshAuth();
  } catch (error) { setStatus('#passwordStatus', errorText(error), true); }
}
let toastTimer = null;
/** Short message at the bottom of the window (export saved, action refused…). */
function toast(message, isError = false) {
  const box = $('#toast');
  box.textContent = message; box.className = `toast${isError ? ' toast-error' : ''}`; box.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { box.hidden = true; }, 10_000);
}
function setStatus(selector, message, isError = false) { const status = $(selector); status.textContent = message; status.className = isError ? 'status-error' : 'status-ok'; }

// ---------- Devices ----------

function allDevices() {
  const local = localMetrics ? [{ id: 'local', metrics: localMetrics, online: localMetrics.network.connected, local: true, lastSeen: now() }] : [];
  return [...local, ...clients.map((client) => ({ ...client, id: client.deviceId, local: false }))];
}
function diskMain(metrics) {
  return metrics.disks.find((disk) => disk.mountPoint === '/') || metrics.disks[0] || { percent: 0, usedBytes: 0, totalBytes: 0, mountPoint: t('device.noVolume') };
}
function sparkline(points) {
  if (!points || points.length < 2) return `<div class="history-empty">${t('history.empty')}</div>`;
  const first = points[0].timestamp, span = Math.max(1, points[points.length - 1].timestamp - first);
  const line = (key) => points.map((point) => `${(((point.timestamp - first) / span) * 300).toFixed(1)},${(60 - (point[key] / 100) * 58 - 1).toFixed(1)}`).join(' ');
  const minutes = Math.max(1, Math.round(span / 60));
  return `<svg class="history-chart" viewBox="0 0 300 60" preserveAspectRatio="none" role="img" aria-label="${escapeHtml(t('history.aria', { minutes }))}">
    <line x1="0" y1="30" x2="300" y2="30" class="history-grid" /><polyline points="${line('cpuPercent')}" class="history-cpu" /><polyline points="${line('ramPercent')}" class="history-ram" /></svg>
    <div class="history-legend"><span class="legend-cpu">CPU</span><span class="legend-ram">RAM</span><span>${escapeHtml(t('history.legend', { minutes }))}</span></div>`;
}
function deviceCard(device) {
  const { metrics } = device;
  const disk = diskMain(metrics);
  const isExpanded = expanded.has(device.id);
  const phone = metrics.deviceKind === 'phone';
  const subtitle = device.local
    ? t('device.localSubtitle', { os: metrics.osName, cores: metrics.cpuCount, uptime: uptime(metrics.uptimeSeconds) })
    : t('device.remoteSubtitle', { os: metrics.osName, seconds: Math.max(0, now() - device.lastSeen) });
  const drives = metrics.disks.length ? metrics.disks.map((volume) => `<div class="detail-volume"><span><b>${escapeHtml(volume.mountPoint || volume.name)}</b><br>${escapeHtml(t('device.used', { used: bytes(volume.usedBytes), total: bytes(volume.totalBytes) }))}</span><span>${escapeHtml(t('device.left', { free: bytes(volume.totalBytes - volume.usedBytes) }))}</span></div>`).join('') : `<div class="detail-volume">${t('device.noVolume')}</div>`;
  const network = metrics.network.interfaces.length ? metrics.network.interfaces.map((address) => `<div class="network-item"><b>${escapeHtml(address.name)} · ${t('device.ip')}</b>${escapeHtml(address.ip)}</div><div class="network-item"><b>${t('device.netmask')}</b>${escapeHtml(address.netmask)}</div><div class="network-item"><b>${t('device.mac')}</b>${escapeHtml(address.mac)}</div>`).join('') : `<div class="network-item">${t('device.noInterface')}</div>`;
  const inMaintenance = !device.local && maintenanceUi.isActive(device.id);
  const status = device.online ? `<div class="device-status on">${t('device.online')}</div>` : inMaintenance ? `<div class="device-status maint">${t('maintenance.status')}</div>` : `<div class="device-status off">${t('device.offline')}</div>`;
  const forget = `<div class="details-actions"><button class="secondary-button" type="button" data-edit-inventory="${escapeHtml(device.id)}" data-host="${escapeHtml(metrics.hostName)}">${t('inventory.edit')}</button>${device.local ? '' : maintenanceUi.button(device.id, metrics.hostName)}${!device.local && !device.online ? `<button class="secondary-button" type="button" data-forget="${escapeHtml(device.id)}">${t('device.forget')}</button>` : ''}</div>`;
  return `<article class="device-card ${device.online || inMaintenance ? '' : 'offline'}">
    <div class="device-card-head" role="button" tabindex="0" data-device="${escapeHtml(device.id)}" aria-expanded="${isExpanded}">
      <div><div class="device-title">${escapeHtml(metrics.hostName)}${device.local ? ` <span class="local-tag">${t('device.thisPc')}</span>` : ''}${inventory.headTags(device.id)}${device.local || !device.online ? '' : maintenanceUi.headTag(device.id)}${agents.headTag(device.id)}${phone ? ` <span class="local-tag phone-tag">${t('device.phone')}</span>` : ''}</div><div class="device-subtitle">${escapeHtml(subtitle)}</div></div>
      ${status}
    </div>
    <div class="metrics">${phone
      ? (metrics.batteryPercent == null ? textMetric(t('device.battery'), '—') : percentBar(`${t('device.battery')}${metrics.batteryCharging ? ` · ${t('device.charging')}` : ''}`, metrics.batteryPercent, '#2e8b57'))
      : percentBar(t('device.cpu'), metrics.cpuPercent, '#438be0')}${percentBar(t('device.ram'), metrics.ramPercent, '#7b68c9')}${percentBar(phone ? t('device.storageShort') : t('device.disk'), disk.percent, '#e4a33b')}</div>
    <div class="volume-summary">${escapeHtml(t('device.volumes', { count: metrics.disks.length, free: bytes(disk.totalBytes - disk.usedBytes), mount: disk.mountPoint || disk.name }))}</div>
    ${isExpanded ? `<div class="device-details"><div class="details-title">${t('device.recentActivity')}</div>${sparkline(device.local ? localHistory : histories.get(device.id))}<div class="details-title" style="margin-top:16px">${t('device.storage')}</div>${drives}<div class="details-title" style="margin-top:16px">${t('device.network')}</div><div class="network-details">${network}</div>${agents.detailsHtml(device.id)}${inventory.detailsHtml(device.id, incidentsUi.statsFor(device.id))}${maintenanceUi.detailsHtml(device.id)}${ticketsUi.deviceHtml(device.id, metrics.hostName)}${forget}</div>` : ''}
  </article>`;
}
function alerts() {
  const items = [];
  if (localMetrics && !localMetrics.network.connected) items.push({ id: 'local', name: localMetrics.hostName, message: t('alerts.adminNoNetwork'), age: t('alerts.now') });
  // Devices in planned maintenance raise no outage or performance alert.
  for (const client of clients) {
    if (client.online || maintenanceUi.isActive(client.deviceId)) continue;
    items.push({ id: client.deviceId, key: `offline:${client.deviceId}`, name: client.metrics.hostName, message: t('alerts.silent', { seconds: Math.max(0, now() - client.lastSeen) }), age: t('alerts.toCheck'), problem: t('tickets.fromOffline') });
  }
  for (const incident of incidents) {
    if (incident.deviceId && maintenanceUi.isActive(incident.deviceId)) continue;
    const metric = t(`metric.${incident.metric}`);
    items.push({ id: incident.deviceId || 'local', key: incident.key, name: incident.hostName, message: t('alerts.incident', { metric, value: number(incident.value, 2), unit: incident.unit, duration: duration(Math.max(0, now() - incident.startedAt)) }), age: t('alerts.performance'), problem: t('tickets.fromIncident', { metric, value: number(incident.value, 1), unit: incident.unit }) });
  }
  return items;
}
const alertsByKey = new Map();
function renderAlerts(target, filtered = false) {
  const items = alerts().filter((item) => !filtered || inventory.matches(item.id));
  // The full alert list links each alert to its intervention ticket, or offers to open one.
  const ticketButton = (item) => {
    if (!filtered || !item.key) return '';
    alertsByKey.set(item.key, item);
    const ticket = ticketsUi.openForAlert(item.key);
    return ticket ? `<button class="link-button" type="button" data-goto="tickets">${escapeHtml(t('tickets.linked', { id: ticket.id }))}</button>`
      : `<button class="link-button" type="button" data-alert-ticket="${escapeHtml(item.key)}">${escapeHtml(t('tickets.fromAlertButton'))}</button>`;
  };
  target.innerHTML = items.length ? items.map((item) => `<div class="alert-item"><span class="alert-symbol" aria-hidden="true"></span><div><b>${escapeHtml(item.name)}</b><br>${escapeHtml(item.message)}</div><div class="alert-side"><span class="alert-time">${escapeHtml(item.age)}</span>${ticketButton(item)}</div></div>`).join('') : `<div class="no-alerts">${t('alerts.none')}</div>`;
}
/** Devices shown in the "Computers" view: location filter and search. */
function visibleDevices(devices = allDevices()) {
  const query = ($('#search')?.value || '').trim().toLocaleLowerCase();
  const matches = (device) => [device.metrics.hostName, device.sourceIp || '', ...device.metrics.network.interfaces.map((entry) => entry.ip)].some((value) => value.toLocaleLowerCase().includes(query));
  return devices.filter((device) => (!query || matches(device)) && inventory.matches(device.id));
}
function render() {
  if (!ready()) return;
  const latestAgents = agents.evaluate(allDevices());
  const notice = agents.noticeText(latestAgents);
  $('#agentNotice').textContent = notice; $('#agentNotice').hidden = !notice;
  const devices = allDevices(), online = devices.filter((device) => device.online).length, issueCount = alerts().length;
  $('#total').textContent = devices.length; $('#online').textContent = online; $('#offline').textContent = issueCount;
  $('#menuDeviceCount').textContent = devices.length; $('#menuAlertCount').textContent = issueCount;
  $('#updated').textContent = localMetrics ? t('overview.updatedAt', { time: new Date().toLocaleTimeString(locale()) }) : t('overview.refreshing');
  $('#overviewDevices').innerHTML = devices.slice(0, 2).map(deviceCard).join('') || `<div class="empty-state">${t('overview.readingAdmin')}</div>`;
  const visible = visibleDevices(devices);
  $('#allDevices').innerHTML = visible.map(deviceCard).join('') || `<div class="empty-state">${t('devices.noMatch')}</div>`;
  renderAlerts($('#overviewAlerts')); renderAlerts($('#allAlerts'), true);
  if (currentView === 'alerts') incidentsUi.render();
  const addresses = (localMetrics?.network.interfaces || []).filter((entry) => /^\d{1,3}(\.\d{1,3}){3}$/.test(entry.ip));
  $('#serverAddresses').innerHTML = addresses.length ? addresses.map((entry) => `<span class="address-chip">${escapeHtml(entry.name)} · ${escapeHtml(entry.ip)}</span>`).join('') : `<span class="address-chip">${localMetrics ? t('pairing.noIpv4') : t('pairing.searching')}</span>`;
}
function showError(message) { $('#error').textContent = message; $('#error').hidden = false; }
function recordLocalHistory(metrics) {
  localHistory.push({ timestamp: now(), cpuPercent: metrics.cpuPercent, ramPercent: metrics.ramPercent });
  while (localHistory.length && localHistory[0].timestamp < now() - HISTORY_SECONDS) localHistory.shift();
}
async function refreshHistories() {
  const ids = [...expanded].filter((id) => id !== 'local' && clients.some((client) => client.deviceId === id));
  for (const id of [...histories.keys()]) if (!ids.includes(id)) histories.delete(id);
  await Promise.all(ids.map(async (id) => { try { histories.set(id, await call('get_device_history', { deviceId: id, minutes: 30 })); } catch { histories.delete(id); } }));
}
async function refreshLocal() {
  if (!ready()) return;
  try { localMetrics = await call('get_local_metrics'); recordLocalHistory(localMetrics); $('#error').hidden = true; render(); }
  catch (error) { if (auth.authenticated) showError(t('error.readAdmin', { error: errorText(error) })); }
}
async function refreshClients() {
  if (!ready()) return;
  try { clients = await call('get_clients'); incidents = await call('get_active_incidents'); await inventory.load(); await maintenanceUi.load(); await refreshHistories(); render(); }
  catch (error) { if (auth.authenticated) showError(t('error.readClients', { error: errorText(error) })); }
}
async function loadToken() {
  if (!hasRole('technician')) return;
  try { $('#token').textContent = await call('get_pairing_token'); } catch { $('#token').textContent = t('pairing.unavailable'); }
  loadReportSecurity();
  if (hasRole('admin')) loadMobileAccess();
}
let reportSecurity = null;
async function loadReportSecurity() {
  try { reportSecurity = await call('get_report_security'); } catch { reportSecurity = null; }
  renderReportSecurity();
}
function renderReportSecurity() {
  const security = reportSecurity;
  $('#secureReports').hidden = !security?.tlsPort;
  if (!security?.tlsPort) return;
  $('#secureState').textContent = security.requireHttps ? t('secure.required') : t('secure.optional');
  $('#secureState').classList.toggle('event-muted', !security.requireHttps);
  $('#securePort').textContent = `TCP ${security.tlsPort}`;
  $('#secureCheckCode').textContent = security.checkCode;
  // Four lines of eight bytes, like the phone section.
  $('#secureFingerprint').textContent = security.fingerprint.split(':').reduce((lines, byte, index) => { if (index % 8 === 0) lines.push([]); lines[lines.length - 1].push(byte); return lines; }, []).map((line) => line.join(':')).join('\n');
  $('#securePlain').textContent = security.plainHttpClients ? t('secure.plainCount', { count: security.plainHttpClients }) : t('secure.allHttps');
  $('#securePlain').classList.toggle('status-error', Boolean(security.plainHttpClients) && security.requireHttps);
  $('#secureRequire').checked = security.requireHttps;
}
async function toggleHttpsReports(event) {
  const required = event.target.checked;
  if (required && reportSecurity?.plainHttpClients && !window.confirm(t('secure.requireConfirm', { count: reportSecurity.plainHttpClients }))) { event.target.checked = false; return; }
  try { await call('set_https_reports', { required }); $('#secureStatus').textContent = required ? t('secure.requiredDone') : t('secure.optionalDone'); await loadReportSecurity(); }
  catch (error) { event.target.checked = !required; $('#secureStatus').textContent = errorText(error); }
}
let mobileAccess = null;
function renderMobileAccess() {
  if (!mobileAccess) return;
  const { enabled, port } = mobileAccess;
  $('#mobileState').textContent = enabled ? t('mobile.on') : t('mobile.off');
  $('#mobileState').classList.toggle('event-muted', !enabled);
  $('#mobileDetails').hidden = !enabled;
  $('#mobileToggle').textContent = enabled ? t('mobile.disable') : t('mobile.enable');
  $('#mobileToggle').className = enabled ? 'secondary-button' : 'primary-button';
  const addresses = (localMetrics?.network.interfaces || []).filter((entry) => entry.ip.includes('.'));
  phonesUi.render(mobileAccess, [...new Set(addresses.map((entry) => entry.ip))]);
  const chips = (format) => (addresses.length ? addresses.map((entry) => `<span class="address-chip">${escapeHtml(format(entry.ip))}</span>`).join('') : `<span class="address-chip">${t('pairing.noIpv4')}</span>`);
  $('#mobileAddress').innerHTML = chips((ip) => `${ip}:${port}`);
  // HTTPS endpoint: shown only once it is listening. The fingerprint is split in two lines of 16 bytes.
  const { tlsPort, fingerprint, allowRemote } = mobileAccess;
  $('#mobileTlsFields').hidden = !tlsPort;
  $('#mobileTlsHint').textContent = tlsPort ? t('mobile.fingerprintHint') : t('mobile.httpsUnavailable');
  if (tlsPort) {
    $('#mobileHttpsAddress').innerHTML = chips((ip) => `https://${ip}:${tlsPort}`);
    $('#mobileFingerprint').textContent = fingerprint.length > 48 ? `${fingerprint.slice(0, 47)}\n${fingerprint.slice(48)}` : fingerprint;
  }
  $('#mobileRemote').checked = Boolean(allowRemote);
  $('#mobileRemote').disabled = !tlsPort;
  $('#mobileRemoteHint').textContent = allowRemote ? t('mobile.remoteOnHint', { port: tlsPort || 38742 }) : t('mobile.remoteHint');
  $('.remote-toggle').classList.toggle('remote-on', Boolean(allowRemote));
}
async function loadMobileAccess() { try { mobileAccess = await call('get_mobile_access'); renderMobileAccess(); } catch { /* the pairing code above already reports errors */ } }
async function toggleMobileAccess() {
  if (!mobileAccess) return;
  try { await call('set_mobile_access', { enabled: !mobileAccess.enabled }); $('#mobileStatus').textContent = ''; await loadMobileAccess(); }
  catch (error) { $('#mobileStatus').textContent = errorText(error); }
}
async function setMobileRemote(event) {
  const allowed = event.target.checked;
  if (allowed && !window.confirm(t('mobile.remoteConfirm'))) { event.target.checked = false; return; }
  try { await call('set_mobile_remote', { allowed }); $('#mobileStatus').textContent = allowed ? t('mobile.remoteEnabled') : t('mobile.remoteDisabled'); await loadMobileAccess(); }
  catch (error) { event.target.checked = !allowed; $('#mobileStatus').textContent = errorText(error); }
}
async function forgetClient(deviceId) {
  if (!window.confirm(t('device.forgetConfirm'))) return;
  try { await call('forget_client', { deviceId }); expanded.delete(deviceId); await refreshClients(); }
  catch (error) { showError(t('device.forgetFailed', { error: errorText(error) })); }
}

// ---------- Activity log and performance ----------

async function refreshPerformance() {
  try {
    const [result, history, serverHistory, recentRequests] = await Promise.all([call('get_performance_overview'), call('get_performance_history', { limit: 200 }), call('get_server_performance_history', { limit: 200 }), call('get_recent_requests', { limit: 100 })]);
    const [devices, server] = result;
    $('#apiP95').textContent = `${server.latencyP95Ms} ms`; $('#apiP99').textContent = `${server.latencyP99Ms} ms`;
    $('#apiRate').textContent = number(server.requestsPerSecond, 2);
    $('#apiRateWindow').textContent = t('perf.rateWindow', { seconds: server.windowSeconds });
    $('#apiErrors').textContent = `${number(server.errorRatePercent, 2)} %`;
    $('#apiErrorCounts').textContent = `4xx ${server.http4xx} · 5xx ${server.http5xx}`;
    $('#performanceRows').innerHTML = devices.length ? devices.map((item) => `<tr><td><b>${escapeHtml(item.hostName)}</b><small class="table-sub">${escapeHtml(item.deviceId)}</small></td><td>${escapeHtml(item.appVersion || '—')}</td><td>${percentPair(item.cpuP95, item.cpuP99)}</td><td>${percentPair(item.ramP95, item.ramP99)}</td><td>${percentPair(item.diskP95, item.diskP99)}</td><td>${item.ingestMsP95} / ${item.ingestMsP99} ms</td><td>${item.sampleCount}</td></tr>`).join('') : `<tr><td colspan="7" class="table-empty">${t('perf.noSamples')}</td></tr>`;
    $('#aggregateRows').innerHTML = history.length ? history.map((item) => `<tr><td>${escapeHtml(localDate(item.bucketStart))}</td><td>${escapeHtml(item.hostName)}</td><td>${percentPair(item.cpuP95, item.cpuP99)}</td><td>${percentPair(item.ramP95, item.ramP99)}</td><td>${percentPair(item.diskP95, item.diskP99)}</td><td>${item.sampleCount}</td></tr>`).join('') : `<tr><td colspan="6" class="table-empty">${t('perf.aggregatesSoon')}</td></tr>`;
    $('#serverAggregateRows').innerHTML = serverHistory.length ? serverHistory.map((item) => `<tr><td>${escapeHtml(localDate(item.bucketStart))}</td><td><code>${escapeHtml(item.route)}</code></td><td>${item.requestCount}</td><td>${item.http4xx} / ${item.http5xx}</td><td>${number(item.errorRatePercent, 2)} %</td><td>${item.latencyP95Ms} / ${item.latencyP99Ms} ms</td></tr>`).join('') : `<tr><td colspan="6" class="table-empty">${t('perf.aggregatesSoon')}</td></tr>`;
    $('#recentRequestRows').innerHTML = recentRequests.length ? recentRequests.map((item) => `<tr><td>${escapeHtml(localDate(item.timestamp))}</td><td><code>${escapeHtml(item.route)}</code></td><td><span class="event-pill ${item.status >= 400 ? 'event-danger' : ''}">${item.status}</span></td><td>${item.latencyMs} ms</td><td><code>${escapeHtml(item.traceId)}</code></td></tr>`).join('') : `<tr><td colspan="5" class="table-empty">${t('perf.noRequests')}</td></tr>`;
  } catch (error) { $('#performanceRows').innerHTML = `<tr><td colspan="7" class="table-empty">${escapeHtml(t('perf.unavailable', { error: errorText(error) }))}</td></tr>`; }
}

// ---------- Notifications ----------

const inventory = setupInventory({ call, $, escapeHtml, onChange: () => { render(); incidentsUi.render(); ticketsUi.render(); } });
const maintenanceUi = setupMaintenance({ call, $, escapeHtml, toast, onChange: () => { render(); incidentsUi.refresh(); } });
const ticketsUi = setupTickets({ call, $, escapeHtml, inventory, toast, devices: () => allDevices().map((device) => ({ id: device.id, name: device.metrics.hostName })), onChange: () => { render(); incidentsUi.render(); } });
const kpiUi = setupKpi({ call, $, escapeHtml, toast });
const incidentsUi = setupIncidents({ call, $, escapeHtml, inventory, ticketsFor: (recordId) => ticketsUi.forIncident(recordId) });
const exporter = setupExport({ call, toast });
const agents = setupAgents({ call, escapeHtml });
const appearance = setupAppearance({ call, $, escapeHtml });
const twoFactor = setupTwoFactor({ call, $, escapeHtml, getAuth: () => auth, refreshAuth: async () => { await refreshAuth(); twoFactor.render(); } });
const usersUi = setupUsers({ call, $, escapeHtml, toast, getAuth: () => auth });
const auditUi = setupAudit({ call, $, escapeHtml, exporter, toast });
setupBackup({ call, $ });
const phonesUi = setupPhones({ call, $, escapeHtml, reload: () => loadMobileAccess() });
let notificationSettings = null;
const channelsUi = setupChannels({
  call,
  getSettings: () => notificationSettings,
  saveSettings: async (settings) => { await call('save_notification_settings', { settings }); notificationSettings = await call('get_notification_settings'); },
});
async function loadNotificationSettings() {
  try {
    const settings = await call('get_notification_settings');
    notificationSettings = settings;
    channelsUi.renderList();
    $('#cooldownSeconds').value = settings.cooldownSeconds; $('#sustainMinutes').value = settings.sustainMinutes; $('#errorSustainMinutes').value = settings.errorRateSustainMinutes;
    $('#apiLatencyThreshold').value = settings.apiLatencyThresholdMs; $('#errorRateThreshold').value = settings.errorRateThresholdPercent;
    $('#cpuThreshold').value = settings.cpuThreshold; $('#ramThreshold').value = settings.ramThreshold; $('#diskThreshold').value = settings.diskThreshold;
  } catch (error) { setStatus('#settingsStatus', t('notif.unavailable', { error: errorText(error) }), true); }
}
async function saveNotificationSettings(event) {
  event.preventDefault();
  const settings = { channels: notificationSettings?.channels || [], cooldownSeconds: Number($('#cooldownSeconds').value), sustainMinutes: Number($('#sustainMinutes').value), errorRateSustainMinutes: Number($('#errorSustainMinutes').value), apiLatencyThresholdMs: Number($('#apiLatencyThreshold').value), errorRateThresholdPercent: Number($('#errorRateThreshold').value), cpuThreshold: Number($('#cpuThreshold').value), ramThreshold: Number($('#ramThreshold').value), diskThreshold: Number($('#diskThreshold').value) };
  try { await call('save_notification_settings', { settings }); notificationSettings = await call('get_notification_settings'); setStatus('#settingsStatus', t('notif.saved')); }
  catch (error) { setStatus('#settingsStatus', errorText(error), true); }
}
async function testNotifications() {
  const button = $('#testNotifications'); button.disabled = true; setStatus('#settingsStatus', '');
  try { await channelsUi.testAll($('#testAllResult')); } finally { button.disabled = false; }
}

// ---------- CSV exports ----------
// Each export follows what the view shows: location filter, search, period, ticket status.

function exportDevices() {
  const header = [t('csv.name'), t('csv.deviceId'), t('csv.kind'), t('csv.system'), t('csv.status'), t('csv.lastReport'), t('csv.ip'), 'CPU %', 'RAM %', t('csv.diskPercent'), t('csv.batteryPercent'),
    t('inventory.location'), t('inventory.owner'), t('inventory.number'), t('inventory.purchase'), t('inventory.warranty'), t('inventory.notes'), t('csv.incidents30'), t('csv.offline30'),
    t('csv.agent'), t('csv.agentVersion'), t('csv.agentUpToDate')];
  const rows = visibleDevices().map((device) => {
    const { metrics } = device;
    const profile = inventory.profiles()[device.id] || {};
    const stats = incidentsUi.statsData(device.id);
    const agent = agents.info(device.id);
    const phone = metrics.deviceKind === 'phone';
    const status = device.online ? t('device.online') : !device.local && maintenanceUi.isActive(device.id) ? t('maintenance.status') : t('device.offline');
    const ip = device.sourceIp || metrics.network.interfaces.find((entry) => /^\d{1,3}(\.\d{1,3}){3}$/.test(entry.ip))?.ip || '';
    return [metrics.hostName, device.id, t(phone ? 'csv.phone' : 'csv.computer'), metrics.osName, status, csvDate(device.lastSeen), ip,
      phone ? null : metrics.cpuPercent, metrics.ramPercent, diskMain(metrics).percent, metrics.batteryPercent ?? null,
      profile.group, profile.owner, profile.inventoryNumber, profile.purchaseDate, profile.warrantyEnd, profile.notes, stats.count, Math.round(stats.downtime / 60),
      agent ? t(`agents.kind.${agent.kind}`) : '', agent?.version || '', agent ? t(agent.outdated ? 'csv.no' : 'csv.yes') : ''];
  });
  exporter.save('devices', header, rows, $('#exportDevices'));
}

function exportIncidents() {
  const header = [t('incidents.start'), t('csv.end'), t('csv.durationMinutes'), t('csv.deviceId'), t('csv.name'), t('inventory.location'), t('incidents.type'), t('csv.worstValue'), t('csv.threshold'), t('csv.unit'), t('incidents.resolution'), t('csv.tickets')];
  const rows = incidentsUi.visible().map((record) => [
    csvDate(record.startedAt), csvDate(record.endedAt), Math.round(((record.endedAt ?? now()) - record.startedAt) / 60), record.deviceId, record.hostName,
    inventory.groupOf(record.deviceId || 'local'), record.kind === 'offline' ? t('incidents.offline') : t(`metric.${record.metric}`),
    record.kind === 'offline' ? null : record.peak, record.kind === 'offline' ? null : record.threshold, record.unit,
    record.endedAt == null ? t('resolution.open') : t(`resolution.${record.resolution}`), ticketsUi.forIncident(record.id).map((ticket) => `#${ticket.id}`).join(' ')]);
  exporter.save('incidents', header, rows, $('#exportIncidents'));
}

async function exportMetrics() {
  const button = $('#exportMetrics');
  let list;
  try { list = await call('get_metric_aggregates', { days: Number($('#metricDays').value) }); }
  catch (error) { toast(errorText(error), true); return; }
  const header = [t('csv.periodStart'), t('csv.deviceId'), t('csv.name'), t('inventory.location'), t('csv.samples'), 'CPU P95 %', 'CPU P99 %', 'RAM P95 %', 'RAM P99 %', t('csv.diskP95'), t('csv.diskP99'), t('csv.ingestP95')];
  const rows = list.map((item) => [csvDate(item.bucketStart), item.deviceId, item.hostName, inventory.groupOf(item.deviceId), item.sampleCount,
    item.cpuP95, item.cpuP99, item.ramP95, item.ramP99, item.diskP95, item.diskP99, item.ingestMsP95]);
  exporter.save('metrics', header, rows, button);
}

function exportTickets() {
  const header = [t('csv.ticket'), t('csv.status'), t('csv.opened'), t('csv.openedBy'), t('csv.closed'), t('csv.closedBy'), t('csv.deviceId'), t('csv.name'), t('inventory.location'), t('tickets.problem'), t('tickets.action'), t('csv.alert')];
  const rows = ticketsUi.visible().map((ticket) => [ticket.id, t(ticket.status === 'open' ? 'tickets.statusOpen' : 'tickets.statusClosed'), csvDate(ticket.createdAt), ticket.createdBy,
    csvDate(ticket.closedAt), ticket.closedBy, ticket.deviceId, ticket.hostName, inventory.groupOf(ticket.deviceId), ticket.problem, ticket.action, ticket.incidentKey]);
  exporter.save('tickets', header, rows, $('#exportTickets'));
}

$('#exportDevices').addEventListener('click', exportDevices);
$('#exportIncidents').addEventListener('click', exportIncidents);
$('#exportMetrics').addEventListener('click', exportMetrics);
$('#exportTickets').addEventListener('click', exportTickets);

// ---------- Navigation and start-up ----------

const titles = { overview: 'nav.overview', kpi: 'kpi.title', devices: 'nav.devices', alerts: 'alerts.title', tickets: 'tickets.title', pairing: 'nav.pairing', audit: 'audit.title', performance: 'nav.performance', notifications: 'nav.notifications', settings: 'nav.settings' };
function showView(name) {
  const item = document.querySelector(`.nav-item[data-view="${name}"]`);
  const allowed = !item || (!item.classList.contains('needs-admin') || hasRole('admin')) && (!item.classList.contains('needs-tech') || hasRole('technician'));
  if (auth.pending) name = 'settings';
  else if (!allowed) name = 'overview';
  currentView = titles[name] ? name : 'overview';
  document.querySelectorAll('.view').forEach((view) => view.classList.toggle('active', view.id === `view-${currentView}`));
  document.querySelectorAll('.nav-item').forEach((item) => item.classList.toggle('active', item.dataset.view === currentView));
  $('#pageTitle').textContent = t(titles[currentView]);
  if (currentView === 'audit') auditUi.refresh();
  if (currentView === 'performance') refreshPerformance();
  if (currentView === 'notifications') loadNotificationSettings();
  if (currentView === 'pairing') loadToken();
  if (currentView === 'alerts') incidentsUi.refresh();
  if (currentView === 'tickets') ticketsUi.load();
  if (currentView === 'kpi') kpiUi.refresh();
  if (currentView === 'settings') usersUi.load();
}
function toggleDevice(id) { expanded.has(id) ? expanded.delete(id) : expanded.add(id); render(); refreshHistories().then(render); }

document.querySelectorAll('.nav-item').forEach((item) => item.addEventListener('click', () => showView(item.dataset.view)));
document.addEventListener('click', (event) => { const target = event.target.closest('[data-goto]'); if (target) showView(target.dataset.goto); });
$('#allAlerts').addEventListener('click', (event) => {
  const button = event.target.closest('[data-alert-ticket]'); if (!button) return;
  const item = alertsByKey.get(button.dataset.alertTicket); if (!item) return;
  ticketsUi.openNew({ deviceId: item.id, hostName: item.name, problem: item.problem, incidentKey: item.key });
});
document.querySelectorAll('.device-grid').forEach((grid) => grid.addEventListener('click', (event) => {
  const forget = event.target.closest('[data-forget]'); if (forget) { forgetClient(forget.dataset.forget); return; }
  const edit = event.target.closest('[data-edit-inventory]'); if (edit) { inventory.openEditor(edit.dataset.editInventory, edit.dataset.host); return; }
  const start = event.target.closest('[data-start-maintenance]'); if (start) { maintenanceUi.openDialog(start.dataset.startMaintenance, start.dataset.host); return; }
  const end = event.target.closest('[data-end-maintenance]'); if (end) { maintenanceUi.end(end.dataset.endMaintenance); return; }
  const ticket = event.target.closest('[data-ticket-new]'); if (ticket) { ticketsUi.openNew({ deviceId: ticket.dataset.ticketNew, hostName: ticket.dataset.host }); return; }
  const head = event.target.closest('[data-device]'); if (head) toggleDevice(head.dataset.device);
}));
document.querySelectorAll('.device-grid').forEach((grid) => grid.addEventListener('keydown', (event) => {
  const head = event.target.closest('[data-device]');
  if (head && (event.key === 'Enter' || event.key === ' ')) { event.preventDefault(); toggleDevice(head.dataset.device); }
}));
document.querySelectorAll('.language-select:not(.period-select)').forEach((select) => select.addEventListener('change', () => changeLanguage(select.value)));
$('#search').addEventListener('input', render);
$('#secureRequire').addEventListener('change', toggleHttpsReports);
$('#copyCheckCode').addEventListener('click', () => navigator.clipboard.writeText(reportSecurity?.checkCode || '').catch(() => {}));
$('#copyToken').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText($('#token').textContent); $('#copyToken').textContent = t('pairing.copied'); setTimeout(() => ($('#copyToken').textContent = t('pairing.copy')), 1500); }
  catch { $('#copyToken').textContent = t('pairing.selectCode'); }
});
$('#mobileToggle').addEventListener('click', toggleMobileAccess);
$('#mobileRemote').addEventListener('change', setMobileRemote);
$('#copyMobileFingerprint').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(mobileAccess?.fingerprint || ''); $('#copyMobileFingerprint').textContent = t('pairing.copied'); setTimeout(() => ($('#copyMobileFingerprint').textContent = t('mobile.copyFingerprint')), 1500); }
  catch { $('#copyMobileFingerprint').textContent = t('pairing.selectCode'); }
});
$('#authForm').addEventListener('submit', submitAuth);
$('#lockButton').addEventListener('click', lockConsole);
$('#signOutButton').addEventListener('click', lockConsole);
$('#lockForm').addEventListener('submit', saveAutoLock);
$('#passwordForm').addEventListener('submit', changePassword);
$('#settingsForm').addEventListener('submit', saveNotificationSettings);
$('#testNotifications').addEventListener('click', testNotifications);
$('#refreshPerformance').addEventListener('click', refreshPerformance);
['mousemove', 'mousedown', 'keydown', 'wheel', 'touchstart'].forEach((type) => document.addEventListener(type, reportActivity, { passive: true }));

async function start() {
  try { auth = await invoke('get_auth_status'); } catch { /* keep defaults */ }
  if (auth.theme) applyAppearance(auth);
  setLanguage(auth.language);
  fillLanguageSelects();
  if (auth.authenticated) await openConsole(); else showAuth();
}
setInterval(refreshLocal, 4000);
setInterval(refreshClients, 4000);
setInterval(() => {
  if (!ready()) return;
  if (currentView === 'performance') refreshPerformance();
  incidentsUi.refresh();
  ticketsUi.load();
  // Detects the automatic lock even when no polled command is running.
  call('get_clients').catch(() => {});
}, 15000);
applyTranslations();
start();

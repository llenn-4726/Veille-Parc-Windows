// Planned maintenance: while a device is in maintenance its outage and performance alerts are
// suspended. Tag and block on the device card, and the dialog that starts a maintenance window.
import { t, translateMessage, locale } from './i18n.js';

export function setupMaintenance({ call, $, escapeHtml, onChange, toast }) {
  let windows = {};
  let editing = null;
  const nowSecs = () => Math.floor(Date.now() / 1000);
  const windowOf = (id) => { const entry = windows[id]; return entry && (entry.until == null || entry.until > nowSecs()) ? entry : null; };
  const isActive = (id) => Boolean(windowOf(id));

  /** "until 14:30" today, "until 12/12/2026 08:00" on another day. */
  function untilText(entry) {
    if (entry.until == null) return t('maintenance.untilEnded');
    const end = new Date(entry.until * 1000);
    const sameDay = end.toDateString() === new Date().toDateString();
    const time = sameDay ? end.toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' }) : end.toLocaleString(locale(), { dateStyle: 'short', timeStyle: 'short' });
    return t('maintenance.until', { time });
  }

  async function load() {
    try { windows = (await call('get_maintenance')) || {}; } catch { /* keeps the last known list */ }
  }

  function headTag(id) {
    const entry = windowOf(id);
    return entry ? ` <span class="maintenance-tag" title="${escapeHtml(untilText(entry))}">${escapeHtml(t('maintenance.tag'))}</span>` : '';
  }

  function detailsHtml(id) {
    const entry = windowOf(id);
    if (!entry) return '';
    const reason = entry.reason ? ` · ${escapeHtml(entry.reason)}` : '';
    return `<div class="maintenance-box"><b>${escapeHtml(t('maintenance.active'))}</b> ${escapeHtml(untilText(entry))}${reason}<span>${escapeHtml(t('maintenance.suspended'))}</span></div>`;
  }

  function button(id, hostName) {
    return isActive(id)
      ? `<button class="secondary-button" type="button" data-end-maintenance="${escapeHtml(id)}">${escapeHtml(t('maintenance.end'))}</button>`
      : `<button class="secondary-button" type="button" data-start-maintenance="${escapeHtml(id)}" data-host="${escapeHtml(hostName)}">${escapeHtml(t('maintenance.start'))}</button>`;
  }

  function openDialog(id, hostName) {
    editing = { id, hostName };
    $('#maintenanceTitle').textContent = t('maintenance.dialogTitle', { name: hostName });
    $('#maintenanceDuration').value = '60';
    $('#maintenanceReason').value = '';
    $('#maintenanceStatus').textContent = '';
    $('#maintenanceDialog').showModal();
  }

  async function start(event) {
    event.preventDefault();
    if (!editing) return;
    try {
      windows[editing.id] = await call('start_maintenance', { deviceId: editing.id, hostName: editing.hostName, minutes: Number($('#maintenanceDuration').value), reason: $('#maintenanceReason').value });
      $('#maintenanceDialog').close();
      onChange();
    } catch (error) {
      $('#maintenanceStatus').textContent = translateMessage(error);
    }
  }

  async function end(id) {
    try { await call('end_maintenance', { deviceId: id }); delete windows[id]; onChange(); }
    catch (error) { toast(translateMessage(error), true); }
  }

  $('#maintenanceForm').addEventListener('submit', start);
  $('#maintenanceCancel').addEventListener('click', () => $('#maintenanceDialog').close());
  return { load, isActive, headTag, detailsHtml, button, openDialog, end, windows: () => windows };
}

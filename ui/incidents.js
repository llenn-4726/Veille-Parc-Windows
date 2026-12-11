// Incident history: past outages and performance incidents with their duration, how often
// each device fails and how each incident ended. Filtered by period and by location.
import { t, locale } from './i18n.js';

/** "45 s", "12 min", "2 h 05 min", "3 d 4 h". */
export function humanDuration(seconds) {
  const value = Math.max(0, Math.round(seconds));
  if (value < 60) return t('dur.seconds', { s: value });
  if (value < 3600) return t('dur.minutes', { m: Math.round(value / 60) });
  if (value < 86_400) return t('dur.hours', { h: Math.floor(value / 3600), m: String(Math.floor((value % 3600) / 60)).padStart(2, '0') });
  return t('dur.days', { d: Math.floor(value / 86_400), h: Math.floor((value % 86_400) / 3600) });
}

export function setupIncidents({ call, $, escapeHtml, inventory, ticketsFor = () => [] }) {
  let records = [];
  let days = 30;
  const now = () => Math.floor(Date.now() / 1000);
  const durationOf = (record) => (record.endedAt ?? now()) - record.startedAt;
  // Receiver incidents (latency, HTTP errors) belong to the admin computer.
  const deviceOf = (record) => record.deviceId || 'local';
  const typeLabel = (record) => (record.kind === 'offline' ? t('incidents.offline') : t(`metric.${record.metric}`));

  // At least 30 days are loaded so the device details can always show their 30-day summary.
  async function refresh() {
    try { records = await call('get_incident_history', { days: Math.max(days, 30) }); render(); }
    catch { /* shown as an empty history */ }
  }

  function visible() {
    const start = now() - days * 86_400;
    return records.filter((record) => (record.endedAt ?? now()) >= start && inventory.matches(deviceOf(record)));
  }

  /** Incidents of a device in the last 30 days and its time offline, in seconds. */
  function statsData(deviceId) {
    const start = now() - 30 * 86_400;
    const list = records.filter((record) => deviceOf(record) === deviceId && (record.endedAt ?? now()) >= start);
    const downtime = list.filter((record) => record.kind === 'offline').reduce((sum, record) => sum + durationOf(record), 0);
    return { count: list.length, downtime };
  }

  /** "3 incident(s) in 30 days · 2 h 05 min offline" for the device details. */
  function statsFor(deviceId) {
    const { count, downtime } = statsData(deviceId);
    return count ? t('incidents.deviceStats', { count, downtime: humanDuration(downtime) }) : t('incidents.deviceNone');
  }

  function render() {
    if (!$('#incidentRows')) return;
    const list = visible();
    const closed = list.filter((record) => record.endedAt != null);
    const downtime = list.filter((record) => record.kind === 'offline').reduce((sum, record) => sum + durationOf(record), 0);
    const mean = closed.length ? closed.reduce((sum, record) => sum + durationOf(record), 0) / closed.length : 0;
    const open = list.length - closed.length;
    $('#incidentSummary').innerHTML = [
      [t('incidents.count'), String(list.length), ''],
      [t('incidents.downtime'), humanDuration(downtime), ''],
      [t('incidents.mean'), closed.length ? humanDuration(mean) : '—', ''],
      [t('incidents.open'), String(open), open ? 'red' : ''],
    ].map(([label, value, tone]) => `<article><span>${escapeHtml(label)}</span><strong class="${tone}">${escapeHtml(value)}</strong></article>`).join('');

    // Per device: how often it fails and how long it stays down.
    const byDevice = new Map();
    for (const record of list) {
      const id = deviceOf(record);
      const entry = byDevice.get(id) || { name: record.hostName, count: 0, outages: 0, downtime: 0, total: 0, closed: 0, last: 0 };
      entry.count += 1;
      if (record.kind === 'offline') { entry.outages += 1; entry.downtime += durationOf(record); }
      if (record.endedAt != null) { entry.total += durationOf(record); entry.closed += 1; }
      entry.last = Math.max(entry.last, record.startedAt);
      byDevice.set(id, entry);
    }
    const rows = [...byDevice.entries()].sort((a, b) => b[1].count - a[1].count || b[1].downtime - a[1].downtime);
    $('#incidentDeviceRows').innerHTML = rows.length ? rows.map(([id, entry]) => `<tr>
      <td><b>${escapeHtml(entry.name)}</b></td><td>${escapeHtml(inventory.groupOf(id) || '—')}</td><td>${entry.count}</td><td>${entry.outages}</td>
      <td>${escapeHtml(humanDuration(entry.downtime))}</td><td>${entry.closed ? escapeHtml(humanDuration(entry.total / entry.closed)) : '—'}</td>
      <td>${escapeHtml(new Date(entry.last * 1000).toLocaleString(locale()))}</td></tr>`).join('')
      : `<tr><td colspan="7" class="table-empty">${escapeHtml(t('incidents.none'))}</td></tr>`;

    $('#incidentRows').innerHTML = list.length ? list.map((record) => {
      const peak = record.kind === 'offline' ? '—' : `${Number(record.peak).toLocaleString(locale(), { maximumFractionDigits: 1 })} ${record.unit} (${t('incidents.threshold', { value: record.threshold, unit: record.unit })})`;
      const state = record.endedAt == null
        ? `<span class="event-pill event-danger">${escapeHtml(t('resolution.open'))}</span>`
        : `<span class="event-pill">${escapeHtml(t(`resolution.${record.resolution}`))}</span>`;
      const linked = ticketsFor(record.id).map((ticket) => ` <span class="ticket-number" title="${escapeHtml(ticket.problem)}">#${ticket.id}</span>`).join('');
      return `<tr><td>${escapeHtml(new Date(record.startedAt * 1000).toLocaleString(locale()))}</td><td><b>${escapeHtml(record.hostName)}</b></td>
        <td>${escapeHtml(inventory.groupOf(deviceOf(record)) || '—')}</td><td>${escapeHtml(typeLabel(record))}</td><td>${escapeHtml(peak)}</td>
        <td>${escapeHtml(humanDuration(durationOf(record)))}${record.endedAt == null ? ` <span class="table-sub">${escapeHtml(t('incidents.ongoing'))}</span>` : ''}</td><td>${state}${linked}</td></tr>`;
    }).join('') : `<tr><td colspan="7" class="table-empty">${escapeHtml(t('incidents.none'))}</td></tr>`;
  }

  $('#incidentDays').addEventListener('change', (event) => { days = Number(event.target.value); refresh(); });
  return { refresh, render, statsFor, statsData, visible, records: () => records };
}

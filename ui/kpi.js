// Key indicators: availability, MTTR, MTBF, incident rate and tickets for a period, compared
// with the period before, and the service level (SLA) of each location with its dialog.
import { t, translateMessage, locale } from './i18n.js';
import { humanDuration } from './incidents.js';

export function setupKpi({ call, $, escapeHtml, toast }) {
  let data = null;
  let editing = null;

  const number = (value, digits) => Number(value).toLocaleString(locale(), { minimumFractionDigits: digits, maximumFractionDigits: digits });
  const percent = (value) => (value == null ? '—' : `${number(value, 2)} %`);
  const duration = (secs) => (secs == null ? '—' : humanDuration(secs));

  /**
   * Change against the previous period. `better` is 'up' when a higher value is good.
   * Availability is compared in points, the rest in percent.
   */
  function delta(current, previous, better, points = false) {
    if (current == null || previous == null) return `<span class="kpi-delta">${escapeHtml(t('kpi.noComparison'))}</span>`;
    const change = points ? current - previous : previous === 0 ? (current === 0 ? 0 : null) : ((current - previous) / previous) * 100;
    if (change == null) return `<span class="kpi-delta worse">${escapeHtml(t('kpi.newSincePrevious'))}</span>`;
    if (Math.abs(change) < (points ? 0.005 : 0.5)) return `<span class="kpi-delta">${escapeHtml(t('kpi.stable'))}</span>`;
    const good = better === 'up' ? change > 0 : change < 0;
    const sign = change > 0 ? '+' : '−';
    const text = points ? t('kpi.deltaPoints', { value: `${sign}${number(Math.abs(change), 2)}` }) : t('kpi.deltaPercent', { value: `${sign}${number(Math.abs(change), 0)}` });
    return `<span class="kpi-delta ${good ? 'better' : 'worse'}">${escapeHtml(text)}</span>`;
  }

  function tile(label, value, sub, change, help) {
    return `<article class="kpi-tile" title="${escapeHtml(help)}"><div class="metric-label">${escapeHtml(label)}</div>
      <div class="kpi-value">${escapeHtml(value)}</div><div class="kpi-sub">${escapeHtml(sub)}</div>${change}</article>`;
  }

  function render() {
    if (!data) return;
    const { current: c, previous: p } = data;
    $('#kpiTiles').innerHTML = [
      tile(t('kpi.availability'), percent(c.availability), t('kpi.downtime', { time: humanDuration(c.downtimeSecs), devices: c.devices }), delta(c.availability, p.availability, 'up', true), t('kpi.availabilityHelp')),
      tile(t('kpi.mttr'), duration(c.mttrSecs), t('kpi.outages', { count: c.outages }), delta(c.mttrSecs, p.mttrSecs, 'down'), t('kpi.mttrHelp')),
      tile(t('kpi.mtbf'), duration(c.mtbfSecs), t('kpi.mtbfSub'), delta(c.mtbfSecs, p.mtbfSecs, 'up'), t('kpi.mtbfHelp')),
      tile(t('kpi.incidentsWeek'), number(c.incidentsPerWeek, 1), t('kpi.incidentsSplit', { outages: c.outages, performance: c.performanceIncidents }), delta(c.incidentsPerWeek, p.incidentsPerWeek, 'down'), t('kpi.incidentsHelp')),
      tile(t('kpi.ticketsOpen'), String(c.ticketsOpen), t('kpi.ticketsFlow', { opened: c.ticketsOpened, closed: c.ticketsClosed }), delta(c.ticketsOpen, p.ticketsOpen, 'down'), t('kpi.ticketsHelp')),
      tile(t('kpi.ticketResolution'), duration(c.ticketResolutionSecs), t('kpi.ticketResolutionSub'), delta(c.ticketResolutionSecs, p.ticketResolutionSecs, 'down'), t('kpi.ticketResolutionHelp')),
    ].join('');

    const rows = data.locations.map((line) => {
      const name = line.location || t('groups.none');
      const target = line.target ? `${number(line.target.availability, 2)} % · ${duration(line.target.restoreHours * 3600)}` : '—';
      const status = line.slaMet == null ? `<span class="event-pill event-muted">${escapeHtml(t('kpi.noTarget'))}</span>`
        : line.slaMet ? `<span class="event-pill">${escapeHtml(t('kpi.slaMet'))}</span>` : `<span class="event-pill event-danger">${escapeHtml(t('kpi.slaMissed'))}</span>`;
      const late = line.target ? String(line.lateRestores) : '—';
      return `<tr><td><b>${escapeHtml(name)}</b></td><td>${line.devices}</td><td>${escapeHtml(percent(line.availability))}</td><td>${escapeHtml(target)}</td>
        <td>${line.outages}</td><td>${escapeHtml(duration(line.mttrSecs))}</td><td>${escapeHtml(late)}</td><td>${status}</td>
        <td><button class="secondary-button compact-button" type="button" data-sla-edit="${escapeHtml(line.location)}">${escapeHtml(t(line.target ? 'kpi.editTarget' : 'kpi.setTarget'))}</button></td></tr>`;
    }).join('');
    $('#slaRows').innerHTML = rows || `<tr><td colspan="9" class="table-empty">${escapeHtml(t('kpi.noDevices'))}</td></tr>`;
    const since = new Date(data.current.start * 1000).toLocaleDateString(locale(), { dateStyle: 'medium' });
    $('#kpiPeriodNote').textContent = t('kpi.periodNote', { date: since });
  }

  async function refresh() {
    try { data = await call('get_kpis', { days: Number($('#kpiDays').value) || 30 }); render(); }
    catch (error) { $('#kpiTiles').innerHTML = `<p class="channel-status status-error">${escapeHtml(translateMessage(String(error)))}</p>`; }
  }

  function openTarget(location) {
    const line = data?.locations.find((entry) => entry.location === location);
    editing = location;
    $('#slaTitle').textContent = t('kpi.targetTitle', { location: location || t('groups.none') });
    $('#slaAvailability').value = line?.target?.availability ?? 99;
    $('#slaRestore').value = line?.target?.restoreHours ?? 4;
    $('#slaRemove').hidden = !line?.target;
    $('#slaStatus').textContent = '';
    $('#slaDialog').showModal();
  }

  async function save(target) {
    try {
      await call('save_sla_target', { location: editing, target });
      $('#slaDialog').close();
      toast(t(target ? 'kpi.targetSaved' : 'kpi.targetRemoved'));
      await refresh();
    } catch (error) { $('#slaStatus').textContent = translateMessage(String(error)); }
  }

  $('#kpiDays').addEventListener('change', refresh);
  $('#slaRows').addEventListener('click', (event) => {
    const button = event.target.closest('[data-sla-edit]');
    if (button) openTarget(button.dataset.slaEdit);
  });
  $('#slaForm').addEventListener('submit', (event) => {
    event.preventDefault();
    save({ availability: Number($('#slaAvailability').value), restoreHours: Number($('#slaRestore').value) });
  });
  $('#slaRemove').addEventListener('click', () => save(null));
  $('#slaCancel').addEventListener('click', () => $('#slaDialog').close());

  return { refresh, render };
}

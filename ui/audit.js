// Activity log: period, category and text filters, CSV export of every matching event, and how
// long the log is kept. Events are read from the console's daily files.
import { t, translateDetail, translateMessage, locale } from './i18n.js';
import { csvDate } from './csv-export.js';

const SHOWN = 500;
const DAY = 86400;

export function setupAudit({ call, $, escapeHtml, exporter, toast }) {
  let page = null;
  let loading = false;

  const label = (event) => { const text = t(`event.${event.eventType}`); return text.startsWith('event.') ? event.eventType : text; };
  const device = (event) => event.deviceName || event.deviceId || '';
  /** Events of the loaded period that match the text typed in the search box. */
  function matching() {
    if (!page) return [];
    const words = $('#auditSearch').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) return page.events;
    return page.events.filter((event) => {
      const text = [label(event), event.user, device(event), event.sourceIp, translateDetail(event.details)].join(' ').toLowerCase();
      return words.every((word) => text.includes(word));
    });
  }

  function render() {
    if (!page) return;
    const events = matching();
    $('#auditRows').innerHTML = events.length ? events.slice(0, SHOWN).map((event) => {
      const danger = /failed|anomaly|locked/.test(event.eventType);
      return `<tr><td>${escapeHtml(new Date(event.timestamp * 1000).toLocaleString(locale()))}</td>
        <td><span class="event-pill ${danger ? 'event-danger' : ''}">${escapeHtml(label(event))}</span></td>
        <td>${escapeHtml(event.user || '—')}</td><td>${escapeHtml(device(event) || '—')}</td><td>${escapeHtml(event.sourceIp || '—')}</td>
        <td>${escapeHtml(translateDetail(event.details))}</td></tr>`;
    }).join('') : `<tr><td colspan="6" class="table-empty">${t('audit.empty')}</td></tr>`;
    const count = events.length;
    $('#auditCount').textContent = count > SHOWN ? t('audit.countShown', { shown: SHOWN, count }) : t('audit.count', { count });
    if (page.truncated) $('#auditCount').textContent += ` ${t('audit.truncated')}`;
    $('#auditRetention').value = String(page.retentionDays);
    $('#auditRetentionNote').textContent = t('audit.retentionNote', { days: page.retentionDays });
  }

  async function refresh() {
    if (loading) return;
    loading = true;
    const days = Number($('#auditPeriod').value);
    const query = { from: days ? Math.floor(Date.now() / 1000) - days * DAY : null, category: $('#auditCategory').value };
    try { page = await call('get_audit_log', { query }); render(); }
    catch (error) { $('#auditRows').innerHTML = `<tr><td colspan="6" class="table-empty">${escapeHtml(t('audit.unavailable', { error: translateMessage(error) }))}</td></tr>`; }
    finally { loading = false; }
  }

  function exportCsv() {
    const events = matching();
    const header = [t('audit.date'), t('audit.event'), t('audit.category'), t('audit.user'), t('audit.source'), t('audit.ip'), t('audit.detail'), t('audit.code')];
    const rows = events.map((event) => [csvDate(event.timestamp), label(event), t(`audit.category.${category(event.eventType)}`), event.user, device(event), event.sourceIp, translateDetail(event.details), event.eventType]);
    exporter.save('activity-log', header, rows, $('#exportAudit'));
  }

  async function saveRetention() {
    const days = Number($('#auditRetention').value);
    if (page && days < page.retentionDays && !window.confirm(t('audit.retentionConfirm', { days }))) { $('#auditRetention').value = String(page.retentionDays); return; }
    try { await call('set_audit_retention', { days }); toast(t('audit.retentionSaved', { days })); await refresh(); }
    catch (error) { toast(translateMessage(error), true); }
  }

  $('#refreshAudit').addEventListener('click', refresh);
  $('#auditPeriod').addEventListener('change', refresh);
  $('#auditCategory').addEventListener('change', refresh);
  $('#auditSearch').addEventListener('input', render);
  $('#exportAudit').addEventListener('click', exportCsv);
  $('#auditRetention').addEventListener('change', saveRetention);

  return { refresh, render };
}

/** Same groups as the console's filter (audit_category in main.rs). */
export function category(eventType) {
  const starts = (...prefixes) => prefixes.some((prefix) => eventType.startsWith(prefix));
  if (starts('ticket_', 'sla_')) return 'tickets';
  if (starts('client_', 'inventory_', 'maintenance_') || eventType === 'mobile_connected') return 'devices';
  if (starts('performance_', 'notification_')) return 'alerts';
  if (starts('admin_', 'user_', 'account', 'security_', 'pairing_', 'mobile_')) return 'security';
  return 'system';
}

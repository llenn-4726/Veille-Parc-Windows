// Intervention tickets: a problem on a device, the action taken, when the ticket was opened and
// closed, and optionally the alert it comes from. The "Interventions" view and its dialog.
import { t, translateMessage, locale } from './i18n.js';

export function setupTickets({ call, $, escapeHtml, inventory, devices, onChange, toast }) {
  let tickets = [];
  let statusFilter = 'open';
  // { mode: 'new' | 'edit' | 'close', ticket?, deviceId?, hostName?, incidentKey? }
  let editing = null;
  const when = (timestamp) => new Date(timestamp * 1000).toLocaleString(locale(), { dateStyle: 'short', timeStyle: 'short' });

  async function load() {
    try { tickets = (await call('get_tickets')) || []; render(); } catch { /* keeps the last known list */ }
  }

  const openFor = (deviceId) => tickets.filter((ticket) => ticket.status === 'open' && ticket.deviceId === deviceId);
  const openForAlert = (key) => tickets.find((ticket) => ticket.status === 'open' && key && ticket.incidentKey === key);
  const forIncident = (recordId) => tickets.filter((ticket) => recordId && ticket.incidentId === recordId);
  const visible = () => tickets.filter((ticket) => (statusFilter === 'all' || ticket.status === statusFilter) && inventory.matches(ticket.deviceId));

  function card(ticket) {
    const open = ticket.status === 'open';
    const group = inventory.groupOf(ticket.deviceId);
    const meta = [
      `<b>${escapeHtml(ticket.hostName || ticket.deviceId)}</b>${group ? ` · ${escapeHtml(group)}` : ''}`,
      escapeHtml(t('tickets.openedBy', { date: when(ticket.createdAt), name: ticket.createdBy || '—' })),
      ticket.closedAt ? escapeHtml(t('tickets.closedBy', { date: when(ticket.closedAt), name: ticket.closedBy || '—' })) : '',
      ticket.incidentKey ? `<span class="ticket-link">${escapeHtml(t('tickets.fromAlert'))}</span>` : '',
    ].filter(Boolean).join(' · ');
    return `<article class="ticket-card ${open ? 'open' : 'closed'}">
      <div class="ticket-head"><span class="ticket-number">#${ticket.id}</span><b class="ticket-problem">${escapeHtml(ticket.problem)}</b>
        <span class="event-pill ${open ? 'event-warning' : ''}">${escapeHtml(t(open ? 'tickets.statusOpen' : 'tickets.statusClosed'))}</span></div>
      <div class="ticket-meta">${meta}</div>
      ${ticket.action ? `<div class="ticket-action"><b>${escapeHtml(t('tickets.action'))}</b>${escapeHtml(ticket.action)}</div>` : ''}
      <div class="ticket-buttons">
        <button class="secondary-button" type="button" data-ticket-edit="${ticket.id}">${escapeHtml(t('tickets.edit'))}</button>
        ${open ? `<button class="primary-button" type="button" data-ticket-close="${ticket.id}">${escapeHtml(t('tickets.close'))}</button>`
               : `<button class="secondary-button" type="button" data-ticket-reopen="${ticket.id}">${escapeHtml(t('tickets.reopen'))}</button>`}
      </div>
    </article>`;
  }

  function render() {
    const count = tickets.filter((ticket) => ticket.status === 'open').length;
    $('#menuTicketCount').textContent = count;
    $('#menuTicketCount').hidden = count === 0;
    const list = visible();
    $('#ticketList').innerHTML = list.length ? list.map(card).join('') : `<div class="empty-state">${escapeHtml(t(statusFilter === 'open' ? 'tickets.noneOpen' : 'tickets.none'))}</div>`;
  }

  /** Open tickets of a device, for its expanded card. */
  function deviceHtml(deviceId, hostName) {
    const open = openFor(deviceId);
    const items = open.map((ticket) => `<li><span class="ticket-number">#${ticket.id}</span> ${escapeHtml(ticket.problem)}</li>`).join('');
    return `<div class="details-title" style="margin-top:16px">${escapeHtml(t('tickets.deviceTitle'))}</div>
      ${open.length ? `<ul class="device-tickets">${items}</ul>` : `<div class="inventory-empty">${escapeHtml(t('tickets.deviceNone'))}</div>`}
      <button class="link-button device-ticket-new" type="button" data-ticket-new="${escapeHtml(deviceId)}" data-host="${escapeHtml(hostName)}">${escapeHtml(t('tickets.new'))}</button>`;
  }

  function fillDevices(selected) {
    const list = devices();
    $('#ticketDevice').innerHTML = list.map((device) => `<option value="${escapeHtml(device.id)}">${escapeHtml(device.name)}${inventory.groupOf(device.id) ? ` · ${escapeHtml(inventory.groupOf(device.id))}` : ''}</option>`).join('');
    if (selected) $('#ticketDevice').value = selected;
  }

  function openDialog(state) {
    editing = state;
    const ticket = state.ticket;
    const fresh = state.mode === 'new';
    $('#ticketTitle').textContent = fresh ? t('tickets.newTitle') : t(state.mode === 'close' ? 'tickets.closeTitle' : 'tickets.editTitle', { id: ticket.id, name: ticket.hostName });
    $('#ticketDeviceField').hidden = !fresh;
    if (fresh) fillDevices(state.deviceId);
    $('#ticketProblem').value = fresh ? (state.problem || '') : ticket.problem;
    $('#ticketAction').value = fresh ? '' : ticket.action;
    $('#ticketActionLabel').textContent = t(state.mode === 'close' ? 'tickets.actionRequired' : 'tickets.actionOptional');
    $('#ticketSubmit').textContent = t(state.mode === 'close' ? 'tickets.closeConfirm' : fresh ? 'tickets.create' : 'inventory.save');
    $('#ticketLinked').hidden = !(fresh ? state.incidentKey : ticket.incidentKey);
    $('#ticketStatus').textContent = '';
    $('#ticketDialog').showModal();
    (state.mode === 'close' ? $('#ticketAction') : $('#ticketProblem')).focus();
  }

  function openNew({ deviceId = '', hostName = '', problem = '', incidentKey = '' } = {}) { openDialog({ mode: 'new', deviceId, hostName, problem, incidentKey }); }
  const byId = (id) => tickets.find((ticket) => ticket.id === Number(id));

  async function submit(event) {
    event.preventDefault();
    if (!editing) return;
    const problem = $('#ticketProblem').value, action = $('#ticketAction').value;
    try {
      if (editing.mode === 'new') {
        const deviceId = $('#ticketDevice').value;
        const hostName = devices().find((device) => device.id === deviceId)?.name || editing.hostName || deviceId;
        await call('create_ticket', { deviceId, hostName, problem, action, incidentKey: editing.incidentKey || null });
      } else {
        const { ticket } = editing;
        if (editing.mode === 'edit' || problem.trim() !== ticket.problem) await call('update_ticket', { id: ticket.id, problem, action });
        if (editing.mode === 'close') await call('close_ticket', { id: ticket.id, action });
      }
      $('#ticketDialog').close();
      await load();
      onChange();
    } catch (error) {
      $('#ticketStatus').textContent = translateMessage(error);
    }
  }

  async function reopen(id) {
    try { await call('reopen_ticket', { id: Number(id) }); await load(); onChange(); }
    catch (error) { toast(translateMessage(error), true); }
  }

  $('#ticketForm').addEventListener('submit', submit);
  $('#ticketCancel').addEventListener('click', () => $('#ticketDialog').close());
  $('#ticketStatusFilter').addEventListener('change', (event) => { statusFilter = event.target.value; render(); });
  $('#ticketNew').addEventListener('click', () => openNew());
  $('#ticketList').addEventListener('click', (event) => {
    const edit = event.target.closest('[data-ticket-edit]'); if (edit) { openDialog({ mode: 'edit', ticket: byId(edit.dataset.ticketEdit) }); return; }
    const close = event.target.closest('[data-ticket-close]'); if (close) { openDialog({ mode: 'close', ticket: byId(close.dataset.ticketClose) }); return; }
    const again = event.target.closest('[data-ticket-reopen]'); if (again) reopen(again.dataset.ticketReopen);
  });

  return { load, render, openNew, openForAlert, forIncident, deviceHtml, visible, all: () => tickets };
}

// Locations (groups) and asset records of the devices: the location filter shared by the
// device list and the alerts, the "Inventory" block of each card and its edit dialog.
import { t, translateMessage, locale } from './i18n.js';

export const NO_GROUP = '__none__';
const DAY_MS = 86_400_000;

export function setupInventory({ call, $, escapeHtml, onChange }) {
  let profiles = {};
  let filter = '';
  let filterSignature = '';
  let editing = null;

  const profileOf = (id) => profiles[id] || {};
  const groupOf = (id) => profileOf(id).group || '';
  const groups = () => [...new Set(Object.values(profiles).map((profile) => profile.group).filter(Boolean))].sort((a, b) => a.localeCompare(b, locale()));
  const matches = (id) => !filter || (filter === NO_GROUP ? !groupOf(id) : groupOf(id) === filter);
  const formatDate = (iso) => (iso ? new Date(`${iso}T12:00:00`).toLocaleDateString(locale()) : '');

  /** Rebuilds the location selects only when the list of locations or the language changes. */
  function fillFilters(force = false) {
    const list = groups();
    const signature = `${t('groups.all')}|${list.join('|')}`;
    if (!force && signature === filterSignature) return;
    filterSignature = signature;
    if (filter && filter !== NO_GROUP && !list.includes(filter)) filter = '';
    const options = `<option value="">${escapeHtml(t('groups.all'))}</option>${list.map((group) => `<option value="${escapeHtml(group)}">${escapeHtml(group)}</option>`).join('')}<option value="${NO_GROUP}">${escapeHtml(t('groups.none'))}</option>`;
    document.querySelectorAll('.group-filter').forEach((select) => { select.innerHTML = options; select.value = filter; });
    $('#groupSuggestions').innerHTML = list.map((group) => `<option value="${escapeHtml(group)}"></option>`).join('');
  }

  async function load() {
    try { profiles = (await call('get_device_profiles')) || {}; fillFilters(); }
    catch { /* the device list reports read errors */ }
  }

  /** Warranty state for display: level "ok", "soon" (60 days or less) or "expired". */
  function warranty(profile) {
    if (!profile.warrantyEnd) return null;
    const end = new Date(`${profile.warrantyEnd}T23:59:59`).getTime();
    const days = Math.ceil((end - Date.now()) / DAY_MS);
    if (days < 0) return { level: 'expired', text: t('inventory.warrantyExpired', { date: formatDate(profile.warrantyEnd) }) };
    if (days <= 60) return { level: 'soon', text: t('inventory.warrantyEnds', { days }) };
    return { level: 'ok', text: t('inventory.warrantyUntil', { date: formatDate(profile.warrantyEnd) }) };
  }

  /** Small tags next to the device name: location, and a warranty warning when needed. */
  function headTags(id) {
    const profile = profileOf(id);
    const tags = [];
    if (profile.group) tags.push(`<span class="group-tag">${escapeHtml(profile.group)}</span>`);
    const state = warranty(profile);
    if (state && state.level !== 'ok') tags.push(`<span class="warranty-tag ${state.level}">${escapeHtml(state.level === 'expired' ? t('inventory.expiredShort') : t('inventory.soonShort'))}</span>`);
    return tags.join('');
  }

  function detailsHtml(id, stats) {
    const profile = profileOf(id);
    const state = warranty(profile);
    const field = (label, value, extra = '') => `<div class="inventory-item"><b>${escapeHtml(label)}</b>${value ? escapeHtml(value) : '<span class="muted">—</span>'}${extra}</div>`;
    const empty = !Object.values(profile).some(Boolean);
    return `<div class="details-title" style="margin-top:16px">${t('inventory.title')}</div>
      ${empty ? `<p class="inventory-empty">${escapeHtml(t('inventory.empty'))}</p>` : `<div class="inventory-grid">
        ${field(t('inventory.location'), profile.group)}
        ${field(t('inventory.owner'), profile.owner)}
        ${field(t('inventory.number'), profile.inventoryNumber)}
        ${field(t('inventory.purchase'), formatDate(profile.purchaseDate))}
        ${field(t('inventory.warranty'), formatDate(profile.warrantyEnd), state ? `<small class="warranty-${state.level}">${escapeHtml(state.text)}</small>` : '')}
      </div>${profile.notes ? `<p class="inventory-notes">${escapeHtml(profile.notes)}</p>` : ''}`}
      ${stats ? `<p class="inventory-stats">${escapeHtml(stats)}</p>` : ''}`;
  }

  function openEditor(id, hostName) {
    editing = { id, hostName };
    const profile = profileOf(id);
    $('#inventoryTitle').textContent = t('inventory.dialogTitle', { name: hostName });
    $('#inventoryGroup').value = profile.group || '';
    $('#inventoryOwner').value = profile.owner || '';
    $('#inventoryNumber').value = profile.inventoryNumber || '';
    $('#inventoryPurchase').value = profile.purchaseDate || '';
    $('#inventoryWarranty').value = profile.warrantyEnd || '';
    $('#inventoryNotes').value = profile.notes || '';
    $('#inventoryStatus').textContent = '';
    $('#inventoryDialog').showModal();
    $('#inventoryGroup').focus();
  }

  async function save(event) {
    event.preventDefault();
    if (!editing) return;
    const profile = {
      group: $('#inventoryGroup').value, owner: $('#inventoryOwner').value, inventoryNumber: $('#inventoryNumber').value,
      purchaseDate: $('#inventoryPurchase').value, warrantyEnd: $('#inventoryWarranty').value, notes: $('#inventoryNotes').value,
    };
    try {
      const saved = await call('save_device_profile', { deviceId: editing.id, hostName: editing.hostName, profile });
      if (Object.values(saved).some(Boolean)) profiles[editing.id] = saved; else delete profiles[editing.id];
      $('#inventoryDialog').close();
      fillFilters();
      onChange();
    } catch (error) {
      $('#inventoryStatus').textContent = translateMessage(error);
    }
  }

  $('#inventoryForm').addEventListener('submit', save);
  $('#inventoryCancel').addEventListener('click', () => $('#inventoryDialog').close());
  document.querySelectorAll('.group-filter').forEach((select) => select.addEventListener('change', () => {
    filter = select.value;
    document.querySelectorAll('.group-filter').forEach((other) => { other.value = filter; });
    onChange();
  }));

  return { load, matches, groupOf, headTags, detailsHtml, openEditor, fillFilters: () => fillFilters(true), profiles: () => profiles };
}

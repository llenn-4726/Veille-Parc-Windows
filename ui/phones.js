// Phones allowed to open the read-only fleet view, each with its own code (Pair a client).
// A new phone gets a code shown once, with a QR code of its pairing link.
import { t, translateMessage, locale } from './i18n.js';

export function setupPhones({ call, $, escapeHtml, reload }) {
  let addresses = [];
  const date = (seconds) => new Date(seconds * 1000).toLocaleDateString(locale(), { dateStyle: 'medium' });
  const dateTime = (seconds) => new Date(seconds * 1000).toLocaleString(locale(), { dateStyle: 'short', timeStyle: 'short' });
  const status = (message, isError = false) => { $('#phonesStatus').textContent = message; $('#phonesStatus').className = `channel-status ${isError ? 'status-error' : 'status-ok'}`; };

  function render(access, ipv4) {
    addresses = ipv4;
    const phones = access?.phones || [];
    $('#phoneRows').innerHTML = phones.length ? phones.map((phone) => {
      const name = phone.shared ? `<em>${escapeHtml(t('phones.shared'))}</em>` : `<strong>${escapeHtml(phone.name)}</strong>`;
      const added = `${date(phone.createdAt)}${phone.createdBy ? ` · ${escapeHtml(phone.createdBy)}` : ''}`;
      const used = phone.lastUsed ? `${dateTime(phone.lastUsed)}${phone.lastIp ? ` · ${escapeHtml(phone.lastIp)}` : ''}` : t('users.never');
      const expires = phone.expired ? `<span class="event-pill event-danger">${t('phones.expired')}</span>` : phone.expiresAt ? date(phone.expiresAt) : t('phones.noExpiry');
      return `<tr><td>${name}</td><td>${added}</td><td>${used}</td><td>${expires}</td>
        <td><div class="row-actions"><button class="secondary-button compact-button danger-button" type="button" data-phone-revoke="${escapeHtml(phone.id)}" data-name="${escapeHtml(phone.shared ? t('phones.shared') : phone.name)}">${t('phones.revoke')}</button></div></td></tr>`;
    }).join('') : `<tr><td colspan="5" class="table-empty">${t('phones.none')}</td></tr>`;
    $('#phonesSharedHint').hidden = !phones.some((phone) => phone.shared);
  }

  function openDialog() {
    $('#phoneForm').hidden = false; $('#phoneResult').hidden = true;
    $('#phoneName').value = ''; $('#phoneDays').value = '365'; $('#phoneDialogStatus').textContent = '';
    $('#phoneHost').innerHTML = addresses.map((ip) => `<option value="${escapeHtml(ip)}">${escapeHtml(ip)}</option>`).join('');
    $('#phoneHostField').hidden = addresses.length < 2;
    $('#phoneDialog').showModal();
    $('#phoneName').focus();
  }

  $('#addPhone').addEventListener('click', () => {
    if (!addresses.length) { status(t('pairing.noIpv4'), true); return; }
    openDialog();
  });
  $('#phoneForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const pairing = await call('add_phone', { name: $('#phoneName').value, days: Number($('#phoneDays').value), host: $('#phoneHost').value || addresses[0] });
      // The SVG is drawn by the console from its own data (pairing link).
      $('#phoneQr').innerHTML = pairing.qrSvg;
      $('#phoneCode').textContent = pairing.code.match(/.{1,4}/g).join(' ');
      $('#phoneLink').value = pairing.link;
      $('#phoneResultTitle').textContent = t('phones.readyTitle', { name: pairing.name });
      $('#phoneForm').hidden = true; $('#phoneResult').hidden = false;
      await reload();
    } catch (error) { $('#phoneDialogStatus').textContent = translateMessage(error); }
  });
  $('#phoneCancel').addEventListener('click', () => $('#phoneDialog').close());
  // The code is never shown again: clear it from the page when the dialog closes.
  $('#phoneDialog').addEventListener('close', () => { $('#phoneQr').innerHTML = ''; $('#phoneCode').textContent = ''; $('#phoneLink').value = ''; });
  $('#phoneDone').addEventListener('click', () => $('#phoneDialog').close());
  $('#phoneCopyLink').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('#phoneLink').value); $('#phoneCopyLink').textContent = t('pairing.copied'); setTimeout(() => ($('#phoneCopyLink').textContent = t('phones.copyLink')), 1500); } catch { $('#phoneLink').select(); }
  });
  $('#phoneRows').addEventListener('click', async (event) => {
    const button = event.target.closest('[data-phone-revoke]');
    if (!button || !window.confirm(t('phones.revokeConfirm', { name: button.dataset.name }))) return;
    try { await call('revoke_phone', { id: button.dataset.phoneRevoke }); status(t('phones.revoked', { name: button.dataset.name })); await reload(); }
    catch (error) { status(translateMessage(error), true); }
  });

  return { render };
}

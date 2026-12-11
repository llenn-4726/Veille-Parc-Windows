// Two-factor authentication settings: setup with a QR code, recovery codes, turning it off.
import { t, translateMessage } from './i18n.js';

export function setupTwoFactor({ call, $, escapeHtml, getAuth, refreshAuth }) {
  const status = (message, isError = false) => { $('#tfaStatus').textContent = message; $('#tfaStatus').className = `channel-status ${isError ? 'status-error' : 'status-ok'}`; };
  const show = (part) => ['#tfaOff', '#tfaSetup', '#tfaCodes', '#tfaOn'].forEach((id) => { $(id).hidden = id !== part; });
  let codesShown = false;

  function render() {
    const auth = getAuth();
    $('#tfaState').textContent = auth.twoFactor ? t('tfa.stateOn', { count: auth.recoveryCodesLeft }) : t('tfa.stateOff');
    $('#tfaState').className = `tfa-state ${auth.twoFactor ? 'on' : ''}`;
    if (codesShown || !$('#tfaSetup').hidden) return;
    show(auth.twoFactor ? '#tfaOn' : '#tfaOff');
  }

  function showCodes(codes) {
    codesShown = true;
    $('#tfaCodeList').innerHTML = codes.map((code) => `<li><code>${escapeHtml(code)}</code></li>`).join('');
    $('#tfaCodeList').dataset.codes = codes.join('\n');
    show('#tfaCodes');
  }

  $('#tfaStart').addEventListener('click', async () => {
    status('');
    try {
      const setup = await call('begin_totp_setup');
      // The SVG is drawn by the console from its own data (secret and account name).
      $('#tfaQr').innerHTML = setup.qrSvg;
      $('#tfaSecret').textContent = setup.secret.match(/.{1,4}/g).join(' ');
      $('#tfaConfirmCode').value = '';
      show('#tfaSetup');
      $('#tfaConfirmCode').focus();
    } catch (error) { status(translateMessage(error), true); }
  });
  $('#tfaCancel').addEventListener('click', () => { $('#tfaQr').innerHTML = ''; show('#tfaOff'); status(''); });
  $('#tfaConfirmForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const codes = await call('confirm_totp_setup', { code: $('#tfaConfirmCode').value });
      $('#tfaQr').innerHTML = ''; $('#tfaSecret').textContent = '';
      await refreshAuth();
      showCodes(codes);
      status(t('tfa.enabled'));
    } catch (error) { status(translateMessage(error), true); }
  });
  $('#tfaCopyCodes').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('#tfaCodeList').dataset.codes || ''); status(t('tfa.copied')); } catch { status(t('tfa.copyFailed'), true); }
  });
  $('#tfaCodesDone').addEventListener('click', () => { codesShown = false; $('#tfaCodeList').innerHTML = ''; $('#tfaCodeList').dataset.codes = ''; status(''); render(); });
  $('#tfaRenewForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const codes = await call('regenerate_recovery_codes', { code: $('#tfaRenewCode').value });
      $('#tfaRenewCode').value = '';
      await refreshAuth();
      showCodes(codes);
      status(t('tfa.renewed'));
    } catch (error) { status(translateMessage(error), true); }
  });
  $('#tfaDisableForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await call('disable_totp', { password: $('#tfaDisablePassword').value, code: $('#tfaDisableCode').value });
      $('#tfaDisablePassword').value = ''; $('#tfaDisableCode').value = '';
      await refreshAuth();
      show('#tfaOff');
      render();
      status(t('tfa.disabled'));
    } catch (error) { status(translateMessage(error), true); }
  });

  return { render };
}

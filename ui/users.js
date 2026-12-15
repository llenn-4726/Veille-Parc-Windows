// Accounts managed by administrators (Settings): list, roles, temporary passwords, locks,
// two-factor resets, and the security policy (password length, mandatory two-factor).
import { t, translateMessage, locale } from './i18n.js';

const ROLES = ['viewer', 'technician', 'admin'];
// No 0/O, 1/l/I: the temporary password is read out or copied by hand.
const ALPHABET = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789';

/** Random temporary password such as "k7Qm-xR4p-Tz9c-WnE2" (16 characters from the OS generator). */
export function temporaryPassword() {
  const values = crypto.getRandomValues(new Uint32Array(16));
  const chars = Array.from(values, (value) => ALPHABET[value % ALPHABET.length]).join('');
  return chars.match(/.{4}/g).join('-');
}

export function setupUsers({ call, $, escapeHtml, toast, getAuth }) {
  let overview = null;
  let dialogMode = null;
  const date = (seconds) => (seconds ? new Date(seconds * 1000).toLocaleString(locale(), { dateStyle: 'short', timeStyle: 'short' }) : t('users.never'));
  const status = (message, isError = false) => { $('#usersStatus').textContent = message; $('#usersStatus').className = `channel-status ${isError ? 'status-error' : 'status-ok'}`; };

  function stateTags(user) {
    const tags = [];
    if (user.disabled) tags.push(`<span class="event-pill event-muted">${t('users.disabled')}</span>`);
    if (user.lockedMinutes > 0) tags.push(`<span class="event-pill event-danger">${t('users.locked', { minutes: user.lockedMinutes })}</span>`);
    if (user.mustChangePassword) tags.push(`<span class="event-pill event-warning">${t('users.mustChange')}</span>`);
    if (!tags.length) tags.push(`<span class="event-pill">${t('users.active')}</span>`);
    if (user.twoFactor) tags.push(`<span class="event-pill event-muted" title="${t('users.twoFactorOn')}">2FA</span>`);
    return tags.join(' ');
  }

  function render() {
    if (!overview) return;
    const me = (getAuth().username || '').toLowerCase();
    $('#policyMinLength').value = overview.policy.minPasswordLength;
    $('#policyTwoFactor').checked = overview.policy.requireTwoFactor;
    $('#usersRows').innerHTML = overview.users.map((user) => {
      const self = user.username.toLowerCase() === me;
      const name = escapeHtml(user.username);
      const roleSelect = `<select class="language-select compact-select" data-user-role="${name}" aria-label="${escapeHtml(t('users.role'))}">${ROLES.map((role) => `<option value="${role}" ${role === user.role ? 'selected' : ''}>${t(`role.${role}`)}</option>`).join('')}</select>`;
      const actions = self ? `<span class="muted-value">${t('users.you')}</span>` : [
        `<button class="secondary-button compact-button" type="button" data-user-reset="${name}">${t('users.resetPassword')}</button>`,
        user.lockedMinutes > 0 ? `<button class="secondary-button compact-button" type="button" data-user-unlock="${name}">${t('users.unlock')}</button>` : '',
        user.twoFactor ? `<button class="secondary-button compact-button" type="button" data-user-2fa="${name}">${t('users.reset2fa')}</button>` : '',
        `<button class="secondary-button compact-button" type="button" data-user-disable="${name}" data-disabled="${user.disabled}">${user.disabled ? t('users.enable') : t('users.disable')}</button>`,
        `<button class="secondary-button compact-button danger-button" type="button" data-user-delete="${name}">${t('users.delete')}</button>`,
      ].join('');
      return `<tr>
        <td><strong>${name}</strong></td>
        <td>${roleSelect}</td>
        <td>${date(user.lastLogin)}</td>
        <td>${stateTags(user)}</td>
        <td><div class="row-actions">${actions}</div></td>
      </tr>`;
    }).join('');
  }

  async function load() {
    if (getAuth().role !== 'admin') return;
    try { overview = await call('list_users'); render(); }
    catch (error) { status(translateMessage(error), true); }
  }

  async function run(command, args, done) {
    try { await call(command, args); status(done); await load(); }
    catch (error) { status(translateMessage(error), true); await load(); }
  }

  function openDialog(mode, username = '') {
    dialogMode = mode;
    const creating = mode === 'create';
    $('#userDialogTitle').textContent = creating ? t('users.addTitle') : t('users.resetTitle', { name: username });
    $('#userName').value = username;
    $('#userName').disabled = !creating;
    $('#userRoleField').hidden = !creating;
    $('#userRole').value = 'technician';
    $('#userPassword').value = temporaryPassword();
    $('#userDialogStatus').textContent = '';
    $('#userDialog').showModal();
    (creating ? $('#userName') : $('#userPassword')).focus();
  }

  $('#addUser').addEventListener('click', () => openDialog('create'));
  $('#userGenerate').addEventListener('click', () => { $('#userPassword').value = temporaryPassword(); });
  $('#userCopy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText($('#userPassword').value); $('#userDialogStatus').textContent = t('users.copied'); } catch { $('#userDialogStatus').textContent = t('tfa.copyFailed'); }
  });
  $('#userCancel').addEventListener('click', () => $('#userDialog').close());
  $('#userForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const username = $('#userName').value.trim(), password = $('#userPassword').value;
    try {
      if (dialogMode === 'create') await call('create_user', { username, role: $('#userRole').value, password });
      else await call('reset_user_password', { username, password });
      $('#userDialog').close();
      toast(dialogMode === 'create' ? t('users.created', { name: username }) : t('users.passwordReset', { name: username }));
      await load();
    } catch (error) { $('#userDialogStatus').textContent = translateMessage(error); }
  });

  $('#usersRows').addEventListener('change', (event) => {
    const select = event.target.closest('[data-user-role]');
    if (select) run('set_user_role', { username: select.dataset.userRole, role: select.value }, t('users.roleChanged'));
  });
  $('#usersRows').addEventListener('click', (event) => {
    const button = event.target.closest('button');
    if (!button) return;
    const { userReset, userUnlock, user2fa, userDisable, userDelete } = button.dataset;
    if (userReset) openDialog('reset', userReset);
    else if (userUnlock) run('unlock_user', { username: userUnlock }, t('users.unlocked'));
    else if (user2fa && window.confirm(t('users.reset2faConfirm', { name: user2fa }))) run('reset_user_2fa', { username: user2fa }, t('users.twoFactorReset'));
    else if (userDisable) {
      const disabled = button.dataset.disabled !== 'true';
      run('set_user_disabled', { username: userDisable, disabled }, disabled ? t('users.disabledDone') : t('users.enabledDone'));
    } else if (userDelete && window.confirm(t('users.deleteConfirm', { name: userDelete }))) run('delete_user', { username: userDelete }, t('users.deleted'));
  });

  $('#policyForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    await run('set_security_policy', { minPasswordLength: Number($('#policyMinLength').value), requireTwoFactor: $('#policyTwoFactor').checked }, t('users.policySaved'));
  });

  return { load, render };
}

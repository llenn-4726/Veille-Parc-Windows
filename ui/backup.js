// Encrypted backup of the console (Settings, administrators): create one in the Downloads
// folder, or restore one, which restarts the console.
import { t, translateMessage } from './i18n.js';

const MAX_BYTES = 32 * 1024 * 1024;
const pad = (value) => String(value).padStart(2, '0');

export function setupBackup({ call, $ }) {
  const status = (message, isError = false) => { $('#backupStatus').textContent = message; $('#backupStatus').className = `channel-status ${isError ? 'status-error' : 'status-ok'}`; };

  $('#backupForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const password = $('#backupPassword').value;
    if (password !== $('#backupConfirm').value) { status(t('auth.passwordMismatch'), true); return; }
    const now = new Date();
    const fileName = `veille-parc-backup-${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}.vpbackup`;
    const button = event.submitter; if (button) button.disabled = true;
    status(t('backup.working'));
    try {
      const saved = await call('create_backup', { fileName, password });
      event.target.reset();
      status(t('backup.saved', { path: saved.path, count: saved.files }));
    } catch (error) { status(translateMessage(error), true); }
    finally { if (button) button.disabled = false; }
  });

  $('#restoreForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const file = $('#restoreFile').files[0];
    if (!file) return;
    if (file.size > MAX_BYTES) { status(translateMessage('error.backupTooLarge'), true); return; }
    if (!window.confirm(t('backup.restoreConfirm'))) return;
    const button = event.submitter; if (button) button.disabled = true;
    status(t('backup.checking'));
    try {
      const data = Array.from(new Uint8Array(await file.arrayBuffer()));
      await call('restore_backup', { data, password: $('#restorePassword').value, currentPassword: $('#restoreCurrent').value });
      event.target.reset();
      status(t('backup.restarting'));
    } catch (error) { status(translateMessage(error), true); if (button) button.disabled = false; }
  });
}

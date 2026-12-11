// CSV exports. Files are built here, with local dates and the separators of the interface
// language (French: ";" and decimal comma, for spreadsheet programs), then saved by the backend
// in the Downloads folder.
import { t, getLanguage, translateMessage } from './i18n.js';

const pad = (value) => String(value).padStart(2, '0');

/** "2026-12-11 15:42:07" in local time: sorts as text and spreadsheet programs read it as a date. */
export function csvDate(timestamp) {
  if (!timestamp) return '';
  const date = new Date(timestamp * 1000);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

export function toCsv(header, rows, french = getLanguage() === 'fr') {
  const separator = french ? ';' : ',';
  const cell = (value) => {
    if (value == null) return '';
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) return '';
      const text = String(Math.round(value * 100) / 100);
      return french ? text.replace('.', ',') : text;
    }
    let text = String(value);
    // Text starting with = + - @ would run as a formula in a spreadsheet: keep it as text.
    if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return text.includes(separator) || /["\r\n]/.test(text) || /^\s|\s$/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  return [header, ...rows].map((row) => row.map(cell).join(separator)).join('\r\n') + '\r\n';
}

export function setupExport({ call, toast }) {
  /** Saves the rows as veille-parc-<kind>-<date>.csv and reports where the file went. */
  async function save(kind, header, rows, button) {
    const now = new Date();
    const fileName = `veille-parc-${kind}-${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}.csv`;
    if (button) button.disabled = true;
    try {
      const path = await call('save_export', { fileName, content: toCsv(header, rows) });
      toast(t('export.saved', { count: rows.length, path }));
    } catch (error) {
      toast(translateMessage(error), true);
    } finally {
      if (button) button.disabled = false;
    }
  }
  return { save };
}

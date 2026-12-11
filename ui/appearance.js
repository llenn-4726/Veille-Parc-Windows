// Theme (follow the system, light or dark) and accent colour. Applied to <html> straight away
// from the last choice made on this computer, then from the console preferences.
import { t, translateMessage } from './i18n.js';

const STORE = 'veille-parc-appearance';
export const THEMES = ['system', 'light', 'dark'];
/** Swatch colour of each accent, as in the light theme. */
export const ACCENTS = { green: '#2e8b57', blue: '#2f6fb5', violet: '#6b56c0', orange: '#c0601c', rose: '#c0456b', teal: '#1d8585' };

const media = window.matchMedia('(prefers-color-scheme: dark)');
let current = { theme: 'system', accent: 'green' };

export function applyAppearance(choice = current) {
  current = { theme: THEMES.includes(choice.theme) ? choice.theme : 'system', accent: choice.accent in ACCENTS ? choice.accent : 'green' };
  const dark = current.theme === 'dark' || (current.theme === 'system' && media.matches);
  const root = document.documentElement;
  // Colours change at once: no field or button fades from the old theme.
  root.classList.add('no-transition');
  root.dataset.theme = dark ? 'dark' : 'light';
  root.dataset.accent = current.accent;
  requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('no-transition')));
  try { localStorage.setItem(STORE, JSON.stringify(current)); } catch { /* private mode: not remembered */ }
}

// Before the console answers, so the window does not flash in the wrong colours.
try { applyAppearance(JSON.parse(localStorage.getItem(STORE) || '{}')); } catch { applyAppearance({}); }
media.addEventListener('change', () => applyAppearance());

export function setupAppearance({ call, $, escapeHtml }) {
  function render() {
    $('#themeChoices').innerHTML = THEMES.map((theme) => `<label class="choice-chip"><input type="radio" name="theme" value="${theme}" ${theme === current.theme ? 'checked' : ''} /><span class="chip-body">${escapeHtml(t(`appearance.${theme}`))}</span></label>`).join('');
    $('#accentChoices').innerHTML = Object.entries(ACCENTS).map(([accent, color]) => `<label class="choice-chip"><input type="radio" name="accent" value="${accent}" ${accent === current.accent ? 'checked' : ''} /><span class="chip-body"><span class="swatch" style="--swatch:${color}"></span>${escapeHtml(t(`appearance.accent.${accent}`))}</span></label>`).join('');
  }

  async function change() {
    const theme = $('#themeChoices input:checked')?.value || current.theme;
    const accent = $('#accentChoices input:checked')?.value || current.accent;
    applyAppearance({ theme, accent });
    $('#appearanceStatus').textContent = '';
    try { await call('set_appearance', { theme, accent }); }
    catch (error) { $('#appearanceStatus').textContent = translateMessage(error); }
  }

  $('#themeChoices').addEventListener('change', change);
  $('#accentChoices').addEventListener('change', change);
  return { render };
}

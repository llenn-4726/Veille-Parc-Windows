// Client (agent) versions: the version each device reports and whether it needs an update.
// The reference for each kind of client is the newest version known to the console or seen in
// the fleet, whichever is higher.
import { t } from './i18n.js';

/** Compares "0.3.0"-style versions part by part: negative if a < b, 0 if equal, positive if a > b. */
export function compareVersions(a, b) {
  const parts = (value) => String(value).split(/[.+-]/).map((part) => Number.parseInt(part, 10) || 0);
  const left = parts(a), right = parts(b);
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    const difference = (left[index] || 0) - (right[index] || 0);
    if (difference) return difference;
  }
  return 0;
}

export function setupAgents({ call, escapeHtml }) {
  let baseline = {};
  let infos = new Map();

  async function load() {
    try { baseline = (await call('get_agent_baseline')) || {}; } catch { /* no flag until it loads */ }
  }

  const kindOf = (metrics) => metrics.agentKind || (metrics.deviceKind === 'phone' ? 'android' : /windows/i.test(metrics.osName) ? 'windows' : 'linux');

  /** Works out, for every remote device, its client, its version and whether it is outdated. */
  function evaluate(devices) {
    const latest = { ...baseline };
    for (const device of devices) {
      const version = device.metrics.agentVersion;
      const kind = kindOf(device.metrics);
      if (!device.local && version && (!latest[kind] || compareVersions(version, latest[kind]) > 0)) latest[kind] = version;
    }
    infos = new Map(devices.filter((device) => !device.local).map((device) => {
      const kind = kindOf(device.metrics);
      const version = device.metrics.agentVersion || '';
      const target = latest[kind] || '';
      const outdated = !version || Boolean(target && compareVersions(version, target) < 0);
      return [device.id, { kind, version, target, outdated, secure: Boolean(device.secure) }];
    }));
    return latest;
  }

  const info = (id) => infos.get(id);

  function headTag(id) {
    return info(id)?.outdated ? ` <span class="warranty-tag soon">${escapeHtml(t('agents.outdatedShort'))}</span>` : '';
  }

  function detailsHtml(id) {
    const entry = info(id);
    if (!entry) return '';
    const state = !entry.outdated ? t('agents.upToDate') : entry.version ? t('agents.update', { target: entry.target }) : t('agents.unknownHint', { target: entry.target });
    return `<div class="details-title" style="margin-top:16px">${escapeHtml(t('agents.title'))}</div>
      <div class="agent-line${entry.outdated ? ' warn' : ''}"><b>${escapeHtml(t(`agents.kind.${entry.kind}`))} ${escapeHtml(entry.version || t('agents.unknown'))}</b> · ${escapeHtml(state)}</div>
      <div class="agent-line${entry.secure ? '' : ' warn'}">${escapeHtml(t(entry.secure ? 'agents.transportHttps' : 'agents.transportHttp'))}</div>`;
  }

  /** "2 device(s) run an outdated client…" above the device list, or nothing. */
  function noticeText(latest) {
    const count = [...infos.values()].filter((entry) => entry.outdated).length;
    if (!count) return '';
    const kinds = [...new Set([...infos.values()].filter((entry) => entry.outdated).map((entry) => entry.kind))];
    const versions = kinds.filter((kind) => latest[kind]).map((kind) => `${t(`agents.kind.${kind}`)} ${latest[kind]}`).join(', ');
    return t('agents.notice', { count, versions });
  }

  return { load, evaluate, info, headTag, detailsHtml, noticeText };
}

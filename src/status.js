// The status issue: last run, source health, the whole inventory at a
// glance. Its body is rewritten every run (edits do not notify anyone); a
// weekly comment on it is the heartbeat that proves the watcher is alive.

import { marker } from './render.js';

const ORDER = ['critical', 'high', 'medium', 'low'];
const ICON = { critical: '🔥', high: '🟠', medium: '🟡', low: '⚪' };

export function statusBody({ today, runUrl, repoUrl, kev, errors, systems, evaluations, openFindings, heartbeat }) {
  const counts = Object.fromEntries(ORDER.map((s) => [s, openFindings.filter((f) => f.severity === s).length]));
  const total = openFindings.length;
  const summary = total
    ? ORDER.filter((s) => counts[s])
      .map((s) => `${ICON[s]} [${counts[s]} ${s}](${repoUrl}/issues?q=is%3Aopen+label%3Aseverity%3A${s})`)
      .join(' · ')
    : '✅ nothing open';

  const rows = [];
  const notes = [];
  for (const system of systems) {
    for (const component of system.components) {
      const ev = evaluations.get(component.id);
      const open = openFindings.filter((f) => f.componentId === component.id);
      const worst = ORDER.find((s) => open.some((f) => f.severity === s));
      const latest = ev?.status.latest
        ? `${ev.status.latest}${ev.status.behind ? ' ⬆️' : ''}`
        : '–';
      const confirmed = component.checkedOn ?? (component.version ? '❔' : '–');
      rows.push(`| ${system.name} | ${component.name} | ${component.version ?? '–'} | ${confirmed} | ${latest} | ${open.length ? `${ICON[worst]} ${open.length}` : '–'} |`);
      for (const note of ev?.notes ?? []) notes.push(`- **${component.id}**: ${note}`);
    }
  }

  return [
    marker({ key: 'status', heartbeat }),
    '## vuln-watch status',
    '',
    `Last run **${today}** (UTC) · [run log](${runUrl}) · CISA KEV catalog ${kev ? `${kev.catalogVersion} (${kev.count} entries, from ${kev.source})` : '**unavailable**'}`,
    '',
    `**Open findings:** ${summary}`,
    '',
    errors.length
      ? `### ⚠️ Sources that failed this run\nChecks that depend on them were skipped, and no issue was closed on their account.\n\n${errors.map((e) => `- ${e}`).join('\n')}`
      : 'Every source answered.',
    '',
    '### Inventory',
    '| System | Component | Version | Confirmed | Latest in line | Open |',
    '|---|---|---|---|---|---|',
    ...rows,
    '',
    '⬆️ = a newer release exists in the same line. ❔ = version not confirmed yet.',
    notes.length ? `\n### Inventory notes\n${notes.join('\n')}` : '',
  ].join('\n');
}

// The heartbeat goes out on settings.heartbeatWeekday (UTC), once that day.
export const heartbeatDue = ({ today, weekday, last }) =>
  new Date(`${today}T00:00:00Z`).getUTCDay() === weekday && last !== today;

export function heartbeatComment({ today, openFindings, errors }) {
  const critical = openFindings.filter((f) => f.severity === 'critical').length;
  return [
    `Weekly check-in (${today}): vuln-watch is running.`,
    `${openFindings.length} open finding${openFindings.length === 1 ? '' : 's'}${critical ? `, ${critical} critical` : ''}.`,
    errors.length ? `${errors.length} source${errors.length === 1 ? '' : 's'} failed on the latest run; see the status above.` : '',
  ].filter(Boolean).join(' ');
}

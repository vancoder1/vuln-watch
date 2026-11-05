// One vuln-watch run: inventory -> sources -> findings -> GitHub issues.
// The sources and the GitHub client are passed in, so a whole run can be
// tested offline (test/run.test.js); main.js wires up the real ones.

import { evaluateComponent } from './checks.js';
import { openFindingsAfter, planActions, readMarker } from './reconcile.js';
import { body, changeComment, resolvedBody, title } from './render.js';
import { matchingKevEntries } from './sources/kev.js';
import { heartbeatComment, heartbeatDue, statusBody } from './status.js';

const LABEL = 'vuln-watch';
const STATUS_LABEL = 'vuln-watch:status';
const BASE_LABELS = [
  { name: LABEL, color: '5319e7', description: 'Opened by vuln-watch' },
  { name: STATUS_LABEL, color: 'bfd4f2', description: 'vuln-watch status and weekly heartbeat' },
  { name: 'severity:critical', color: 'b60205', description: 'Actively exploited, or CVSS 9+' },
  { name: 'severity:high', color: 'd93f0b', description: 'CVSS 7-8.9' },
  { name: 'severity:medium', color: 'fbca04', description: 'CVSS 4-6.9' },
  { name: 'severity:low', color: 'c2e0c6', description: 'CVSS below 4' },
  { name: 'kind:kev', color: '000000', description: 'On CISA\'s Known Exploited Vulnerabilities list' },
  { name: 'kind:cves', color: '1d76db', description: 'Known CVEs for the exact version (NVD)' },
  { name: 'kind:osv', color: '0e8a16', description: 'Advisories for a copied-in package (OSV)' },
];
const MANAGED_LABEL = /^(vuln-watch$|severity:|kind:|system:)/i;

const managedLabels = (f) => [LABEL, `severity:${f.severity}`, `kind:${f.kind}`, `system:${f.systemId}`];
// Keeps any label a person added; replaces only the ones vuln-watch manages.
const mergedLabels = (issue, f) => [
  ...issue.labels.map((l) => l.name ?? l).filter((name) => !MANAGED_LABEL.test(name)),
  ...managedLabels(f),
];

// The CVE ids a set of findings mentions, for one EPSS lookup.
const cveIdsOf = (findings) => findings.flatMap((f) => {
  if (f.kind === 'kev') return [f.detail.cveId];
  if (f.kind === 'cves') return f.items;
  if (f.kind === 'osv') return f.detail.vulns.flatMap((v) => v.cves);
  return [];
});

// Everything one component needs from the sources. A source that fails leaves
// its key out of `data`, which tells evaluateComponent not to close any issue
// that depends on it.
async function collect(component, { kev, sources, fail }) {
  const data = {};
  if (component.cpe && component.version) {
    try {
      data.nvd = await sources.nvd.cvesForVersion(component.cpe, component.version);
    } catch (err) {
      fail(`NVD lookup for ${component.id}`, err);
    }
    if (data.nvd && kev && component.kev) {
      // Each KEV entry that matches by name but is missing from NVD's list for
      // this version gets one lookup (a handful per product: 5 for PHP).
      const listed = new Set(data.nvd.map((c) => c.id));
      const ignored = new Set((component.ignore ?? []).map((i) => i.id));
      const unlisted = matchingKevEntries(kev.byCve, component.kev).filter(
        (e) => !listed.has(e.cveID) && !ignored.has(e.cveID),
      );
      data.kevChecks = new Map();
      for (const entry of unlisted) {
        try {
          const cve = await sources.nvd.cveById(entry.cveID);
          data.kevChecks.set(entry.cveID, cve?.hasConfigurations ? 'not-affected' : 'unenriched');
        } catch (err) {
          fail(`NVD lookup for ${entry.cveID}`, err);
        }
      }
    }
  }
  if (component.package) {
    try {
      data.osv = await sources.osvVulns(component.package, component.version);
    } catch (err) {
      fail(`OSV lookup for ${component.id}`, err);
    }
  }
  if (component.releaseLine) {
    try {
      data.releaseLine = await sources.latestInLine(component.releaseLine.product, component.releaseLine.cycle);
    } catch (err) {
      fail(`endoflife.date lookup for ${component.id}`, err);
    }
  }
  return data;
}

// inventory: loadInventory()'s result. sources: { loadKev, nvd, osvVulns, latestInLine, epssScores }.
// github: createGitHub()'s client, or null. With dryRun it is only read, so the
// plan is the one a real run would carry out.
// Returns { actions, errors, statusText, rendered }; the caller prints, writes
// the dry-run files and sets the exit code.
export async function run({ inventory, sources, github = null, dryRun = false, today, runUrl, repoUrl, log = console }) {
  const { settings, systems } = inventory;
  const { notify } = settings;
  const write = Boolean(github) && !dryRun;
  const errors = [];
  const fail = (what, err) => {
    errors.push(`${what}: ${err?.message ?? err}`);
    log.error(`✗ ${what}: ${err?.message ?? err}`);
  };

  let kev = null;
  try {
    kev = await sources.loadKev();
    log.log(`CISA KEV ${kev.catalogVersion}: ${kev.count} entries (${kev.source})`);
  } catch (err) {
    fail('CISA KEV feed (cisa.gov and the GitHub mirror)', err);
  }

  const ctx = { ...settings, kev: kev?.byCve ?? new Map(), today };
  const systemOf = new Map();
  const componentOf = new Map();
  const evaluations = new Map();
  const covered = new Set();
  const findings = [];
  for (const system of systems) {
    for (const component of system.components) {
      systemOf.set(component.id, system);
      componentOf.set(component.id, component);
      const ev = evaluateComponent(system, component, await collect(component, { kev, sources, fail }), ctx);
      evaluations.set(component.id, ev);
      findings.push(...ev.findings);
      for (const kind of ev.covered) covered.add(`${component.id}:${kind}`);
      log.log(`${ev.findings.length ? '•' : '✓'} ${component.id}: ${ev.findings.map((f) => `${f.kind}/${f.severity}`).join(', ') || 'clean'}`);
    }
  }

  let epss = new Map();
  try {
    epss = await sources.epssScores(cveIdsOf(findings));
  } catch (err) {
    log.warn(`EPSS unavailable (display only): ${err.message}`);
  }
  const render = (f) => {
    const component = componentOf.get(f.componentId);
    const system = systemOf.get(f.componentId);
    return { title: title(f, system, component), body: body(f, system, component, { epss, notify }) };
  };

  // Only issues with a marker are vuln-watch's; a failure to read them stops
  // the run, because writing without them would duplicate every issue.
  const issues = github ? (await github.listIssues()).filter((i) => readMarker(i.body)) : [];
  // Without the KEV list, "not exploited" and "unknown" look the same: skip every
  // finding write rather than close or downgrade an issue on bad data.
  const actions = kev
    ? planActions({ findings, issues, covered, componentIds: new Set(componentOf.keys()) })
    : [];

  async function apply({ type, finding, issue, marker, reason }) {
    if (type === 'create') {
      await github.createIssue({ ...render(finding), labels: managedLabels(finding), assignees: notify });
      return;
    }
    if (type === 'resolve') {
      const component = componentOf.get(marker.componentId);
      await github.comment(issue.number, reason === 'removed'
        ? 'This component is no longer in `inventory.json`. Closing.'
        : `No longer detected on ${today}${component?.version ? ` (inventory version ${component.version})` : ''}. Closing.`);
      await github.updateIssue(issue.number, { state: 'closed', state_reason: 'completed', body: resolvedBody(issue.body, marker) });
      return;
    }
    // update, reopen, refresh. The comment goes first: if the edit then fails,
    // the old fingerprint stays and the next run tries again, so a change is
    // never left unannounced (at worst it is announced twice).
    const note = changeComment(marker, finding, componentOf.get(finding.componentId));
    if (type === 'reopen') {
      await github.comment(issue.number, marker.fp === 'resolved'
        ? ['Detected again.', note].filter(Boolean).join(' ')
        : `Reopened because it got worse. ${note ?? ''}`.trim());
    } else if (type === 'update' && note) {
      await github.comment(issue.number, note);
    }
    await github.updateIssue(issue.number, {
      ...render(finding),
      labels: mergedLabels(issue, finding),
      ...(type === 'reopen' ? { state: 'open' } : {}),
    });
  }

  if (write) {
    try {
      await github.ensureLabels([
        ...BASE_LABELS,
        ...systems.map((s) => ({ name: `system:${s.id}`, color: 'ededed', description: s.name })),
      ]);
    } catch (err) {
      fail('GitHub labels', err);
    }
  }
  for (const action of actions) {
    const key = action.finding?.key ?? action.marker.key;
    log.log(`→ ${action.type} ${key}${action.issue ? ` (#${action.issue.number})` : ''}`);
    if (!write) continue;
    try {
      await apply(action);
    } catch (err) {
      fail(`GitHub ${action.type} for ${key}`, err);
    }
  }

  // People added to settings.notify later get assigned to what is already open.
  if (write && notify.length) {
    const closing = new Set(actions.filter((a) => a.type === 'resolve').map((a) => a.issue.number));
    for (const issue of issues.filter((i) => i.state === 'open' && !closing.has(i.number))) {
      const assigned = new Set((issue.assignees ?? []).map((a) => a.login.toLowerCase()));
      const missing = notify.filter((login) => !assigned.has(login.toLowerCase()));
      if (!missing.length) continue;
      try {
        await github.addAssignees(issue.number, missing);
      } catch (err) {
        fail(`GitHub assignees for #${issue.number}`, err);
      }
    }
  }

  const openFindings = openFindingsAfter({ findings, issues, actions });
  const statusIssue = issues.find((i) => readMarker(i.body).key === 'status');
  const lastHeartbeat = statusIssue ? readMarker(statusIssue.body).heartbeat ?? null : null;
  const beat = Boolean(statusIssue) && heartbeatDue({ today, weekday: settings.heartbeatWeekday, last: lastHeartbeat });
  const statusText = statusBody({
    today, runUrl, repoUrl, kev, errors, systems, evaluations, openFindings,
    heartbeat: beat ? today : lastHeartbeat,
  });

  if (write) {
    try {
      if (!statusIssue) {
        await github.createIssue({ title: 'vuln-watch status', body: statusText, labels: [LABEL, STATUS_LABEL], assignees: notify });
      } else {
        if (beat) {
          try {
            await github.comment(statusIssue.number, heartbeatComment({ today, openFindings, errors }));
          } catch (err) {
            fail('GitHub heartbeat comment', err);
          }
        }
        await github.updateIssue(statusIssue.number, { body: statusText, ...(statusIssue.state === 'open' ? {} : { state: 'open' }) });
      }
    } catch (err) {
      fail('GitHub status issue', err);
    }
  }

  return {
    actions,
    errors,
    statusText,
    rendered: actions.filter((a) => a.finding).map((a) => ({ key: a.finding.key, ...render(a.finding) })),
  };
}

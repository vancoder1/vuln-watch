// Whole runs, offline: fake sources and an in-memory GitHub, run after run.
// These pin down the issue lifecycle end to end: open, stay quiet, update,
// close, mute, reopen, and never close anything because a source failed.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readMarker } from '../src/reconcile.js';
import { run } from '../src/run.js';

const quiet = { log() {}, warn() {}, error() {} };
const TUESDAY = '2026-11-03';

const kevEntry = (cveID, dateAdded) => ({
  cveID, dateAdded, vendorProject: 'PHP Group', product: 'PHP', vulnerabilityName: 'PHP RCE', requiredAction: 'Patch.', dueDate: dateAdded,
});
const nvdCve = (id, score) => ({
  id, score, severity: 'HIGH', published: '2026-10-01', status: 'Analyzed', description: id, hasConfigurations: true,
});

function inventory({ phpVersion = '8.3.30', notify = ['sam'] } = {}) {
  return {
    settings: { notify, kevLookbackDays: 30, staleAfterDays: 90, heartbeatWeekday: 1 },
    systems: [{ id: 'web', name: 'Website', components: [
      { id: 'web-php', name: 'PHP', version: phpVersion, checkedOn: '2026-11-01', cpe: 'cpe:2.3:a:php:php', kev: { vendor: '^PHP( Group)?$', product: '^PHP$' } },
      { id: 'web-jquery', name: 'jQuery', version: '1.11.3', checkedOn: '2026-11-01', package: { ecosystem: 'npm', name: 'jquery' } },
    ] }],
  };
}

// The world as the sources report it. Tests change it between runs.
function world() {
  return {
    kev: new Map([['CVE-2026-109618', kevEntry('CVE-2026-109618', '2026-10-26')]]),
    nvd: { '8.3.30': [nvdCve('CVE-2026-109618', 9.2), nvdCve('CVE-2026-17543', 8.1)] }, // CVEs per PHP version
    unanalysed: new Set(), // CVEs NVD has no affected-version data for yet
    osv: { 'jquery@1.11.3': [{ id: 'GHSA-1', cves: ['CVE-2019-11358'], severity: 'medium', fixedIn: '3.4.0', summary: 'proto', url: 'u' }] },
    down: new Set(), // sources that fail: 'kev', 'nvd', 'osv'
  };
}

function sources(w) {
  const up = (name) => {
    if (w.down.has(name)) throw new Error(`${name} is down`);
  };
  return {
    loadKev: async () => (up('kev'), { catalogVersion: 'test', count: w.kev.size, source: 'test', byCve: w.kev }),
    nvd: {
      cvesForVersion: async (cpe, version) => (up('nvd'), w.nvd[version] ?? []),
      cveById: async (id) => (up('nvd'), { id, hasConfigurations: !w.unanalysed.has(id) }),
    },
    osvVulns: async ({ name }, version) => (up('osv'), w.osv[`${name}@${version}`] ?? []),
    latestInLine: async (product, cycle) => ({ cycle, latest: null, latestDate: null }),
    epssScores: async () => new Map(),
  };
}

// GitHub as a list of issues. Hands out copies, like the API, so a run changes
// only what it writes. Add 'name' or 'name:number' to `failing` to make it throw.
function fakeGitHub() {
  const issues = [];
  const calls = [];
  const failing = new Set();
  const find = (number) => issues.find((i) => i.number === number);
  const record = (name, number) => {
    calls.push(name);
    if (failing.has(name) || failing.has(`${name}:${number}`)) throw new Error(`${name} failed`);
  };
  return {
    issues,
    calls,
    failing,
    async listIssues() {
      record('listIssues');
      return structuredClone(issues);
    },
    async ensureLabels() {
      record('ensureLabels');
    },
    async createIssue({ title, body, labels, assignees = [] }) {
      record('createIssue');
      const issue = {
        number: issues.length + 1, state: 'open', state_reason: null, title, body,
        labels: labels.map((name) => ({ name })), assignees: assignees.map((login) => ({ login })), comments: [],
      };
      issues.push(issue);
      return structuredClone(issue);
    },
    async updateIssue(number, { labels, ...fields }) {
      record('updateIssue', number);
      Object.assign(find(number), fields, labels ? { labels: labels.map((name) => ({ name })) } : {});
    },
    async comment(number, text) {
      record('comment', number);
      find(number).comments.push(text);
    },
    async addAssignees(number, logins) {
      record('addAssignees', number);
      find(number).assignees.push(...logins.map((login) => ({ login })));
    },
  };
}

const runOnce = (gh, w, { today = TUESDAY, inv = inventory(), dryRun = false } = {}) =>
  run({ inventory: inv, sources: sources(w), github: gh, dryRun, today, runUrl: 'run', repoUrl: 'https://github.com/o/r', log: quiet });
const issueFor = (gh, key) => gh.issues.find((i) => readMarker(i.body)?.key === key);
const writes = (gh) => gh.calls.filter((c) => c !== 'listIssues' && c !== 'ensureLabels');
const KEV_KEY = 'kev:web-php:CVE-2026-109618';

test('the first run opens one issue per finding plus the status issue; an unchanged rerun edits only the status', async () => {
  const gh = fakeGitHub();
  const w = world();
  assert.deepEqual((await runOnce(gh, w)).errors, []);
  assert.deepEqual(gh.issues.map((i) => readMarker(i.body).key).sort(), ['cves:web-php', KEV_KEY, 'osv:web-jquery', 'status']);
  const exploited = issueFor(gh, KEV_KEY);
  assert.equal(exploited.title, '🔥 [Website] PHP 8.3.30: affected by actively exploited CVE-2026-109618');
  assert.deepEqual(exploited.labels.map((l) => l.name), ['vuln-watch', 'severity:critical', 'kind:kev', 'system:web']);
  assert.ok(gh.issues.every((i) => i.assignees.some((a) => a.login === 'sam')));

  gh.calls.length = 0;
  assert.deepEqual((await runOnce(gh, w)).actions, []);
  assert.deepEqual(writes(gh), ['updateIssue'], 'only the status body is rewritten');
  assert.ok(gh.issues.every((i) => i.comments.length === 0));
});

test('patching closes what the update fixed, and a problem that comes back reopens its issue', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  await runOnce(gh, w, { inv: inventory({ phpVersion: '8.3.36' }) }); // NVD lists nothing for 8.3.36
  for (const key of [KEV_KEY, 'cves:web-php']) {
    const issue = issueFor(gh, key);
    assert.equal(issue.state, 'closed');
    assert.equal(issue.state_reason, 'completed');
    assert.match(issue.comments.at(-1), /^No longer detected on 2026-11-03 \(inventory version 8\.3\.36\)\. Closing\.$/);
    assert.equal(readMarker(issue.body).fp, 'resolved');
  }
  assert.equal(issueFor(gh, 'osv:web-jquery').state, 'open', 'jQuery was not touched');

  w.nvd['8.3.36'] = [nvdCve('CVE-2026-20000', 7.5)];
  await runOnce(gh, w, { inv: inventory({ phpVersion: '8.3.36' }) });
  const cves = issueFor(gh, 'cves:web-php');
  assert.equal(cves.state, 'open');
  assert.match(cves.comments.at(-1), /^Detected again\. New: CVE-2026-20000\./);
});

test('a source that fails closes nothing, says so on the status issue, and fails the run', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  w.down.add('nvd');
  w.nvd['8.3.30'] = []; // would look fixed if the failure were mistaken for a clean answer
  const result = await runOnce(gh, w);
  assert.ok(result.errors.some((e) => e === 'NVD lookup for web-php: nvd is down'), result.errors.join('\n'));
  assert.ok(gh.issues.every((i) => i.state === 'open'));
  const status = issueFor(gh, 'status').body;
  assert.match(status, /Sources that failed this run[\s\S]*NVD lookup for web-php/);
  assert.match(status, /1 critical\].*1 high\].*1 medium\]/, 'the kept-open issues are still counted');
});

test('without the KEV feed no finding is written at all, not even a close', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  w.down.add('kev');
  w.nvd['8.3.30'] = [];
  w.osv['jquery@1.11.3'] = [];
  gh.calls.length = 0;
  const result = await runOnce(gh, w);
  assert.deepEqual(result.actions, []);
  assert.deepEqual(writes(gh), ['updateIssue'], 'only the status issue');
  assert.match(issueFor(gh, 'status').body, /CISA KEV catalog \*\*unavailable\*\*/);
  assert.ok(result.errors.some((e) => /CISA KEV feed/.test(e)));
});

test('an exploited CVE NVD has not analysed stays open past the 30-day window, and closes once NVD clears it', async () => {
  const gh = fakeGitHub();
  const w = world();
  w.kev.set('CVE-2026-30000', kevEntry('CVE-2026-30000', '2026-11-01'));
  w.unanalysed.add('CVE-2026-30000');
  await runOnce(gh, w);
  const unconfirmed = issueFor(gh, 'kev:web-php:CVE-2026-30000');
  assert.match(unconfirmed.title, /actively exploited CVE-2026-30000, check whether it applies$/);

  await runOnce(gh, w, { today: '2026-12-15' }); // 44 days after CISA added it
  assert.equal(unconfirmed.state, 'open');
  assert.deepEqual(unconfirmed.comments, []);

  w.unanalysed.delete('CVE-2026-30000'); // NVD analysed it and left 8.3.30 out
  await runOnce(gh, w, { today: '2026-12-16' });
  assert.equal(unconfirmed.state, 'closed');
});

test('a muted issue stays closed when things improve and reopens when they get worse', async () => {
  const gh = fakeGitHub();
  const w = world();
  const advisories = w.osv['jquery@1.11.3'];
  advisories.push({ id: 'GHSA-2', cves: [], severity: 'medium', fixedIn: '3.5.0', summary: 'xss', url: 'u' });
  await runOnce(gh, w);
  const osv = issueFor(gh, 'osv:web-jquery');
  Object.assign(osv, { state: 'closed', state_reason: 'not_planned' }); // a person mutes it

  advisories.pop(); // one advisory withdrawn: better, so quiet
  await runOnce(gh, w);
  assert.equal(osv.state, 'closed');
  assert.deepEqual(osv.comments, []);
  assert.deepEqual(readMarker(osv.body).items, ['GHSA-1'], 'the body is kept current');

  advisories.push({ id: 'GHSA-3', cves: [], severity: 'high', fixedIn: null, summary: 'new', url: 'u' });
  await runOnce(gh, w);
  assert.equal(osv.state, 'open');
  assert.match(osv.comments.at(-1), /^Reopened because it got worse\. New: GHSA-3\. Severity is now high \(was medium\)\.$/);
});

test('when an edit fails after its comment, the next run tries again, so no change goes unannounced', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  const cves = issueFor(gh, 'cves:web-php');
  const before = readMarker(cves.body).fp;
  w.nvd['8.3.30'].push(nvdCve('CVE-2026-20001', 9.8));
  gh.failing.add(`updateIssue:${cves.number}`);
  const failed = await runOnce(gh, w);
  assert.ok(failed.errors.some((e) => /^GitHub update for cves:web-php/.test(e)));
  assert.equal(readMarker(cves.body).fp, before, 'the old fingerprint stays');

  gh.failing.clear();
  await runOnce(gh, w);
  assert.notEqual(readMarker(cves.body).fp, before);
  assert.match(cves.title, /2 known CVEs, highest CVSS 9\.8$/);
  assert.deepEqual(cves.labels.map((l) => l.name), ['vuln-watch', 'severity:critical', 'kind:cves', 'system:web']);
  assert.equal(cves.comments.length, 2, 'announced twice rather than never');
  assert.equal(cves.comments[1], 'New: CVE-2026-20001. Severity is now critical (was high).');
});

test('an upgrade that is still affected says so on the open issue, and never calls an unconfirmed match affected', async () => {
  const gh = fakeGitHub();
  const w = world();
  w.kev.set('CVE-2026-30000', kevEntry('CVE-2026-30000', '2026-11-01'));
  w.unanalysed.add('CVE-2026-30000');
  await runOnce(gh, w);
  w.nvd['8.3.31'] = w.nvd['8.3.30'];
  await runOnce(gh, w, { inv: inventory({ phpVersion: '8.3.31' }) });
  const exploited = issueFor(gh, KEV_KEY);
  assert.equal(exploited.title, '🔥 [Website] PHP 8.3.31: affected by actively exploited CVE-2026-109618');
  assert.deepEqual(exploited.comments, ['Still affected at 8.3.31 (the inventory said 8.3.30).']);
  assert.deepEqual(issueFor(gh, 'kev:web-php:CVE-2026-30000').comments, ['Still unconfirmed at 8.3.31 (the inventory said 8.3.30).']);
});

test('a label added by a person survives an update', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  const cves = issueFor(gh, 'cves:web-php');
  cves.labels.push({ name: 'waiting-on-host' });
  w.nvd['8.3.30'].push(nvdCve('CVE-2026-20001', 9.8));
  await runOnce(gh, w);
  assert.deepEqual(cves.labels.map((l) => l.name), ['waiting-on-host', 'vuln-watch', 'severity:critical', 'kind:cves', 'system:web']);
});

test('the weekly heartbeat is one comment on the status issue, on Mondays only', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w, { today: '2026-11-08' }); // Sunday: opens the status issue
  const status = issueFor(gh, 'status');
  await runOnce(gh, w, { today: '2026-11-09' });
  await runOnce(gh, w, { today: '2026-11-09' }); // a second run by hand the same Monday
  await runOnce(gh, w, { today: '2026-11-10' });
  assert.deepEqual(status.comments, ['Weekly check-in (2026-11-09): vuln-watch is running. 3 open findings, 1 critical.']);
});

test('someone added to settings.notify is assigned to every issue still open', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  gh.calls.length = 0;
  await runOnce(gh, w, { inv: inventory({ notify: ['sam', 'Alex'] }) });
  assert.equal(gh.calls.filter((c) => c === 'addAssignees').length, 4, 'three findings and the status issue');
  assert.ok(gh.issues.every((i) => i.assignees.some((a) => a.login === 'Alex')));

  gh.calls.length = 0;
  await runOnce(gh, w, { inv: inventory({ notify: ['sam', 'alex'] }) });
  assert.ok(!gh.calls.includes('addAssignees'), 'already assigned; logins are case-insensitive');
});

test('a dry run reads the real issues and plans what a real run would do, but writes nothing', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  w.nvd['8.3.30'].push(nvdCve('CVE-2026-20001', 9.8));
  gh.calls.length = 0;
  const result = await runOnce(gh, w, { dryRun: true });
  assert.deepEqual(result.actions.map((a) => `${a.type} ${a.finding.key}`), ['update cves:web-php']);
  assert.deepEqual(gh.calls, ['listIssues']);
  assert.match(result.rendered[0].title, /2 known CVEs/);
});

test('issues are recognised by their marker even after their labels are removed', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  for (const issue of gh.issues) issue.labels = [];
  gh.calls.length = 0;
  await runOnce(gh, w);
  assert.ok(!gh.calls.includes('createIssue'));
});

test('issues with an older marker (no severity or version) are refreshed without a comment', async () => {
  const gh = fakeGitHub();
  const w = world();
  await runOnce(gh, w);
  for (const issue of gh.issues) {
    const { key, kind, componentId, items } = readMarker(issue.body);
    if (key === 'status') continue;
    const older = JSON.stringify({ key, kind, componentId, fp: 'older-fingerprint', items });
    issue.body = issue.body.replace(/<!-- vuln-watch \{.*?\} -->/s, `<!-- vuln-watch ${older} -->`);
  }
  await runOnce(gh, w);
  assert.ok(gh.issues.every((i) => i.comments.length === 0 && i.state === 'open'));
  assert.equal(readMarker(issueFor(gh, 'cves:web-php').body).severity, 'high', 'the marker now has the new fields');
});

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evaluateComponent, severityFromScore } from '../src/checks.js';

const system = { id: 'web', name: 'Website' };
const settings = { kevLookbackDays: 30, staleAfterDays: 90 };
const kevEntry = (cveID, dateAdded, vendorProject = 'PHP Group', product = 'PHP') => ({
  cveID, dateAdded, vendorProject, product, dueDate: dateAdded, vulnerabilityName: `${product} RCE`,
});
const ctx = (entries = [], today = '2026-11-01') => ({
  ...settings, today, kev: new Map(entries.map((e) => [e.cveID, e])),
});
const php = {
  id: 'web-php', name: 'PHP', version: '8.3.30', checkedOn: '2026-11-01',
  cpe: 'cpe:2.3:a:php:php', kev: { vendor: '^PHP( Group)?$', product: '^PHP' },
  ignore: [{ id: 'CVE-2007-3205', reason: 'noise' }],
};
const cve = (id, score, extra = {}) => ({ id, score, published: '2026-09-25', description: id, hasConfigurations: true, ...extra });

test('a KEV CVE in the NVD list is a confirmed critical, the rest are grouped', () => {
  const kev = [kevEntry('CVE-2026-109618', '2026-10-26')];
  const nvd = [cve('CVE-2026-109618', 9.2), cve('CVE-2026-17543', 8.1), cve('CVE-2026-7260', 5.4), cve('CVE-2007-3205', null)];
  const { findings, covered } = evaluateComponent(system, php, { nvd, kevChecks: new Map() }, ctx(kev));

  const exploited = findings.find((f) => f.kind === 'kev');
  assert.equal(exploited.key, 'kev:web-php:CVE-2026-109618');
  assert.equal(exploited.severity, 'critical');
  assert.equal(exploited.detail.confirmed, true);
  assert.equal(exploited.createIfMissing, true);

  const grouped = findings.find((f) => f.kind === 'cves');
  assert.deepEqual(grouped.items, ['CVE-2026-17543', 'CVE-2026-7260'], 'ignored and KEV CVEs are left out');
  assert.equal(grouped.severity, 'high');
  assert.ok(covered.has('kev') && covered.has('cves'));
});

test('NVD flags a KEV CVE even when the KEV feed has not caught up', () => {
  const nvd = [cve('CVE-2026-1', 9.8, { kevAdded: '2026-10-30', kevName: 'Fresh one' })];
  const { findings } = evaluateComponent(system, php, { nvd, kevChecks: new Map() }, ctx());
  assert.equal(findings[0].kind, 'kev');
  assert.equal(findings[0].detail.kev.vulnerabilityName, 'Fresh one');
});

test('a fixed version produces no findings', () => {
  const kev = [kevEntry('CVE-2026-109618', '2026-10-26')];
  const fixed = { ...php, version: '8.3.36' };
  const { findings, covered } = evaluateComponent(system, fixed, { nvd: [], kevChecks: new Map([['CVE-2026-109618', 'not-affected']]) }, ctx(kev));
  assert.deepEqual(findings, []);
  assert.ok(covered.has('kev'), 'a clean, complete check may close old issues');
});

test('a recent KEV entry NVD has not analysed yet is an unconfirmed critical', () => {
  const kev = [kevEntry('CVE-2026-2', '2026-10-31')];
  const { findings } = evaluateComponent(system, php, { nvd: [], kevChecks: new Map([['CVE-2026-2', 'unenriched']]) }, ctx(kev));
  assert.equal(findings[0].detail.confirmed, false);
  assert.equal(findings[0].detail.via, 'nvd-unenriched');
});

test('an old KEV entry NVD still has not analysed keeps its issue open; NVD clearing it closes it', () => {
  // Added to KEV 60 days ago, well past kevLookbackDays.
  const kev = [kevEntry('CVE-2026-2', '2026-09-02')];
  const waiting = evaluateComponent(system, php, { nvd: [], kevChecks: new Map([['CVE-2026-2', 'unenriched']]) }, ctx(kev));
  assert.deepEqual(waiting.findings.map((f) => [f.key, f.createIfMissing]), [['kev:web-php:CVE-2026-2', false]],
    'the open issue stays open, but an old entry never opens a new one');

  const cleared = evaluateComponent(system, php, { nvd: [], kevChecks: new Map([['CVE-2026-2', 'not-affected']]) }, ctx(kev));
  assert.deepEqual(cleared.findings, []);
  assert.ok(cleared.covered.has('kev'), 'NVD analysed it and left 8.3.30 out, so the issue may close');
});

test('a KEV check that failed leaves kev uncovered, so no issue gets closed', () => {
  const kev = [kevEntry('CVE-2026-2', '2026-10-31')];
  const { findings, covered, notes } = evaluateComponent(system, php, { nvd: [], kevChecks: new Map() }, ctx(kev));
  assert.deepEqual(findings, []);
  assert.ok(!covered.has('kev'));
  assert.match(notes.join(' '), /Could not check CVE-2026-2/);
});

test('when NVD fails nothing about CVEs or KEV is covered', () => {
  const { covered } = evaluateComponent(system, php, {}, ctx([kevEntry('CVE-2026-2', '2026-10-31')]));
  assert.ok(!covered.has('kev') && !covered.has('cves'));
});

test('unversioned components: recent name matches open issues, old ones only keep existing ones', () => {
  const exim = { id: 'web-exim', name: 'Exim', kev: { vendor: '^Exim$' } };
  const kev = [kevEntry('CVE-2022-1', '2022-03-25', 'Exim', 'Exim'), kevEntry('CVE-2026-3', '2026-10-20', 'Exim', 'Exim'), kevEntry('CVE-2026-4', '2026-10-20', 'Other', 'Exim')];
  const { findings, covered } = evaluateComponent(system, exim, {}, ctx(kev));
  assert.deepEqual(findings.map((f) => [f.detail.cveId, f.createIfMissing]), [['CVE-2022-1', false], ['CVE-2026-3', true]]);
  assert.ok(findings.every((f) => f.detail.via === 'kev-name'));
  assert.ok(covered.has('kev'));
});

test('OSV advisories group by package; a KEV alias becomes its own critical', () => {
  const jquery = { id: 'web-jquery', name: 'jQuery', version: '1.11.3', package: { ecosystem: 'npm', name: 'jquery' } };
  const osv = [
    { id: 'GHSA-a', cves: ['CVE-2020-11023'], severity: 'medium', fixedIn: '3.5.0', summary: 'XSS' },
    { id: 'GHSA-b', cves: ['CVE-2019-11358'], severity: 'medium', fixedIn: '3.4.0', summary: 'proto' },
    { id: 'GHSA-c', cves: [], severity: 'high', fixedIn: null, summary: 'other' },
  ];
  const kev = [kevEntry('CVE-2020-11023', '2025-01-23', 'JQuery', 'JQuery')];
  const { findings, covered } = evaluateComponent(system, jquery, { osv }, ctx(kev));
  const exploited = findings.find((f) => f.kind === 'kev');
  assert.equal(exploited.key, 'kev:web-jquery:CVE-2020-11023');
  assert.equal(exploited.createIfMissing, true, 'confirmed by version, so age does not matter');
  const grouped = findings.find((f) => f.kind === 'osv');
  assert.deepEqual(grouped.items, ['GHSA-b', 'GHSA-c']);
  assert.equal(grouped.severity, 'high');
  assert.equal(grouped.detail.fixedIn, '3.4.0');
  assert.ok(covered.has('osv') && covered.has('kev'));
});

test('a CVE OSV confirms stays confirmed when the component also has a kev name pattern', () => {
  const jquery = {
    id: 'web-jquery', name: 'jQuery', version: '1.11.3',
    package: { ecosystem: 'npm', name: 'jquery' }, kev: { vendor: '^JQuery$' },
  };
  const osv = [{ id: 'GHSA-a', cves: ['CVE-2020-11023'], severity: 'medium', fixedIn: '3.5.0', summary: 'XSS' }];
  const kev = [kevEntry('CVE-2020-11023', '2025-01-23', 'JQuery', 'JQuery')];
  const [exploited] = evaluateComponent(system, jquery, { osv }, ctx(kev)).findings;
  assert.equal(exploited.detail.confirmed, true);
  assert.equal(exploited.detail.via, 'osv');
  assert.equal(exploited.createIfMissing, true);
});

test('a release line feeds the fix hint and the status ⬆️, and never opens an issue of its own', () => {
  // vuln-watch never reports end of life: the platform or distribution that ships the software does.
  const line = { cycle: '8.3', latest: '8.3.36', latestDate: '2026-10-21' };
  const component = { ...php, releaseLine: { product: 'php', cycle: '8.3' } };
  const ev = evaluateComponent(system, component, { nvd: [cve('CVE-2026-7260', 5.4)], kevChecks: new Map(), releaseLine: line }, ctx([], '2028-06-01'));
  assert.deepEqual(ev.findings.map((f) => f.kind), ['cves']);
  assert.equal(ev.findings[0].detail.releaseLine, line);
  assert.deepEqual(ev.status, { latest: '8.3.36', behind: true });
});

test('inventory hygiene notes', () => {
  const noVersion = { id: 'web-mysql', name: 'MySQL', cpe: 'cpe:2.3:a:oracle:mysql' };
  assert.match(evaluateComponent(system, noVersion, {}, ctx()).notes.join(' '), /No exact `version`/);
  const unconfirmed = { ...php, checkedOn: null };
  assert.match(evaluateComponent(system, unconfirmed, { nvd: [] }, ctx()).notes.join(' '), /not confirmed/);
  const stale = { ...php, checkedOn: '2026-01-01' };
  assert.match(evaluateComponent(system, stale, { nvd: [] }, ctx()).notes.join(' '), /Re-check/);
});

test('severity from CVSS score', () => {
  assert.equal(severityFromScore(9.2), 'critical');
  assert.equal(severityFromScore(7), 'high');
  assert.equal(severityFromScore(5.4), 'medium');
  assert.equal(severityFromScore(3.1), 'low');
  assert.equal(severityFromScore(null), 'medium');
});

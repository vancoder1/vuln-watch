import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { validateInventory } from '../src/inventory.js';
import { body, changeComment, title } from '../src/render.js';
import { matchingKevEntries } from '../src/sources/kev.js';
import { cpeName, simplifyCve } from '../src/sources/nvd.js';
import { simplifyOsv } from '../src/sources/osv.js';
import { compareVersions, maxVersion } from '../src/version.js';

test('compareVersions', () => {
  assert.equal(compareVersions('8.3.30', '8.3.36'), -1);
  assert.equal(compareVersions('8.3.36', '8.3.36'), 0);
  assert.equal(compareVersions('8.10.0', '8.9.9'), 1);
  assert.equal(compareVersions('3.5', '3.5.0'), 0);
  assert.equal(compareVersions('1.0.0-beta', '1.0.0'), 0);
  assert.equal(maxVersion(['3.4.0', '3.10.0', '3.5.0']), '3.10.0');
  assert.equal(maxVersion([]), null);
});

test('cpeName builds a full CPE 2.3 name', () => {
  assert.equal(cpeName('cpe:2.3:a:php:php', '8.3.30'), 'cpe:2.3:a:php:php:8.3.30:*:*:*:*:*:*:*');
  assert.throws(() => cpeName('php:php', '1'), /cpe must look like/);
});

test('simplifyCve prefers the primary score of the newest CVSS version', () => {
  const c = simplifyCve({
    id: 'CVE-1', published: '2026-10-21T14:17:09.357', vulnStatus: 'Analyzed',
    descriptions: [{ lang: 'en', value: 'bad' }],
    metrics: {
      cvssMetricV40: [{ type: 'Secondary', cvssData: { baseScore: 8.0, baseSeverity: 'HIGH' } }, { type: 'Primary', cvssData: { baseScore: 9.2, baseSeverity: 'CRITICAL' } }],
      cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 9.8 } }],
    },
    cisaExploitAdd: '2026-10-26', configurations: [{}],
  });
  assert.deepEqual([c.score, c.severity, c.published, c.kevAdded, c.hasConfigurations], [9.2, 'CRITICAL', '2026-10-21', '2026-10-26', true]);
});

test('simplifyOsv maps severity, CVE aliases and the highest fix', () => {
  const v = simplifyOsv({
    id: 'GHSA-x', aliases: ['CVE-2024-1', 'GHSA-y'], summary: 'XSS',
    database_specific: { severity: 'MODERATE' },
    affected: [{ package: { name: 'tinymce' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '5.10.9' }] }, { events: [{ introduced: '6.0.0' }, { fixed: '6.7.1' }] }] }],
  }, 'tinymce');
  assert.deepEqual([v.cves, v.severity, v.fixedIn], [['CVE-2024-1'], 'medium', '6.7.1']);
});

test('KEV name matching uses vendor and optional product patterns', () => {
  const byCve = new Map([
    ['A', { cveID: 'A', vendorProject: 'PHP Group', product: 'PHP' }],
    ['B', { cveID: 'B', vendorProject: 'PHP', product: 'PHPMailer' }],
    ['C', { cveID: 'C', vendorProject: 'PHP', product: 'FastCGI Process Manager (FPM)' }],
    ['D', { cveID: 'D', vendorProject: 'Apache', product: 'HTTP Server' }],
    ['E', { cveID: 'E', vendorProject: 'Apache', product: 'Tomcat' }],
  ]);
  const ids = (pattern) => matchingKevEntries(byCve, pattern).map((e) => e.cveID);
  assert.deepEqual(ids({ vendor: '^PHP( Group)?$', product: '^(PHP|FastCGI Process Manager.*)$' }), ['A', 'C']);
  assert.deepEqual(ids({ vendor: '^PHP( Group)?$', product: '^(PHP|FastCGI Process Manager)' }), ['A', 'B', 'C'], 'an unanchored product pattern also catches PHPMailer');
  assert.deepEqual(ids({ vendor: '^Apache$', product: '^HTTP Server$' }), ['D']);
});

test('the example inventory is valid', async () => {
  const inventory = JSON.parse(await readFile(new URL('../examples/inventory.json', import.meta.url), 'utf8'));
  assert.deepEqual(validateInventory(inventory), []);
});

test('validateInventory catches the common mistakes', () => {
  const errors = validateInventory({
    systems: [{ id: 's', name: 'S', components: [
      { id: 'a', name: 'A' },
      { id: 'a', name: 'B', package: { ecosystem: 'npm', name: 'x' } },
      { id: 'c', name: 'C', cpe: 'nope', checkedOn: '1/2/2026' },
      { id: 'd', name: 'D', kev: { vendor: '(' } },
    ] }],
  });
  for (const expected of [/nothing to check/, /duplicate component id/, /needs a version/, /cpe must look like/, /checkedOn/, /bad kev pattern/]) {
    assert.ok(errors.some((e) => expected.test(e)), `expected an error matching ${expected}`);
  }
});

test('validateInventory rejects misspelt fields and wrong types instead of checking less', () => {
  const errors = validateInventory({
    settings: { notify: 'octocat', kevLookbackDays: -1, heartbeatWeekday: 7, notfy: [], eolWarnDays: 90 },
    systems: [
      { id: 's', name: 'S', components: [
        { id: 'a', name: 'A', verison: '8.3.36', cpe: 'cpe:2.3:a:php:php' },
        { id: 'b', name: 'B', version: 8.3, cpe: 'cpe:2.3:a:php:php', releaseLine: { product: 'php', cycel: '8.3' } },
        { id: 'c', name: 'C', package: { ecosystem: 'npm', name: 'x', version: '1' }, version: '1' },
        { id: 'd', name: 'D', cpe: 'cpe:2.3:a:php:php', eol: { product: 'php', cycle: '8.3' } },
        { id: 'e', name: 'E', releaseLine: { product: 'nodejs', cycle: '22' } },
      ] },
      { id: 'empty', name: 'Empty', components: [] },
    ],
  });
  for (const expected of [
    /settings\.notify must be a list/, /settings\.kevLookbackDays/, /heartbeatWeekday/, /settings: unknown field `notfy`/,
    /s\/a: unknown field `verison`/, /s\/b: version must be a string/, /s\/b\.releaseLine: unknown field `cycel`/,
    /settings: unknown field `eolWarnDays`/, /s\/d: unknown field `eol`/, /s\/e: nothing to check \(add cpe, package or kev\)/,
    /s\/c\.package: unknown field `version`/, /empty: components must be a non-empty array/,
  ]) {
    assert.ok(errors.some((e) => expected.test(e)), `expected an error matching ${expected}\n${errors.join('\n')}`);
  }
});

test('feed text cannot mention GitHub users', () => {
  const system = { id: 'web', name: 'Website' };
  const jquery = { id: 'web-jquery', name: 'jQuery', version: '1.11.3', package: { ecosystem: 'npm', name: 'jquery' } };
  const osv = {
    key: 'osv:web-jquery', kind: 'osv', componentId: 'web-jquery', severity: 'high', fingerprint: 'f', items: ['GHSA-1'],
    detail: { vulns: [{ id: 'GHSA-1', cves: [], severity: 'high', fixedIn: '3.5.0', summary: 'Ping @admin via @babel/core', url: 'u' }], fixedIn: '3.5.0' },
  };
  const text = body(osv, system, jquery, { epss: new Map(), notify: ['octocat'] });
  assert.ok(text.includes('@\u200badmin via @\u200bbabel/core'), 'mentions in the summary are neutralised');
  assert.match(text, /cc @octocat$/, 'the cc line still mentions on purpose');
});

test('rendered issue carries the marker, the fix and the cc line', () => {
  const system = { id: 'web', name: 'Website' };
  const component = { id: 'web-php', name: 'PHP', version: '8.3.30', check: 'run php -v', fix: 'update it' };
  const finding = {
    key: 'kev:web-php:CVE-1', kind: 'kev', componentId: 'web-php', severity: 'critical', fingerprint: 'abc', items: ['CVE-1'],
    detail: {
      cveId: 'CVE-1', confirmed: true, via: 'nvd', cve: { score: 9.2, severity: 'CRITICAL', status: 'Analyzed' },
      kev: { dateAdded: '2026-10-26', dueDate: '2026-10-29', vulnerabilityName: 'PHP RCE', requiredAction: 'Patch.' },
      releaseLine: { cycle: '8.3', latest: '8.3.36', latestDate: '2026-10-21' },
    },
  };
  assert.equal(title(finding, system, component), '🔥 [Website] PHP 8.3.30: affected by actively exploited CVE-1');
  const text = body(finding, system, component, { epss: new Map([['CVE-1', { epss: 0.99999 }]]), notify: ['octocat'] });
  assert.match(text, /^<!-- vuln-watch \{"key":"kev:web-php:CVE-1".*"fp":"abc"/);
  assert.match(text, /latest release in the 8\.3 line is \*\*8\.3\.36\*\*/);
  assert.match(text, /100\.0% chance/);
  assert.match(text, /cc @octocat/);
  assert.match(text, /Close it as "not planned" to mute it\. It then reopens only if it gets worse\./);
  assert.equal(changeComment({ items: ['A', 'B'] }, { kind: 'cves', items: ['B', 'C'] }, component), 'New: C. No longer listed: A.');
});

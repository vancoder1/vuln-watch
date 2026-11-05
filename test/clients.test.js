// The HTTP layer, the GitHub client and the source clients, against a stubbed fetch.
// No network: each test answers the requests itself and checks what was asked.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createGitHub } from '../src/github.js';
import { fetchJson, HttpError } from '../src/http.js';
import { latestInLine } from '../src/sources/endoflife.js';
import { epssScores } from '../src/sources/epss.js';
import { loadKev } from '../src/sources/kev.js';
import { createNvd } from '../src/sources/nvd.js';
import { osvVulns } from '../src/sources/osv.js';

// Replaces fetch for one test. respond(url, init, n) returns [status, body] or throws.
function stubFetch(t, respond) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init = {}) => {
    calls.push({
      url: String(url),
      method: init.method ?? 'GET',
      headers: init.headers ?? {},
      body: init.body ? JSON.parse(init.body) : undefined,
    });
    const [status, body] = await respond(String(url), init, calls.length);
    if (status === 204) return new Response(null, { status });
    return new Response(typeof body === 'string' ? body : JSON.stringify(body ?? {}), { status });
  });
  return calls;
}
const noWait = { backoff: () => 0 };
const gh = () => createGitHub({ token: 't', repo: 'o/r' });

test('fetchJson retries network failures and server errors, then returns the JSON', async (t) => {
  const calls = stubFetch(t, (url, init, n) => {
    if (n === 1) throw new TypeError('fetch failed');
    if (n === 2) return [503, 'busy'];
    return [200, { ok: true }];
  });
  assert.deepEqual(await fetchJson('https://x.test/a', noWait), { ok: true });
  assert.equal(calls.length, 3);
});

test('fetchJson does not retry a client error, and the error says why', async (t) => {
  const calls = stubFetch(t, () => [422, { message: 'Validation Failed' }]);
  await assert.rejects(
    fetchJson('https://x.test/a', noWait),
    (err) => err instanceof HttpError && err.status === 422 && /Validation Failed/.test(err.message),
  );
  assert.equal(calls.length, 1);
});

test('fetchJson gives up after the last retry', async (t) => {
  const calls = stubFetch(t, () => [500, 'down']);
  await assert.rejects(fetchJson('https://x.test/a', { ...noWait, retries: 2 }), /HTTP 500 from https:\/\/x\.test\/a: down/);
  assert.equal(calls.length, 3);
});

test('fetchJson returns null for 204 No Content', async (t) => {
  stubFetch(t, () => [204]);
  assert.equal(await fetchJson('https://x.test/a', noWait), null);
});

test('GitHub: listIssues reads every page and leaves out pull requests', async (t) => {
  const page1 = Array.from({ length: 100 }, (_, i) => ({ number: i + 1 }));
  const calls = stubFetch(t, (url) => (/&page=1$/.test(url) ? [200, page1] : [200, [{ number: 101 }, { number: 102, pull_request: {} }]]));
  const issues = await gh().listIssues();
  assert.equal(issues.length, 101);
  assert.equal(calls.length, 2);
  assert.match(calls[0].url, /^https:\/\/api\.github\.com\/repos\/o\/r\/issues\?state=all&per_page=100&page=1$/);
  assert.equal(calls[0].headers.authorization, 'Bearer t');
});

test('GitHub: ensureLabels treats label names case-insensitively', async (t) => {
  const calls = stubFetch(t, (url, init) => (init.method === 'POST' ? [201, {}] : [200, [{ name: 'Severity:High' }]]));
  await gh().ensureLabels([{ name: 'severity:high' }, { name: 'kind:kev', color: '000000', description: 'KEV' }]);
  assert.deepEqual(calls.filter((c) => c.method === 'POST').map((c) => c.body), [{ name: 'kind:kev', color: '000000', description: 'KEV' }]);
});

test('GitHub: an issue whose assignee lacks access opens unassigned', async (t) => {
  const calls = stubFetch(t, (url, init, n) => (n === 1 ? [422, { message: 'Validation Failed' }] : [201, { number: 9 }]));
  const issue = await gh().createIssue({ title: 'T', body: 'B', labels: ['x'], assignees: ['nobody'] });
  assert.equal(issue.number, 9);
  assert.deepEqual(calls.map((c) => c.body.assignees), [['nobody'], undefined]);
});

test('GitHub: a failed POST is not retried, so a timeout cannot open a duplicate', async (t) => {
  const calls = stubFetch(t, () => [502, 'Bad Gateway']);
  await assert.rejects(gh().comment(1, 'hi'), /HTTP 502/);
  await assert.rejects(gh().createIssue({ title: 'T', body: 'B', labels: [] }), /HTTP 502/);
  assert.equal(calls.length, 2);
});

test('GitHub: addAssignees adds to the issue without replacing anyone', async (t) => {
  const calls = stubFetch(t, () => [201, {}]);
  await gh().addAssignees(4, ['alex']);
  assert.deepEqual(calls, [{
    url: 'https://api.github.com/repos/o/r/issues/4/assignees', method: 'POST', headers: calls[0].headers, body: { assignees: ['alex'] },
  }]);
});

test('NVD: one exact-version query, paged by totalResults; a 403 (rate limit) is retried', async (t) => {
  const vuln = (id) => ({ cve: { id, descriptions: [], metrics: {} } });
  const calls = stubFetch(t, (url, init, n) => {
    if (n === 1) return [403, ''];
    const start = Number(new URL(url).searchParams.get('startIndex'));
    return [200, {
      totalResults: 2001,
      vulnerabilities: start === 0 ? Array.from({ length: 2000 }, (_, i) => vuln(`CVE-A-${i}`)) : [vuln('CVE-B')],
    }];
  });
  const cves = await createNvd({ apiKey: 'k', gapMs: 0, backoffMs: 0 }).cvesForVersion('cpe:2.3:a:php:php', '8.3.30');
  assert.equal(cves.length, 2001);
  assert.equal(calls.length, 3, 'one retried 403, then two pages');
  const query = new URL(calls[1].url).searchParams;
  assert.equal(query.get('cpeName'), 'cpe:2.3:a:php:php:8.3.30:*:*:*:*:*:*:*');
  assert.ok(query.has('isVulnerable') && query.has('noRejected'));
  assert.deepEqual([query.get('startIndex'), new URL(calls[2].url).searchParams.get('startIndex')], ['0', '2000']);
  assert.equal(calls[1].headers.apiKey, 'k');
});

test('NVD: cveById says whether NVD has published affected-version data', async (t) => {
  stubFetch(t, (url) => (url.includes('CVE-1')
    ? [200, { vulnerabilities: [{ cve: { id: 'CVE-1', configurations: [{}] } }] }]
    : [200, { vulnerabilities: [] }]));
  const nvd = createNvd({ gapMs: 0 });
  assert.equal((await nvd.cveById('CVE-1')).hasConfigurations, true);
  assert.equal(await nvd.cveById('CVE-2'), null);
});

test('NVD: an answer in another format fails the lookup instead of reading as "no CVEs"', async (t) => {
  stubFetch(t, () => [200, { totalResults: 1, results: [{ cve: { id: 'CVE-1' } }] }]);
  const nvd = createNvd({ gapMs: 0 });
  await assert.rejects(nvd.cvesForVersion('cpe:2.3:a:php:php', '8.3.30'), /unexpected NVD response/);
  await assert.rejects(nvd.cveById('CVE-1'), /unexpected NVD response/);
});

test('OSV: follows next_page_token and drops withdrawn advisories', async (t) => {
  const calls = stubFetch(t, (url, init, n) => (n === 1
    ? [200, { vulns: [{ id: 'GHSA-1', aliases: ['CVE-1'] }], next_page_token: 'p2' }]
    : [200, { vulns: [{ id: 'GHSA-2' }, { id: 'GHSA-3', withdrawn: '2026-01-01T00:00:00Z' }] }]));
  const vulns = await osvVulns({ ecosystem: 'npm', name: 'jquery' }, '1.11.3');
  assert.deepEqual(vulns.map((v) => v.id), ['GHSA-1', 'GHSA-2']);
  assert.deepEqual(calls.map((c) => c.body), [
    { package: { ecosystem: 'npm', name: 'jquery' }, version: '1.11.3' },
    { package: { ecosystem: 'npm', name: 'jquery' }, version: '1.11.3', page_token: 'p2' },
  ]);
});

test('OSV: {} means no advisories; an answer in another format fails the lookup', async (t) => {
  let answer = {};
  stubFetch(t, () => [200, answer]);
  assert.deepEqual(await osvVulns({ ecosystem: 'npm', name: 'jquery' }, '3.7.1'), []);
  answer = { results: [{ id: 'GHSA-1' }] };
  await assert.rejects(osvVulns({ ecosystem: 'npm', name: 'jquery' }, '1.11.3'), /unexpected OSV response.*keys: results/);
  answer = { vulns: { id: 'GHSA-1' } };
  await assert.rejects(osvVulns({ ecosystem: 'npm', name: 'jquery' }, '1.11.3'), /unexpected OSV response/);
});

const kevEntry = (cveID) => ({ cveID, vendorProject: 'PHP', product: 'PHP', dateAdded: '2026-10-30' });

test("KEV: falls back to CISA's GitHub mirror, and names both failures when both fail", async (t) => {
  const feed = { catalogVersion: '2026.10.30', vulnerabilities: [kevEntry('CVE-1')] };
  let mirror = [200, feed];
  const calls = stubFetch(t, (url) => (url.includes('cisa.gov') ? [403, 'Access Denied'] : mirror));
  const kev = await loadKev();
  assert.equal(kev.source, 'github.com/cisagov/kev-data');
  assert.equal(kev.byCve.get('CVE-1').cveID, 'CVE-1');
  assert.match(calls[1].url, /cisagov\/kev-data\/HEAD\//);

  mirror = [404, 'Not Found'];
  await assert.rejects(loadKev(), /cisa\.gov: HTTP 403 .*Access Denied; GitHub mirror: HTTP 404 .*Not Found/);
});

test('KEV: a cisa.gov answer that is not the feed also falls back', async (t) => {
  const feed = { catalogVersion: '2026.10.30', vulnerabilities: [] };
  stubFetch(t, (url) => (url.includes('cisa.gov') ? [200, { unexpected: true }] : [200, feed]));
  assert.equal((await loadKev()).source, 'github.com/cisagov/kev-data');
});

test('KEV: an entry missing a field it is matched on fails the feed instead of matching nothing', async (t) => {
  const { vendorProject, ...renamed } = kevEntry('CVE-2');
  const feed = { catalogVersion: '2026.10.30', vulnerabilities: [kevEntry('CVE-1'), { ...renamed, vendor: vendorProject }] };
  stubFetch(t, () => [200, feed]);
  await assert.rejects(loadKev(), /cisa\.gov: an entry has no vendorProject.*GitHub mirror: an entry has no vendorProject/);
});

test('endoflife.date: the latest release in a line, and nothing about end of life', async (t) => {
  // The shape of a real API v1 answer (php 8.3, 2026-11-04), trimmed.
  let answer = {
    schema_version: '1.2.1',
    result: { name: '8.3', isEol: false, eolFrom: '2027-12-31', latest: { name: '8.3.36', date: '2026-10-21' } },
  };
  const calls = stubFetch(t, () => [200, answer]);
  assert.deepEqual(await latestInLine('php', '8.3'), { cycle: '8.3', latest: '8.3.36', latestDate: '2026-10-21' });
  assert.equal(calls[0].url, 'https://endoflife.date/api/v1/products/php/releases/8.3');

  answer = { latest: '8.3.36', latestReleaseDate: '2026-10-21' }; // the retired v0 shape
  await assert.rejects(latestInLine('php', '8.3'), /unexpected endoflife\.date response/);
});

test('EPSS: at most 50 CVEs per request, each CVE asked once', async (t) => {
  const calls = stubFetch(t, (url) => {
    const ids = new URL(url).searchParams.get('cve').split(',');
    return [200, { data: ids.map((cve) => ({ cve, epss: '0.5', percentile: '0.9' })) }];
  });
  const ids = Array.from({ length: 120 }, (_, i) => `CVE-2026-${i}`);
  const scores = await epssScores([...ids, ...ids]);
  assert.equal(calls.length, 3);
  assert.equal(scores.size, 120);
  assert.deepEqual(scores.get('CVE-2026-7'), { epss: 0.5, percentile: 0.9 });
});

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { gotWorse, openFindingsAfter, openKeysAfter, planActions, readMarker } from '../src/reconcile.js';
import { marker, resolvedBody } from '../src/render.js';

const finding = (key, fp, extra = {}) => ({
  key, fingerprint: fp, kind: key.split(':')[0], componentId: key.split(':')[1], items: [], severity: 'medium', createIfMissing: true, ...extra,
});
const issue = (number, state, key, fp, componentId = key.split(':')[1], extra = {}) => ({
  number, state, labels: [], body: `${marker({ key, kind: key.split(':')[0], componentId, fp, items: [], ...extra })}\nbody`,
});
const plan = (findings, issues, covered = []) =>
  planActions({ findings, issues, covered: new Set(covered), componentIds: new Set(['web-php', 'web-jquery']) });

test('creates an issue for a new finding', () => {
  const actions = plan([finding('kev:web-php:CVE-1', 'a')], []);
  assert.deepEqual(actions.map((a) => a.type), ['create']);
});

test('respects createIfMissing=false', () => {
  assert.deepEqual(plan([finding('kev:web-php:CVE-1', 'a', { createIfMissing: false })], []), []);
});

test('leaves an open issue alone when the facts are unchanged', () => {
  assert.deepEqual(plan([finding('cves:web-php', 'a')], [issue(1, 'open', 'cves:web-php', 'a')]), []);
});

test('updates an open issue when the facts change', () => {
  const [action] = plan([finding('cves:web-php', 'b')], [issue(1, 'open', 'cves:web-php', 'a')]);
  assert.equal(action.type, 'update');
  assert.equal(action.issue.number, 1);
});

test('a closed issue with the same facts stays closed (muted)', () => {
  assert.deepEqual(plan([finding('osv:web-jquery', 'a')], [issue(2, 'closed', 'osv:web-jquery', 'a')]), []);
});

test('a muted issue reopens when it gets worse, and is refreshed quietly when it does not', () => {
  const muted = [issue(2, 'closed', 'osv:web-jquery', 'a', 'web-jquery', { items: ['GHSA-1', 'GHSA-2'], severity: 'medium' })];
  const typeFor = (extra) => plan([finding('osv:web-jquery', 'b', extra)], muted)[0].type;
  assert.equal(typeFor({ items: ['GHSA-1', 'GHSA-2', 'GHSA-3'] }), 'reopen', 'a new advisory');
  assert.equal(typeFor({ items: ['GHSA-1', 'GHSA-2'], severity: 'high' }), 'reopen', 'a higher severity');
  assert.equal(typeFor({ items: ['GHSA-1'] }), 'refresh', 'an advisory gone, or moved to ignore');
  assert.equal(typeFor({ items: ['GHSA-1', 'GHSA-2'], severity: 'low' }), 'refresh', 'a lower severity');
});

test('gotWorse: only what a muted issue should speak up about', () => {
  const kev = (confirmed) => ({ kind: 'kev', items: ['CVE-1'], severity: 'critical', detail: { confirmed } });
  assert.equal(gotWorse({ confirmed: false, severity: 'critical' }, kev(true)), true, 'now confirmed for our version');
  assert.equal(gotWorse({ confirmed: true, severity: 'critical' }, kev(false)), false);
  assert.equal(gotWorse({ items: ['CVE-1'] }, { kind: 'cves', items: ['CVE-1'], severity: 'critical' }), false, 'an older marker has no severity to compare');
});

test('a refreshed issue does not count as open; a kept-open issue counts once', () => {
  const issues = [
    issue(1, 'closed', 'osv:web-jquery', 'a'),
    issue(2, 'open', 'cves:web-php', 'a', 'web-php', { severity: 'high' }),
    issue(3, 'open', 'cves:web-php', 'a', 'web-php', { severity: 'high' }),
  ];
  const actions = [{ type: 'refresh', finding: finding('osv:web-jquery', 'b'), issue: issues[0] }];
  assert.deepEqual([...openKeysAfter(issues, actions)], ['cves:web-php']);
  // NVD failed today, so there is no cves finding, but the issue stays open and is counted, once.
  assert.deepEqual(openFindingsAfter({ findings: [], issues, actions }), [{ key: 'cves:web-php', componentId: 'web-php', severity: 'high' }]);
});

test('a resolved issue reopens when the problem returns', () => {
  const resolved = issue(3, 'closed', 'cves:web-php', 'a');
  resolved.body = resolvedBody(resolved.body, readMarker(resolved.body));
  assert.equal(readMarker(resolved.body).fp, 'resolved');
  const [action] = plan([finding('cves:web-php', 'a')], [resolved]);
  assert.equal(action.type, 'reopen');
});

test('resolves an open issue only when its check ran fully', () => {
  const open = [issue(4, 'open', 'cves:web-php', 'a')];
  assert.deepEqual(plan([], open), [], 'check not covered: keep it open');
  const [action] = plan([], open, ['web-php:cves']);
  assert.equal(action.type, 'resolve');
  assert.equal(action.reason, 'gone');
});

test('resolves issues for components removed from the inventory', () => {
  const [action] = plan([], [issue(5, 'open', 'cves:web-gone', 'a')]);
  assert.equal(action.reason, 'removed');
});

test('prefers the open issue when duplicates exist, and ignores the status issue', () => {
  const issues = [issue(6, 'closed', 'cves:web-php', 'a'), issue(7, 'open', 'cves:web-php', 'b'), issue(8, 'open', 'status', 'x')];
  const [action] = plan([finding('cves:web-php', 'c')], issues);
  assert.equal(action.issue.number, 7);
  assert.equal(action.type, 'update');
});

test('openKeysAfter applies creates and resolves', () => {
  const issues = [issue(9, 'open', 'cves:web-php', 'a')];
  const actions = [{ type: 'resolve', marker: { key: 'cves:web-php' } }, { type: 'create', finding: finding('osv:web-php', 'x') }];
  assert.deepEqual([...openKeysAfter(issues, actions)], ['osv:web-php']);
});

// Pure: today's findings + the existing issues -> the list of GitHub writes.
//
//   new finding, no issue              -> create (unless createIfMissing is false)
//   open issue, facts changed          -> update (comment only if a reader would notice)
//   closed by vuln-watch, back again   -> reopen ("Detected again")
//   closed by a person, facts worse    -> reopen (a muted issue speaks up again)
//   closed by a person, other change   -> refresh (body kept current, stays closed and quiet)
//   closed issue, same facts           -> nothing (closing an issue mutes it)
//   open issue, finding gone           -> resolve, but only if that check ran fully this run

import { SEVERITY_RANK } from './checks.js';

const MARKER_RE = /<!-- vuln-watch (\{.*?\}) -->/s;

export function readMarker(text) {
  const match = text?.match(MARKER_RE);
  if (!match) return null;
  try {
    return JSON.parse(match[1]);
  } catch {
    return null;
  }
}

// Worse than the issue last recorded: a higher severity, a new CVE or advisory,
// or an exploited CVE now confirmed for our version. A CVE moved to `ignore`
// or a new version alone is not.
export function gotWorse(previous, finding) {
  if (previous.severity && SEVERITY_RANK[finding.severity] > SEVERITY_RANK[previous.severity]) return true;
  if (finding.kind === 'kev') return finding.detail.confirmed === true && previous.confirmed === false;
  const before = new Set(previous.items ?? []);
  return finding.items.some((item) => !before.has(item));
}

export function planActions({ findings, issues, covered, componentIds }) {
  const byKey = new Map();
  for (const issue of issues) {
    const marker = readMarker(issue.body);
    if (!marker?.key || marker.key === 'status') continue;
    const prev = byKey.get(marker.key);
    const better = !prev
      || (issue.state === 'open' && prev.issue.state !== 'open')
      || (issue.state === prev.issue.state && issue.number > prev.issue.number);
    if (better) byKey.set(marker.key, { issue, marker });
  }

  const actions = [];
  const findingKeys = new Set(findings.map((f) => f.key));

  for (const finding of findings) {
    const existing = byKey.get(finding.key);
    if (!existing) {
      if (finding.createIfMissing) actions.push({ type: 'create', finding });
      continue;
    }
    const { issue, marker } = existing;
    if (marker.fp === finding.fingerprint) continue;
    let type = 'update';
    if (issue.state !== 'open') type = marker.fp === 'resolved' || gotWorse(marker, finding) ? 'reopen' : 'refresh';
    actions.push({ type, finding, issue, marker });
  }

  for (const [key, { issue, marker }] of byKey) {
    if (issue.state !== 'open' || findingKeys.has(key)) continue;
    const removed = !componentIds.has(marker.componentId);
    if (removed || covered.has(`${marker.componentId}:${marker.kind}`)) {
      actions.push({ type: 'resolve', issue, marker, reason: removed ? 'removed' : 'gone' });
    }
  }
  return actions;
}

// Keys that will have an open issue once the actions are applied.
export function openKeysAfter(issues, actions) {
  const open = new Set(
    issues.filter((i) => i.state === 'open').map((i) => readMarker(i.body)?.key).filter(Boolean),
  );
  for (const action of actions) {
    if (action.type === 'resolve') open.delete(action.marker.key);
    else if (action.type !== 'refresh') open.add(action.finding.key);
  }
  open.delete('status');
  return open;
}

// What is open once the actions are applied, for the status issue: today's
// findings with an open issue, plus open issues kept because their check could
// not run this time. Each key counts once, even if it has duplicate issues.
export function openFindingsAfter({ findings, issues, actions }) {
  const open = openKeysAfter(issues, actions);
  const result = findings.filter((f) => open.has(f.key));
  const seen = new Set(result.map((f) => f.key));
  for (const issue of issues) {
    const marker = readMarker(issue.body);
    if (issue.state !== 'open' || !open.has(marker?.key) || seen.has(marker.key)) continue;
    seen.add(marker.key);
    const label = issue.labels.map((l) => l.name ?? l).find((name) => /^severity:/i.test(name));
    result.push({ key: marker.key, componentId: marker.componentId, severity: marker.severity ?? label?.slice(9).toLowerCase() ?? 'medium' });
  }
  return result;
}

// Pure evaluation: one component + the data fetched for it -> findings.
// No I/O here, so every rule is unit-testable.
//
// A finding becomes one GitHub issue, identified by `key`. `fingerprint` covers
// everything the issue's title and labels show (which CVEs, the severity and top
// score, our version, confirmed or not), so the issue is edited exactly when
// one of those changes and never goes stale. Whether a change is
// worth a comment is render.changeComment's call.

import { createHash } from 'node:crypto';
import { matchingKevEntries } from './sources/kev.js';
import { compareVersions, maxVersion } from './version.js';

const DAY_MS = 86_400_000;
export const daysBetween = (from, to) => Math.round((Date.parse(to) - Date.parse(from)) / DAY_MS);

export const fingerprint = (parts) => createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 12);

export const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
export const worstSeverity = (severities) =>
  severities.filter(Boolean).sort((a, b) => SEVERITY_RANK[b] - SEVERITY_RANK[a])[0] ?? null;

export function severityFromScore(score) {
  if (score == null) return 'medium';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

// data: { nvd?: Cve[], kevChecks?: Map<cveId, 'not-affected'|'unenriched'>, osv?: Vuln[], releaseLine?: Line }
//   kevChecks holds NVD's answer for each KEV entry that matches the component
//   by name but is missing from `nvd`. A missing key means that source was not
//   queried or failed; the matching issue kinds are then left out of `covered`,
//   so their issues are not closed.
// ctx:  { kev: Map<cveId, entry>, today: 'YYYY-MM-DD', kevLookbackDays, staleAfterDays }
export function evaluateComponent(system, component, data, ctx) {
  const findings = [];
  const covered = new Set();
  const notes = [];
  const ignored = new Set((component.ignore ?? []).map((i) => i.id));
  const exact = Boolean(component.cpe && component.version);
  const version = component.version ?? '';
  const seenExploited = new Set();
  const base = { systemId: system.id, componentId: component.id };
  const recent = (date) => daysBetween(date, ctx.today) <= ctx.kevLookbackDays;

  const exploited = (cveId, kev, detail) => {
    seenExploited.add(cveId);
    findings.push({
      ...base,
      kind: 'kev',
      key: `kev:${component.id}:${cveId}`,
      severity: 'critical',
      items: [cveId],
      fingerprint: fingerprint([detail.confirmed ? 'confirmed' : 'unconfirmed', version]),
      // An unconfirmed match on an old KEV entry is history, not news: keep an
      // issue that already exists, but never open a new one for it.
      createIfMissing: detail.confirmed || recent(kev.dateAdded),
      detail: { cveId, kev, releaseLine: data.releaseLine ?? null, ...detail },
    });
  };

  // 1. Every CVE NVD lists for this exact version.
  if (data.nvd) {
    const other = [];
    for (const cve of data.nvd.filter((c) => !ignored.has(c.id))) {
      const kev = ctx.kev.get(cve.id) ?? (cve.kevAdded
        ? { cveID: cve.id, dateAdded: cve.kevAdded, dueDate: cve.kevDue, vulnerabilityName: cve.kevName }
        : null);
      if (kev) exploited(cve.id, kev, { confirmed: true, via: 'nvd', cve });
      else other.push(cve);
    }
    if (other.length) {
      other.sort((a, b) => (b.score ?? -1) - (a.score ?? -1));
      const ids = other.map((c) => c.id).sort();
      const severity = severityFromScore(other[0].score);
      findings.push({
        ...base,
        kind: 'cves',
        key: `cves:${component.id}`,
        severity,
        items: ids,
        fingerprint: fingerprint([...ids, severity, other[0].score ?? '', version]),
        createIfMissing: true,
        detail: { cves: other, releaseLine: data.releaseLine ?? null },
      });
    }
    covered.add('cves');
  }

  // 2. Advisories for a copied-in package (OSV). This runs before the name match
  //    below, so a CVE OSV confirms for our version is never downgraded to
  //    "check whether it applies".
  let kevComplete = exact ? Boolean(data.nvd) : true;
  if (data.osv) {
    const other = [];
    for (const vuln of data.osv) {
      if (ignored.has(vuln.id) || vuln.cves.some((c) => ignored.has(c))) continue;
      const cveId = vuln.cves.find((c) => ctx.kev.has(c));
      if (!cveId) other.push(vuln);
      else if (!seenExploited.has(cveId)) exploited(cveId, ctx.kev.get(cveId), { confirmed: true, via: 'osv', osv: vuln });
    }
    if (other.length) {
      const ids = other.map((v) => v.id).sort();
      const severity = worstSeverity(other.map((v) => v.severity)) ?? 'medium';
      findings.push({
        ...base,
        kind: 'osv',
        key: `osv:${component.id}`,
        severity,
        items: ids,
        fingerprint: fingerprint([...ids, severity, version]),
        createIfMissing: true,
        detail: { vulns: other, fixedIn: maxVersion(other.map((v) => v.fixedIn).filter(Boolean)) },
      });
    }
    covered.add('osv');
  } else if (component.package) {
    kevComplete = false;
  }

  // 3. KEV entries that match the component by vendor/product name.
  if (component.kev && (!exact || data.nvd)) {
    for (const entry of matchingKevEntries(ctx.kev, component.kev)) {
      if (ignored.has(entry.cveID) || seenExploited.has(entry.cveID)) continue;
      if (exact) {
        // NVD did not list it for this version, so NVD's record of the CVE
        // decides: analysed means not affected, not analysed yet means unknown.
        // Age is not a reason to skip it: NVD can take longer than any window,
        // and skipping would close an open issue as if the problem were fixed.
        const check = data.kevChecks?.get(entry.cveID);
        if (check === 'not-affected') continue;
        if (check !== 'unenriched') {
          kevComplete = false;
          notes.push(`Could not check ${entry.cveID} against NVD this run.`);
          continue;
        }
      }
      exploited(entry.cveID, entry, { confirmed: false, via: exact ? 'nvd-unenriched' : 'kev-name' });
    }
  }
  if (kevComplete && (exact || component.kev || data.osv)) covered.add('kev');

  // 4. Inventory hygiene, reported on the status issue only.
  if (!component.version && (component.cpe || component.package)) {
    notes.push('No exact `version`, so CVE matching is skipped and only name-matched KEV entries are checked.');
  }
  if (component.version && !component.checkedOn) {
    notes.push('Version not confirmed yet. Check it, then set `checkedOn`.');
  } else if (component.checkedOn && daysBetween(component.checkedOn, ctx.today) > ctx.staleAfterDays) {
    notes.push(`Version last confirmed ${component.checkedOn}. Re-check it.`);
  }

  const latest = data.releaseLine?.latest ?? null;
  return {
    findings,
    covered,
    notes,
    status: {
      latest,
      behind: Boolean(component.version && latest && compareVersions(component.version, latest) < 0),
    },
  };
}

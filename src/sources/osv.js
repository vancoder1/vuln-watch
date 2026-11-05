// OSV.dev: advisories for a package at an exact version (npm, Packagist, ...).
// Used for libraries that are copied into a repo, which Dependabot cannot see.

import { fetchJson } from '../http.js';
import { maxVersion } from '../version.js';

const SEVERITY = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

function fixedVersions(vuln, packageName) {
  return (vuln.affected ?? [])
    .filter((a) => !a.package?.name || a.package.name === packageName)
    .flatMap((a) => a.ranges ?? [])
    .flatMap((r) => r.events ?? [])
    .map((e) => e.fixed)
    .filter(Boolean);
}

export function simplifyOsv(vuln, packageName) {
  const fixed = fixedVersions(vuln, packageName);
  return {
    id: vuln.id,
    cves: (vuln.aliases ?? []).filter((a) => a.startsWith('CVE-')),
    summary: vuln.summary ?? vuln.details?.split('\n')[0].slice(0, 160) ?? '',
    severity: SEVERITY[String(vuln.database_specific?.severity ?? '').toUpperCase()] ?? null,
    fixedIn: maxVersion(fixed),
    url: `https://osv.dev/vulnerability/${vuln.id}`,
  };
}

// OSV answers {} when nothing affects the version. Any other answer without a
// vulns array means the format changed, and reading it as "no advisories" would
// close open issues.
function checkPage(res) {
  const page = res ?? {};
  const other = Object.keys(page).filter((key) => key !== 'vulns' && key !== 'next_page_token');
  if (page.vulns === undefined ? other.length > 0 : !Array.isArray(page.vulns)) {
    throw new Error(`unexpected OSV response: no vulns array (keys: ${Object.keys(page).join(', ')})`);
  }
  return page;
}

export async function osvVulns({ ecosystem, name }, version) {
  const vulns = [];
  let pageToken;
  do {
    const res = checkPage(await fetchJson('https://api.osv.dev/v1/query', {
      method: 'POST',
      body: { package: { ecosystem, name }, version, ...(pageToken ? { page_token: pageToken } : {}) },
    }));
    vulns.push(...(res.vulns ?? []));
    pageToken = res.next_page_token;
  } while (pageToken);
  return vulns.filter((v) => !v.withdrawn).map((v) => simplifyOsv(v, name));
}

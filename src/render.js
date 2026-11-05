// Issue titles, bodies and comments. Every body starts with a hidden marker
// that carries the finding's key and fingerprint; that marker is the only state
// vuln-watch keeps, so the issue list is the database.

const SEVERITY = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const MAX_ROWS = 60;

export const marker = (data) => `<!-- vuln-watch ${JSON.stringify(data)} -->`;

// Text from the feeds (CVE descriptions, advisory summaries, CISA's wording) is
// written by third parties. A zero-width space after "@" keeps "@babel/core" or
// "@admin" in it from mentioning a GitHub user or team; the text reads the same.
const feedText = (text) => String(text ?? '').replace(/\s+/g, ' ').trim().replace(/@(?=[\w-])/g, '@\u200b');

const cell = (text, max = 140) => {
  const flat = feedText(text).replace(/\|/g, '\\|');
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat || '–';
};
const nvdLink = (id) => `[${id}](https://nvd.nist.gov/vuln/detail/${id})`;
const epssText = (epss, id) => {
  const s = epss?.get(id);
  return s ? `${(s.epss * 100).toFixed(1)}%` : '–';
};
const label = (component) => (component.version ? `${component.name} ${component.version}` : component.name);

export function title(finding, system, component) {
  const where = `[${system.name}] ${label(component)}`;
  const d = finding.detail;
  switch (finding.kind) {
    case 'kev':
      return d.confirmed
        ? `🔥 ${where}: affected by actively exploited ${d.cveId}`
        : `🔥 ${where}: actively exploited ${d.cveId}, check whether it applies`;
    case 'cves': {
      const top = d.cves[0].score;
      return `${where}: ${d.cves.length} known CVE${d.cves.length === 1 ? '' : 's'}${top == null ? '' : `, highest CVSS ${top}`}`;
    }
    case 'osv':
      return `${where}: ${d.vulns.length} known vulnerabilit${d.vulns.length === 1 ? 'y' : 'ies'}, worst ${finding.severity}`;
    default:
      throw new Error(`unknown finding kind ${finding.kind}`);
  }
}

function latestLine(line) {
  return line?.latest ? `The latest release in the ${line.cycle} line is **${line.latest}**${line.latestDate ? ` (${line.latestDate})` : ''}.` : null;
}

function kevSection(finding, component, epss) {
  const { cveId, kev, via, cve, osv } = finding.detail;
  const name = kev.vulnerabilityName ? ` (${feedText(kev.vulnerabilityName)})` : '';
  const lines = [`CISA lists **${cveId}**${name} as exploited in the wild, added to the KEV catalog on ${kev.dateAdded}.`];
  if (via === 'nvd') lines.push(`NVD's affected-version data includes **${component.version}**.`);
  if (via === 'osv') lines.push(`OSV lists ${component.package.name}@${component.version} as affected ([${osv.id}](${osv.url})).`);
  if (via === 'nvd-unenriched') lines.push(`NVD has not published affected-version data for it yet, so vuln-watch cannot tell whether ${component.version} is affected.`);
  if (via === 'kev-name') lines.push(`It matches this component by name (${feedText(`${kev.vendorProject} ${kev.product}`)}). The inventory has no exact version, so vuln-watch cannot tell whether it applies.`);
  if (kev.shortDescription) lines.push('', `> ${cell(kev.shortDescription, 600)}`);

  const rows = [
    `| CISA KEV | Added ${kev.dateAdded}${kev.dueDate ? ` · US federal deadline ${kev.dueDate}` : ''}${kev.knownRansomwareCampaignUse === 'Known' ? ' · **used by ransomware**' : ''} |`,
    cve ? `| NVD | ${nvdLink(cveId)} · CVSS ${cve.score ?? '–'} ${cve.severity ?? ''} · ${cve.status ?? ''} |` : `| NVD | ${nvdLink(cveId)} |`,
    `| EPSS | ${epssText(epss, cveId)} chance of exploitation in the next 30 days |`,
  ];
  return [lines.join('\n'), '', '| Source | Detail |', '|---|---|', ...rows].join('\n');
}

function cvesSection(finding, epss) {
  const { cves } = finding.detail;
  const rows = cves.slice(0, MAX_ROWS).map(
    (c) => `| ${nvdLink(c.id)} | ${c.score ?? '–'} | ${epssText(epss, c.id)} | ${c.published ?? '–'} | ${cell(c.description)} |`,
  );
  const more = cves.length > MAX_ROWS ? `\n\n…and ${cves.length - MAX_ROWS} more.` : '';
  return [
    `NVD lists ${cves.length} CVE${cves.length === 1 ? '' : 's'} whose affected versions include this one. None are on CISA's exploited list (those get their own 🔥 issue).`,
    '',
    '| CVE | CVSS | EPSS | Published | Summary |',
    '|---|---|---|---|---|',
    ...rows,
  ].join('\n') + more;
}

function osvSection(finding, component, epss) {
  const { vulns } = finding.detail;
  const rows = vulns.slice(0, MAX_ROWS).map((v) => {
    const cve = v.cves[0];
    return `| [${v.id}](${v.url}) | ${v.severity ?? '–'} | ${cve ? `${nvdLink(cve)} · EPSS ${epssText(epss, cve)}` : '–'} | ${v.fixedIn ?? 'no fix'} | ${cell(v.summary)} |`;
  });
  const more = vulns.length > MAX_ROWS ? `\n\n…and ${vulns.length - MAX_ROWS} more.` : '';
  return [
    `OSV lists ${vulns.length} advisor${vulns.length === 1 ? 'y' : 'ies'} for ${component.package.ecosystem} package \`${component.package.name}\` at ${component.version}.`,
    '',
    '| Advisory | Severity | CVE | Fixed in | Summary |',
    '|---|---|---|---|---|',
    ...rows,
  ].join('\n') + more;
}

function todo(finding, component) {
  const steps = [];
  if (component.check) steps.push(`**Check:** ${component.check}`);
  const d = finding.detail;
  if (finding.kind === 'kev' || finding.kind === 'cves') {
    const latest = latestLine(d.releaseLine);
    if (latest) steps.push(`**Fix:** ${latest}`);
  }
  if (finding.kind === 'osv' && d.fixedIn) steps.push(`**Fix:** version ${d.fixedIn} or later clears every advisory listed here that has a fix.`);
  if (finding.kind === 'kev' && d.kev.requiredAction) steps.push(`**CISA's required action:** ${feedText(d.kev.requiredAction)}`);
  if (component.fix) steps.push(`**How:** ${component.fix}`);
  steps.push('**Then** update `version` and `checkedOn` for this component in `inventory.json`. The next run closes this issue if the new version is clean.');
  return steps.map((s, i) => `${i + 1}. ${s}`).join('\n');
}

// What the issue remembers about its finding: enough to tell next run whether
// it changed (fp), whether it got worse, and what to say about it.
const markerData = (finding, component) => ({
  key: finding.key,
  kind: finding.kind,
  componentId: finding.componentId,
  fp: finding.fingerprint,
  items: finding.items,
  severity: finding.severity,
  version: component.version ?? null,
  ...(finding.kind === 'kev' ? { confirmed: finding.detail.confirmed } : {}),
});

export function body(finding, system, component, { epss, notify }) {
  const sections = {
    kev: () => kevSection(finding, component, epss),
    cves: () => cvesSection(finding, epss),
    osv: () => osvSection(finding, component, epss),
  };
  return [
    marker(markerData(finding, component)),
    `**${SEVERITY[finding.severity]}** · ${system.name}${system.description ? ` (${system.description})` : ''} · ${label(component)}`,
    component.note ? `\n> **Inventory note:** ${component.note}` : '',
    '',
    sections[finding.kind](),
    '',
    '### What to do',
    todo(finding, component),
    '',
    '---',
    '<sub>vuln-watch edits this issue when the facts change and closes it when the problem is gone. Close it as "not planned" to mute it. It then reopens only if it gets worse.</sub>',
    notify.length ? `\ncc ${notify.map((u) => `@${u}`).join(' ')}` : '',
  ].join('\n');
}

// The comment for an update or reopen, or null when nothing a reader would
// notice changed (a rescore inside the same severity band, an older marker
// format); the issue is then edited quietly. A field an older marker lacks
// counts as unchanged.
export function changeComment(previous, finding, component) {
  const parts = [];
  if (finding.kind === 'kev') {
    const { confirmed } = finding.detail;
    if (previous.confirmed !== undefined && previous.confirmed !== confirmed) {
      parts.push(confirmed
        ? `NVD now confirms ${component.version ?? 'this version'} is affected.`
        : 'NVD no longer lists this version as affected, but has not cleared it either. Check by hand.');
    }
  } else {
    const before = new Set(previous.items ?? []);
    const after = new Set(finding.items);
    const added = [...after].filter((i) => !before.has(i));
    const gone = [...before].filter((i) => !after.has(i));
    if (added.length) parts.push(`New: ${added.join(', ')}.`);
    if (gone.length) parts.push(`No longer listed: ${gone.join(', ')}.`);
  }
  if (previous.severity && previous.severity !== finding.severity) {
    parts.push(`Severity is now ${finding.severity} (was ${previous.severity}).`);
  }
  const version = component.version ?? null;
  if (previous.version !== undefined && previous.version !== version) {
    // An unconfirmed KEV match was never shown to affect us; don't say it still does.
    const still = finding.kind === 'kev' && !finding.detail.confirmed ? 'unconfirmed' : 'affected';
    parts.push(`Still ${still} at ${version} (the inventory said ${previous.version}).`);
  }
  return parts.length ? parts.join(' ') : null;
}

export function resolvedBody(issueBody, previous) {
  return issueBody.replace(/<!-- vuln-watch \{.*?\} -->/s, marker({ ...previous, fp: 'resolved' }));
}

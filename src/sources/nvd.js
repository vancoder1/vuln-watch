// NIST NVD API 2.0. One `cpeName` + `isVulnerable` query returns every CVE whose
// affected-version ranges include an exact version; NVD evaluates the ranges.
// Without an API key NVD allows 5 requests per rolling 30 s, so calls are spaced.

import { fetchJson, sleep } from '../http.js';

const BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const PAGE_SIZE = 2000;

// "cpe:2.3:a:php:php" + "8.3.30" -> "cpe:2.3:a:php:php:8.3.30:*:*:*:*:*:*:*"
export function cpeName(cpePrefix, version) {
  const head = cpePrefix.split(':').slice(0, 5);
  if (head.length !== 5 || head[0] !== 'cpe' || head[1] !== '2.3') {
    throw new Error(`cpe must look like cpe:2.3:a:<vendor>:<product>, got ${cpePrefix}`);
  }
  return [...head, version, ...Array(7).fill('*')].join(':');
}

export function simplifyCve(cve) {
  const metrics = cve.metrics ?? {};
  const list = metrics.cvssMetricV40 ?? metrics.cvssMetricV31 ?? metrics.cvssMetricV30 ?? metrics.cvssMetricV2 ?? [];
  const metric = list.find((m) => m.type === 'Primary') ?? list[0];
  return {
    id: cve.id,
    published: cve.published?.slice(0, 10) ?? null,
    status: cve.vulnStatus ?? null,
    score: metric?.cvssData?.baseScore ?? null,
    severity: metric?.cvssData?.baseSeverity ?? metric?.baseSeverity ?? null,
    description: cve.descriptions?.find((d) => d.lang === 'en')?.value ?? '',
    kevAdded: cve.cisaExploitAdd ?? null,
    kevDue: cve.cisaActionDue ?? null,
    kevName: cve.cisaVulnerabilityName ?? null,
    hasConfigurations: (cve.configurations?.length ?? 0) > 0,
  };
}

export function createNvd({ apiKey, gapMs = apiKey ? 700 : 6500, backoffMs = 15_000 } = {}) {
  let lastRequest = 0;

  async function get(query) {
    const wait = lastRequest + gapMs - Date.now();
    if (wait > 0) await sleep(wait);
    lastRequest = Date.now();
    const page = await fetchJson(`${BASE}?${query}`, {
      headers: apiKey ? { apiKey } : {},
      retries: 4,
      timeoutMs: 120_000,
      // NVD answers 403 when the rate limit is hit.
      retryOn: (status) => status === 403 || status === 429 || status >= 500,
      backoff: (attempt) => attempt * backoffMs,
    });
    // A changed response format must fail the lookup. Read as "no CVEs", it would
    // close every open issue for the component.
    if (!Array.isArray(page?.vulnerabilities)) throw new Error('unexpected NVD response: no vulnerabilities array');
    return page;
  }

  return {
    async cvesForVersion(cpePrefix, version) {
      const name = encodeURIComponent(cpeName(cpePrefix, version));
      const cves = [];
      for (let start = 0; ; start += PAGE_SIZE) {
        const page = await get(`cpeName=${name}&isVulnerable&noRejected&resultsPerPage=${PAGE_SIZE}&startIndex=${start}`);
        cves.push(...page.vulnerabilities.map((v) => simplifyCve(v.cve)));
        if (!page.vulnerabilities.length || start + PAGE_SIZE >= page.totalResults) break;
      }
      return cves;
    },

    async cveById(id) {
      const page = await get(`cveId=${encodeURIComponent(id)}`);
      const entry = page.vulnerabilities[0];
      return entry ? simplifyCve(entry.cve) : null;
    },
  };
}

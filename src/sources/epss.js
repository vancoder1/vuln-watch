// FIRST EPSS: probability that a CVE is exploited in the next 30 days.
// Display-only, so a failure here never fails the run.

import { fetchJson } from '../http.js';

const CHUNK = 50;

export async function epssScores(cveIds) {
  const scores = new Map();
  const unique = [...new Set(cveIds)];
  for (let i = 0; i < unique.length; i += CHUNK) {
    const chunk = unique.slice(i, i + CHUNK);
    const res = await fetchJson(`https://api.first.org/data/v1/epss?cve=${chunk.join(',')}`);
    for (const row of res?.data ?? []) {
      scores.set(row.cve, { epss: Number(row.epss), percentile: Number(row.percentile) });
    }
  }
  return scores;
}

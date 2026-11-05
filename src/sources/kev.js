// CISA Known Exploited Vulnerabilities: CVEs with confirmed in-the-wild exploitation.
// The cisa.gov feed is primary; CISA's own GitHub mirror is the fallback.

import { fetchJson } from '../http.js';

const PRIMARY = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
// HEAD follows the repo's default branch (develop today), whatever it is renamed to.
const MIRROR = 'https://raw.githubusercontent.com/cisagov/kev-data/HEAD/known_exploited_vulnerabilities.json';
// Every entry needs these (CISA's schema requires them). A renamed field would
// match nothing and close the exploited issues as fixed, so it fails the feed.
const FIELDS = ['cveID', 'vendorProject', 'product', 'dateAdded'];

async function fetchFeed(url) {
  const feed = await fetchJson(url);
  if (!Array.isArray(feed?.vulnerabilities)) throw new Error('no vulnerabilities array in the response');
  for (const entry of feed.vulnerabilities) {
    const missing = FIELDS.find((field) => typeof entry?.[field] !== 'string');
    if (missing) throw new Error(`an entry has no ${missing}: ${JSON.stringify(entry).slice(0, 100)}`);
  }
  return feed;
}

export async function loadKev() {
  let feed;
  let source = 'cisa.gov';
  try {
    feed = await fetchFeed(PRIMARY);
  } catch (primaryError) {
    try {
      feed = await fetchFeed(MIRROR);
    } catch (mirrorError) {
      throw new Error(`cisa.gov: ${primaryError.message}; GitHub mirror: ${mirrorError.message}`);
    }
    source = 'github.com/cisagov/kev-data';
  }
  return {
    catalogVersion: feed.catalogVersion,
    count: feed.vulnerabilities.length,
    source,
    byCve: new Map(feed.vulnerabilities.map((entry) => [entry.cveID, entry])),
  };
}

// KEV entries whose vendor/product match a component's `kev` patterns.
export function matchingKevEntries(byCve, { vendor, product }) {
  const vendorRe = new RegExp(vendor, 'i');
  const productRe = product ? new RegExp(product, 'i') : null;
  return [...byCve.values()].filter(
    (entry) => vendorRe.test(entry.vendorProject) && (!productRe || productRe.test(entry.product)),
  );
}

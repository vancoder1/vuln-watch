// endoflife.date API v1: the latest release in one release line ("cycle"). It feeds
// the "latest release in the line" fix hint and the status issue's ⬆️. vuln-watch
// does not warn about end of life: the platform or distribution that ships the
// software does.

import { fetchJson } from '../http.js';

export async function latestInLine(product, cycle) {
  const r = await fetchJson(
    `https://endoflife.date/api/v1/products/${encodeURIComponent(product)}/releases/${encodeURIComponent(cycle)}`,
  );
  if (!r?.result) throw new Error('unexpected endoflife.date response: no result');
  return { cycle, latest: r.result.latest?.name ?? null, latestDate: r.result.latest?.date ?? null };
}

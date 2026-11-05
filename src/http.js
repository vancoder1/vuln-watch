// One fetch wrapper for every source: timeout, retry with backoff, JSON in and out.

const USER_AGENT = 'vuln-watch/1.0 (+https://github.com/vancoder1/vuln-watch)';

export class HttpError extends Error {
  constructor(url, status, body) {
    // The start of the body usually says why ("Validation Failed", "Access Denied"),
    // and this message is what the status issue shows.
    const why = body.replace(/\s+/g, ' ').trim().slice(0, 160);
    super(`HTTP ${status} from ${url}${why ? `: ${why}` : ''}`);
    this.status = status;
    this.body = body;
  }
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const defaultRetryOn = (status) => status === 429 || status >= 500;
const defaultBackoff = (attempt) => 2 ** attempt * 1000;

export async function fetchJson(url, {
  method = 'GET',
  headers = {},
  body,
  retries = 3,
  timeoutMs = 60_000,
  retryOn = defaultRetryOn,
  backoff = defaultBackoff,
} = {}) {
  let lastError;
  for (let attempt = 0; attempt <= retries; attempt++) {
    if (attempt > 0) await sleep(backoff(attempt));
    let res;
    try {
      res = await fetch(url, {
        method,
        headers: {
          'user-agent': USER_AGENT,
          accept: 'application/json',
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          ...headers,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      // Network failure or timeout: always worth another try.
      lastError = err;
      continue;
    }
    if (res.ok) return res.status === 204 ? null : res.json();
    lastError = new HttpError(url, res.status, (await res.text()).slice(0, 500));
    if (!retryOn(res.status)) throw lastError;
  }
  throw lastError;
}

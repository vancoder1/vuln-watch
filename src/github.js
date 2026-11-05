// The handful of GitHub REST calls vuln-watch needs, using the workflow's GITHUB_TOKEN.

import { fetchJson, HttpError } from './http.js';

export function createGitHub({ token, repo, apiBase = 'https://api.github.com' }) {
  const headers = {
    authorization: `Bearer ${token}`,
    accept: 'application/vnd.github+json',
    // Of 2026-03-10's breaking changes only one touches these calls: the singular
    // `assignee` field is gone. vuln-watch uses only `assignees`.
    'x-github-api-version': '2026-03-10',
  };
  // A POST that timed out may still have reached GitHub, and sending it again
  // could open a second issue for one finding. So a POST is never retried: the
  // next daily run is the retry, and it sees whatever did go through.
  const call = (method, path, body) =>
    fetchJson(`${apiBase}/repos/${repo}${path}`, { method, headers, body, retries: method === 'POST' ? 0 : 2 });

  async function paginate(path) {
    const all = [];
    for (let page = 1; ; page++) {
      const batch = await call('GET', `${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
      all.push(...batch);
      if (batch.length < 100) return all;
    }
  }

  return {
    // Every issue, open and closed. The marker in the body says which finding an
    // issue tracks, so removing a label can never cause a duplicate.
    async listIssues() {
      const issues = await paginate('/issues?state=all');
      return issues.filter((i) => !i.pull_request);
    },

    async ensureLabels(wanted) {
      // Label names are case-insensitive on GitHub: "Severity:High" already is "severity:high".
      const existing = new Set((await paginate('/labels')).map((l) => l.name.toLowerCase()));
      for (const { name, color, description } of wanted) {
        if (!existing.has(name.toLowerCase())) await call('POST', '/labels', { name, color, description });
      }
    },

    async createIssue({ title, body, labels, assignees }) {
      try {
        return await call('POST', '/issues', { title, body, labels, assignees });
      } catch (err) {
        // 422 when an assignee has no access to the repo: open it unassigned rather than not at all.
        if (err instanceof HttpError && err.status === 422 && assignees?.length) {
          return call('POST', '/issues', { title, body, labels });
        }
        throw err;
      }
    },

    updateIssue: (number, fields) => call('PATCH', `/issues/${number}`, fields),
    comment: (number, text) => call('POST', `/issues/${number}/comments`, { body: text }),
    // Adds without removing anyone already assigned.
    addAssignees: (number, assignees) => call('POST', `/issues/${number}/assignees`, { assignees }),
  };
}

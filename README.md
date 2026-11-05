# vuln-watch

**A GitHub Action that checks the server software and copied-in libraries you run against public vulnerability data, and keeps one GitHub issue per finding.**

[![Tests](https://github.com/vancoder1/vuln-watch/actions/workflows/tests.yml/badge.svg)](https://github.com/vancoder1/vuln-watch/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](package.json)

Dependabot and Renovate watch the packages in your manifests. They cannot see the PHP on your
server, the MySQL behind it, or the copy of jQuery someone committed years ago. vuln-watch checks
those once a day against [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
[NVD](https://nvd.nist.gov/) and [OSV](https://osv.dev), opens an issue for each problem, and
closes it again once you have upgraded.

- **One job.** Known vulnerabilities in the software you list, and nothing another tool already
  reports. See [Out of scope, on purpose](#out-of-scope-on-purpose).
- **No server, no database.** Your repository's issues are the only state.
- **No dependencies.** Node built-ins only, so a security tool brings no supply chain of its own.

## Quick start

**1. Describe what you run** in `inventory.json` at the root of a repository (a private one is fine):

```json
{
  "settings": { "notify": ["your-github-login"] },
  "systems": [
    {
      "id": "web",
      "name": "My app",
      "components": [
        {
          "id": "php",
          "name": "PHP",
          "version": "8.2.20",
          "checkedOn": "2026-11-01",
          "cpe": "cpe:2.3:a:php:php",
          "releaseLine": { "product": "php", "cycle": "8.2" },
          "kev": { "vendor": "^PHP( Group)?$", "product": "^PHP$" }
        },
        {
          "id": "jquery",
          "name": "jQuery (assets/js/jquery.min.js)",
          "version": "1.11.3",
          "package": { "ecosystem": "npm", "name": "jquery" }
        }
      ]
    }
  ]
}
```

A fuller example is in [`examples/inventory.json`](examples/inventory.json), and every field is
described under [The inventory](#the-inventory).

**2. Add the workflow** as `.github/workflows/watch.yml` (also in [`examples/watch.yml`](examples/watch.yml)):

```yaml
name: vuln-watch

on:
  schedule:
    - cron: '23 13 * * *' # daily; off the hour, because GitHub delays top-of-the-hour runs the most
  workflow_dispatch:
    inputs:
      dry-run:
        description: Check only, write nothing to issues
        type: boolean
        default: false

permissions:
  contents: read
  issues: write

concurrency:
  group: vuln-watch
  cancel-in-progress: false

jobs:
  watch:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: vancoder1/vuln-watch@v1
        with:
          dry-run: ${{ inputs.dry-run || false }}
          nvd-api-key: ${{ secrets.NVD_API_KEY }} # optional
```

**3. Try it:** Actions → vuln-watch → Run workflow, with "dry run" ticked. The job summary shows
the status table and every issue it would open. Untick it to run for real.

`@v1` follows the latest 1.x release. To pin an exact commit instead, use the full SHA of a release
and let Dependabot's `github-actions` updates move it.

## How it works

```mermaid
flowchart LR
  inv[inventory.json] --> run((vuln-watch))
  kev[CISA KEV] --> run
  nvd[NVD] --> run
  osv[OSV] --> run
  eol[endoflife.date] -. fix hint .-> run
  run --> cmp{Compare with<br/>its own issues}
  cmp -- new --> open[Open an issue]
  cmp -- changed --> edit[Edit it and comment]
  cmp -- gone --> close[Close it]
  run --> status[Status issue]
```

| Source | What it answers | Key needed |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Is this CVE being exploited in the wild? CISA's GitHub mirror is the fallback | no |
| [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | Which CVEs affect this *exact* version? One `cpeName` + `isVulnerable` query per component | optional |
| [OSV.dev](https://osv.dev) | Which advisories affect this package at this version? | no |
| [endoflife.date](https://endoflife.date) | What is the latest release in this release line? Only used for the fix hint and the status table's ⬆️ | no |
| [FIRST EPSS](https://www.first.org/epss/) | How likely is exploitation in the next 30 days? Shown in issues, never decides anything | no |

For each component in the inventory:

1. **Exploited (critical, one issue per CVE).** A CVE that affects your version and is on CISA's KEV
   list. A KEV entry that matches a component by vendor and product name but cannot be confirmed
   (the component has no exact version, or NVD has not published affected-version data yet) opens a
   "check whether it applies" issue, but only if CISA added it in the last `kevLookbackDays`. That
   issue stays open until NVD clears your version or you close it.
2. **Known CVEs (one issue per component).** Every other CVE NVD lists for the exact version. The
   severity comes from the highest CVSS score, and the latest release in the same line is the fix hint.
3. **Package advisories (one issue per component).** OSV advisories for a copied-in library.

<details>
<summary><b>Example issue</b>, from a dry run of <code>examples/inventory.json</code></summary>

> ### 🔥 [Example app] jQuery (assets/js/jquery.min.js) 1.11.3: affected by actively exploited CVE-2020-11023
>
> **Critical** · Example app (A PHP application on a Linux server) · jQuery (assets/js/jquery.min.js) 1.11.3
>
> CISA lists **CVE-2020-11023** (JQuery Cross-Site Scripting (XSS) Vulnerability) as exploited in the wild, added to the KEV catalog on 2025-01-23.
> OSV lists jquery@1.11.3 as affected ([GHSA-jpcq-cgw6-v4j6](https://osv.dev/vulnerability/GHSA-jpcq-cgw6-v4j6)).
>
> > JQuery contains a persistent cross-site scripting (XSS) vulnerability. When passing maliciously formed, untrusted input enclosed in HTML tags, JQuery's DOM manipulators can execute untrusted code in the context of the user's browser.
>
> | Source | Detail |
> |---|---|
> | CISA KEV | Added 2025-01-23 · US federal deadline 2025-02-13 |
> | NVD | [CVE-2020-11023](https://nvd.nist.gov/vuln/detail/CVE-2020-11023) |
> | EPSS | 84.9% chance of exploitation in the next 30 days |
>
> #### What to do
> 1. **CISA's required action:** Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.
> 2. **How:** Copied into the repository, so Dependabot cannot see it. jQuery 1.x to 3.x is a breaking upgrade: load jQuery Migrate alongside it and test the pages that use it.
> 3. **Then** update `version` and `checkedOn` for this component in `inventory.json`. The next run closes this issue if the new version is clean.
>
> ---
> <sub>vuln-watch edits this issue when the facts change and closes it when the problem is gone. Close it as "not planned" to mute it. It then reopens only if it gets worse.</sub>

</details>

### The issue lifecycle

Each issue body starts with a hidden marker holding the finding's key and a fingerprint of
everything the title and labels show (which CVEs, the severity, your version, confirmed or not).
The marker, not a label, identifies the issue, so **don't edit the hidden first line**. Labels can
be changed freely.

- A new finding opens an issue, assigned to everyone in `settings.notify`.
- When the facts change, the issue is edited and gets a comment saying what changed: "New: CVE-…",
  "Severity is now critical (was high)", "Still affected at 8.3.31 (the inventory said 8.3.30)". A
  change no reader would notice, such as a rescore inside the same severity band, edits it without
  a comment.
- When the finding is gone (you updated the version), the issue gets a comment and closes itself.
  If the problem comes back, it reopens with "Detected again".
- **Closing an issue yourself mutes it.** It reopens only if it gets worse: a new CVE or advisory, a
  higher severity, or an exploited CVE now confirmed for your version.
- A source that could not answer never closes anything, and without the KEV feed no finding issue
  is touched at all. A source that answers in a format vuln-watch does not recognise counts as
  failed too, so a changed API turns the run red instead of closing issues. Every run starts from
  scratch, so a missed day is caught up the next day.

The **`vuln-watch status`** issue shows the last run, any sources that failed, and the whole
inventory; pin it so it stays at the top. Its body is rewritten every run (edits notify nobody).
Once a week it gets a short comment, so silence never means vuln-watch stopped. A run with a failed
source also fails the workflow.

## The inventory

The inventory is the whole configuration: vuln-watch checks only what is listed.

**`settings`** (all optional)

| Field | Default | Meaning |
|---|---|---|
| `notify` | `[]` | GitHub logins assigned to every issue. They need access to the repository, or the issue opens unassigned. Someone added later is assigned to everything still open on the next run |
| `kevLookbackDays` | `30` | How recent an unconfirmed, name-matched KEV entry must be to open a new issue |
| `staleAfterDays` | `90` | The status issue asks you to re-check a version confirmed longer ago than this |
| `heartbeatWeekday` | `1` | Day of the weekly status comment, 0 (Sunday) to 6 (Saturday), UTC |

**`systems[]`** group components: `id`, `name`, and optionally `description` (shown in each issue)
and `repo` (for your own reference). **`components[]`**:

| Field | Meaning |
|---|---|
| `id`, `name` | Stable id (used in issue keys, so don't rename it casually) and display name |
| `version` | Exact version running in production. Required for CVE and package checks |
| `checkedOn` | Date you confirmed `version` (YYYY-MM-DD). The status issue nags after `staleAfterDays` |
| `cpe` | `cpe:2.3:a:<vendor>:<product>` for NVD, e.g. `cpe:2.3:a:php:php` ([search](https://nvd.nist.gov/products/cpe/search)) |
| `package` | `{ "ecosystem": "npm" \| "Packagist" \| "PyPI" \| …, "name": "…" }` for OSV |
| `releaseLine` | `{ "product": "<endoflife.date slug>", "cycle": "8.3" }`: where to look up the latest release in your line. Adds the fix hint and the ⬆️; checks nothing on its own |
| `kev` | `{ "vendor": "<regex>", "product": "<regex>" }` matched against KEV's vendorProject and product. Anchor with `^…$`: an unanchored `^PHP` also matches PHPMailer |
| `ignore` | `[{ "id": "CVE-…", "reason": "…" }]` for a CVE or advisory that does not apply. Always give the reason |
| `note`, `check`, `fix` | Shown in every issue: context, how to check the version, how to update |

A misspelt field (`"verison"`) fails the run instead of being ignored, so a typo never means
"checked less".

**When you patch something,** change `version` and `checkedOn` and push. The next run closes the
issues the update fixed and comments on what remains.

**Don't track OS packages by version** (OpenSSH, OpenSSL, the kernel). Linux distributions ship
fixes under the old version number, so version matching raises false alarms. List them with `kev`
only, so they watch CISA's exploited list by name, and keep the OS's security updates automatic.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `inventory` | `inventory.json` | Path to the inventory, relative to the repository root. Check the repository out first |
| `github-token` | `${{ github.token }}` | Reads and writes this repository's issues. The job needs `issues: write` |
| `nvd-api-key` | none | Optional. Without one NVD allows 5 requests per 30 seconds, and vuln-watch spaces its calls 6.5 seconds apart. [Request a free key](https://nvd.nist.gov/developers/request-an-api-key) if your inventory grows, and pass it from a secret |
| `dry-run` | `false` | Check and plan, but write nothing. It still reads the existing issues, so the plan in the job summary is exactly what a real run would do |

Make sure GitHub reaches the people in `notify`: Settings → Notifications → "Participating,
@mentions and custom" → Email, and the GitHub mobile app for push. GitHub emails a failed
**scheduled** run only to the person who last edited the workflow's `cron` line.

## Running it locally

```sh
npm test          # offline: every rule, every client against a stubbed fetch, whole runs against an in-memory GitHub
npm run example   # dry run of examples/inventory.json against the live feeds; issues go to ./dry-run/
npm run dry-run -- --inventory path/to/inventory.json
```

Node 22 or later. With `GITHUB_TOKEN` and `GITHUB_REPOSITORY=owner/repo` set, a dry run also reads
that repository's issues (read-only), so its plan matches a real run.

## Cost

A run takes about 30 seconds. On a public repository, GitHub Actions minutes are free. On a private
one, GitHub bills each job rounded up to a whole minute, so a daily run uses about 31 minutes a
month: well inside the free plan's included minutes, or about $0.19 a month at $0.006 per Linux
minute once those are used up. All the data sources are free.

## Upkeep

Nothing needs updating on a schedule. What can change:

| What | When | Who |
|---|---|---|
| `version` and `checkedOn` in your inventory | Whenever you upgrade the software | You. The status issue nags after `staleAfterDays` |
| The vuln-watch release you use | When a new one comes out | `@v1` follows 1.x automatically; a pinned SHA moves with Dependabot |
| A data source's API | Rarely, and with notice. NVD 2.0, OSV v1, EPSS v1, endoflife.date v1 and GitHub REST 2026-03-10 are each the current version | A vuln-watch release. Until then, the run fails and the status issue names the source |

## Known limits

- **Versions are typed in by hand.** vuln-watch knows only what the inventory says. A component
  without a `version` gets only the name-matched KEV check. If you can read versions automatically,
  generate `inventory.json` in an earlier step of the same job.
- **CVEs NVD has not analysed yet.** NVD can take weeks to publish which versions a new CVE
  affects, and until then the CVE is missing from "Known CVEs". An exploited one is still caught
  (step 1), and the status table's ⬆️ shows when a newer release is out in the same line.
- **Duplicate issues.** Only one issue per finding is managed. Requests that create issues are never
  retried, so a duplicate needs a copied marker; close the extra one by hand.

## Out of scope, on purpose

vuln-watch does one job, and none that another tool already does. A new check has to be a known
vulnerability in software you run that nothing below already reports.

| Not vuln-watch's job | Who does it |
|---|---|
| Packages in your manifests (npm, Composer, pip, …) | Dependabot or Renovate |
| End of life of a release line | Your platform or distribution. Once a line stops getting fixes, new CVEs against it still reach the CVE check |
| Patching OS packages (OpenSSH, OpenSSL, the kernel) | Your distribution's automatic security updates. vuln-watch only watches CISA's exploited list for them, by name |
| Secrets in commits | A secret scanner, such as gitleaks or GitHub secret scanning |
| Break-ins, leaked passwords, misconfiguration, vendor breaches | Not a vulnerability-feed job |

## Contributing, security and license

- [CONTRIBUTING.md](CONTRIBUTING.md): how to run the tests and the rules a change must keep.
- [SECURITY.md](SECURITY.md): how to report a vulnerability in vuln-watch privately.
- [MIT License](LICENSE).

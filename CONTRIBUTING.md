# Contributing

Thanks for helping. [README.md](README.md) is the reference for what vuln-watch does, the inventory
fields and the issue lifecycle; this file is how to change it safely.

## Before you start

vuln-watch does **one job**: it reports known vulnerabilities in software you run, and only where no
other tool already does. A new check has to pass README → [Out of scope, on purpose](README.md#out-of-scope-on-purpose).
End of life, manifest packages, secrets and break-ins belong to the tools that table names. If you
are unsure, open a feature request first.

## Working on it

```sh
npm test          # offline, about a second
npm run example   # dry run of examples/inventory.json against the live feeds
```

Node 22 or later, and nothing to install: there are no dependencies.

- **A behaviour change gets a whole-run scenario** in `test/run.test.js` (fake sources, an in-memory
  GitHub, run after run), not only a unit test.
- **A change to a fingerprint, the marker or the issue text** needs a dry run against a repository
  with real vuln-watch issues (`GITHUB_TOKEN=… GITHUB_REPOSITORY=owner/repo npm run dry-run -- --inventory …`).
  Check that the plan has no unexpected comment, reopen or close.
- **Workflows** pin actions by commit SHA with the version in a comment, and check downloaded
  binaries against a SHA-256. `actionlint` runs on every workflow change.
- One commit per change, with a message that says why.

## Rules a change can quietly break

- **The issue marker is the only state.** Each issue body starts with `<!-- vuln-watch {json} -->`
  (`markerData` in `src/render.js`). Changing what goes into a fingerprint (`src/checks.js`) or the
  marker edits every open issue on the next run, so `changeComment` must return `null` for changes no
  reader would notice. `test/run.test.js` has an older-marker case; keep it passing.
- **Never retry a POST** (`src/github.js`). A create that timed out may have gone through, and a retry
  opens a duplicate that nothing closes. The next scheduled run is the retry.
- **A source that failed closes nothing.** An issue kind goes into `covered` only when every source it
  needs answered (`evaluateComponent`). Without the KEV feed, no finding issue is written at all. An
  answer in a format a client does not recognise is a failure too: each client in `src/sources/`
  checks the fields it relies on, because read as "nothing found" it would close open issues.
- **Closing an issue mutes it.** A closed issue reopens only when `gotWorse` (`src/reconcile.js`).
- **Feed text is written by third parties.** Pass it through `feedText` in `src/render.js`, which
  stops an `@name` in a CVE description from mentioning anyone.
- **No dependencies.** Node built-ins only (`fetch`, `node:test`, `node:crypto`). A security tool
  should not bring its own supply chain, and it is why the action runs from source with no build step.

## Releasing

Update `CHANGELOG.md`, tag `vX.Y.Z`, publish a GitHub release, and move the major tag (`v1`) to the
same commit.

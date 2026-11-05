// Where a run's settings come from. As a GitHub Action, the runner passes each
// input as INPUT_<NAME> (upper-cased, hyphens kept). From the command line, the
// plain environment and flags are used instead, so `npm run dry-run` works too.
// Relative paths resolve against the workspace (the checked-out repository),
// never against vuln-watch's own directory.

import { isAbsolute, resolve } from 'node:path';

function flag(argv, name) {
  const i = argv.indexOf(`--${name}`);
  if (i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--')) return argv[i + 1];
  const inline = argv.find((a) => a.startsWith(`--${name}=`));
  return inline ? inline.slice(name.length + 3) : undefined;
}

export function readOptions({ env = process.env, argv = process.argv.slice(2), cwd = process.cwd() } = {}) {
  const input = (name) => env[`INPUT_${name.toUpperCase()}`]?.trim() || undefined;
  const workspace = env.GITHUB_WORKSPACE || cwd;
  const at = (path) => (isAbsolute(path) ? path : resolve(workspace, path));

  const token = input('github-token') ?? (env.GITHUB_TOKEN || undefined);
  const repo = env.GITHUB_REPOSITORY || undefined;
  const dryRunInput = input('dry-run') ?? env.DRY_RUN ?? '';
  return {
    token,
    repo,
    nvdApiKey: input('nvd-api-key') ?? (env.NVD_API_KEY || undefined),
    inventoryPath: at(flag(argv, 'inventory') ?? input('inventory') ?? 'inventory.json'),
    outDir: at('dry-run'),
    // Without a token and a repository there is nothing to write to.
    dryRun: argv.includes('--dry-run') || /^true$/i.test(dryRunInput.trim()) || !token || !repo,
  };
}

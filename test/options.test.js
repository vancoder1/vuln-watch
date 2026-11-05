// Where a run's settings come from: action inputs, the plain environment, or flags.

import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { readOptions } from '../src/options.js';

const ws = resolve('/work/repo');

test('as an action: the inputs, with paths resolved against the workspace', () => {
  const options = readOptions({
    env: {
      GITHUB_WORKSPACE: ws,
      GITHUB_REPOSITORY: 'o/r',
      INPUT_INVENTORY: 'config/inventory.json',
      'INPUT_GITHUB-TOKEN': 'ghs_x',
      'INPUT_NVD-API-KEY': 'k',
      'INPUT_DRY-RUN': 'false',
    },
    argv: [],
    cwd: resolve('/somewhere/else'),
  });
  assert.deepEqual(options, {
    token: 'ghs_x',
    repo: 'o/r',
    nvdApiKey: 'k',
    inventoryPath: resolve(ws, 'config/inventory.json'),
    outDir: resolve(ws, 'dry-run'),
    dryRun: false,
  });
});

test('as an action: empty inputs fall back to the defaults, and dry-run accepts any case', () => {
  const options = readOptions({
    env: { GITHUB_WORKSPACE: ws, GITHUB_REPOSITORY: 'o/r', 'INPUT_GITHUB-TOKEN': 't', INPUT_INVENTORY: '', 'INPUT_NVD-API-KEY': '', 'INPUT_DRY-RUN': 'TRUE' },
    argv: [],
  });
  assert.equal(options.inventoryPath, resolve(ws, 'inventory.json'));
  assert.equal(options.nvdApiKey, undefined);
  assert.equal(options.dryRun, true);
});

test('from the command line: the environment and flags, relative to the current directory', () => {
  const cwd = resolve('/home/me/vuln-watch');
  const options = readOptions({
    env: { GITHUB_TOKEN: 't', GITHUB_REPOSITORY: 'o/r', NVD_API_KEY: 'k' },
    argv: ['--dry-run', '--inventory', 'examples/inventory.json'],
    cwd,
  });
  assert.equal(options.token, 't');
  assert.equal(options.nvdApiKey, 'k');
  assert.equal(options.inventoryPath, resolve(cwd, 'examples/inventory.json'));
  assert.equal(options.outDir, resolve(cwd, 'dry-run'));
  assert.equal(options.dryRun, true);
  assert.equal(readOptions({ env: {}, argv: ['--inventory=x.json'], cwd }).inventoryPath, resolve(cwd, 'x.json'));
});

test('without a token or a repository it is always a dry run', () => {
  assert.equal(readOptions({ env: { GITHUB_REPOSITORY: 'o/r' }, argv: [] }).dryRun, true);
  assert.equal(readOptions({ env: { GITHUB_TOKEN: 't' }, argv: [] }).dryRun, true);
  assert.equal(readOptions({ env: { GITHUB_TOKEN: 't', GITHUB_REPOSITORY: 'o/r', DRY_RUN: 'false' }, argv: [] }).dryRun, false);
});

// vuln-watch entry point, run by action.yml or from the command line.
//   As a GitHub Action: the inputs in action.yml (see src/options.js).
//   node src/main.js --dry-run [--inventory path]
//     Check and plan, but write nothing to GitHub; the would-be issues go to ./dry-run/.
//     With GITHUB_TOKEN and GITHUB_REPOSITORY set it still reads the existing issues,
//     so the plan is exactly what a real run would do.

import { appendFile, mkdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createGitHub } from './github.js';
import { loadInventory } from './inventory.js';
import { readOptions } from './options.js';
import { run } from './run.js';
import { latestInLine } from './sources/endoflife.js';
import { epssScores } from './sources/epss.js';
import { loadKev } from './sources/kev.js';
import { createNvd } from './sources/nvd.js';
import { osvVulns } from './sources/osv.js';

const env = process.env;
const { token, repo, nvdApiKey, inventoryPath, outDir, dryRun } = readOptions();
const repoUrl = `${env.GITHUB_SERVER_URL ?? 'https://github.com'}/${repo ?? 'OWNER/REPO'}`;

async function writeDryRun({ actions, statusText, rendered }) {
  await rm(outDir, { recursive: true, force: true });
  await mkdir(outDir, { recursive: true });
  await writeFile(join(outDir, 'status.md'), statusText);
  for (const { key, title, body } of rendered) {
    await writeFile(join(outDir, `${key.replace(/[^a-z0-9.-]+/gi, '_')}.md`), `# ${title}\n\n${body}\n`);
  }
  console.log(`\nDry run: ${actions.length} planned action(s); bodies written to ${outDir}`);
}

try {
  const result = await run({
    inventory: await loadInventory(inventoryPath),
    sources: { loadKev, nvd: createNvd({ apiKey: nvdApiKey }), osvVulns, latestInLine, epssScores },
    github: token && repo ? createGitHub({ token, repo }) : null,
    dryRun,
    today: new Date().toISOString().slice(0, 10),
    runUrl: env.GITHUB_RUN_ID ? `${repoUrl}/actions/runs/${env.GITHUB_RUN_ID}` : `${repoUrl}/actions`,
    repoUrl,
  });

  if (dryRun) await writeDryRun(result);
  if (env.GITHUB_STEP_SUMMARY) {
    const planned = result.actions.map((a) => `- ${a.type} \`${a.finding?.key ?? a.marker.key}\``).join('\n') || '- no changes';
    const mode = dryRun ? ' (dry run: nothing written)' : '';
    await appendFile(env.GITHUB_STEP_SUMMARY, `${result.statusText.replace(/^<!--.*?-->\n/s, '')}\n\n### This run${mode}\n${planned}\n`);
  }
  if (result.errors.length) {
    console.error(`\n${result.errors.length} problem(s) this run:\n- ${result.errors.join('\n- ')}`);
    process.exitCode = 1;
  }
} catch (err) {
  console.error(err);
  process.exitCode = 1;
}

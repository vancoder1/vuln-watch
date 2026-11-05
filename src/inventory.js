// Loads and validates inventory.json. A broken inventory fails the run loudly
// instead of silently checking less.

import { readFile } from 'node:fs/promises';
import { cpeName } from './sources/nvd.js';

export const DEFAULT_SETTINGS = {
  notify: [],
  kevLookbackDays: 30,
  staleAfterDays: 90,
  heartbeatWeekday: 1,
};

// Every field vuln-watch reads. A misspelt one ("verison") would otherwise be
// ignored, and the component quietly checked less.
const FIELDS = {
  inventory: ['$comment', 'settings', 'systems'],
  settings: Object.keys(DEFAULT_SETTINGS),
  system: ['id', 'name', 'description', 'repo', 'components'],
  component: ['id', 'name', 'version', 'checkedOn', 'note', 'cpe', 'package', 'releaseLine', 'kev', 'ignore', 'check', 'fix'],
  package: ['ecosystem', 'name'],
  releaseLine: ['product', 'cycle'],
  kev: ['vendor', 'product'],
  ignore: ['id', 'reason'],
};

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const isDays = (n) => Number.isInteger(n) && n >= 0;

const unknownFields = (object, kind, where) =>
  Object.keys(object ?? {})
    .filter((key) => !FIELDS[kind].includes(key))
    .map((key) => `${where}: unknown field \`${key}\` (known: ${FIELDS[kind].join(', ')})`);

function validateSettings(settings = {}) {
  const errors = unknownFields(settings, 'settings', 'settings');
  const { notify, heartbeatWeekday } = settings;
  if (notify !== undefined && !(Array.isArray(notify) && notify.every((u) => typeof u === 'string' && u))) {
    errors.push('settings.notify must be a list of GitHub usernames');
  }
  for (const key of ['kevLookbackDays', 'staleAfterDays']) {
    if (settings[key] !== undefined && !isDays(settings[key])) errors.push(`settings.${key} must be a whole number of days`);
  }
  if (heartbeatWeekday !== undefined && !(Number.isInteger(heartbeatWeekday) && heartbeatWeekday >= 0 && heartbeatWeekday <= 6)) {
    errors.push('settings.heartbeatWeekday must be 0 (Sunday) to 6 (Saturday)');
  }
  return errors;
}

function validateComponent(c, where) {
  const errors = unknownFields(c, 'component', where);
  if (!c.id || !c.name) errors.push(`${where}: every component needs \`id\` and \`name\``);
  // releaseLine only adds the fix hint, so on its own it checks nothing.
  if (!c.cpe && !c.package && !c.kev) errors.push(`${where}: nothing to check (add cpe, package or kev)`);
  if (c.version != null && (typeof c.version !== 'string' || !c.version)) errors.push(`${where}: version must be a string, e.g. "8.3.36"`);
  if (c.cpe) {
    try {
      cpeName(c.cpe, '0');
    } catch (err) {
      errors.push(`${where}: ${err.message}`);
    }
  }
  if (c.package) {
    errors.push(...unknownFields(c.package, 'package', `${where}.package`));
    if (!(c.package.ecosystem && c.package.name)) errors.push(`${where}: package needs ecosystem and name`);
    if (!c.version) errors.push(`${where}: a package component needs a version`);
  }
  if (c.releaseLine) {
    errors.push(...unknownFields(c.releaseLine, 'releaseLine', `${where}.releaseLine`));
    if (!(c.releaseLine.product && c.releaseLine.cycle)) errors.push(`${where}: releaseLine needs product and cycle`);
  }
  if (c.kev) {
    errors.push(...unknownFields(c.kev, 'kev', `${where}.kev`));
    if (!c.kev.vendor) errors.push(`${where}: kev needs a vendor pattern`);
    for (const pattern of [c.kev.vendor, c.kev.product].filter(Boolean)) {
      try {
        new RegExp(pattern, 'i');
      } catch (err) {
        errors.push(`${where}: bad kev pattern: ${err.message}`);
      }
    }
  }
  if (c.checkedOn && !DATE_RE.test(c.checkedOn)) errors.push(`${where}: checkedOn must be YYYY-MM-DD`);
  for (const item of c.ignore ?? []) {
    errors.push(...unknownFields(item, 'ignore', `${where}.ignore`));
    if (!item.id || !item.reason) errors.push(`${where}: every ignore entry needs id and reason`);
  }
  return errors;
}

export function validateInventory(inventory) {
  if (!Array.isArray(inventory?.systems) || inventory.systems.length === 0) {
    return ['`systems` must be a non-empty array'];
  }
  const errors = [...unknownFields(inventory, 'inventory', 'inventory.json'), ...validateSettings(inventory.settings)];
  const systemIds = new Set();
  const componentIds = new Set();
  for (const system of inventory.systems) {
    errors.push(...unknownFields(system, 'system', system.id ?? '?'));
    if (!system.id || !system.name) errors.push('every system needs `id` and `name`');
    if (systemIds.has(system.id)) errors.push(`duplicate system id ${system.id}`);
    systemIds.add(system.id);
    if (!Array.isArray(system.components) || system.components.length === 0) {
      errors.push(`${system.id ?? '?'}: components must be a non-empty array`);
      continue;
    }
    for (const c of system.components) {
      const where = `${system.id}/${c.id ?? '?'}`;
      if (componentIds.has(c.id)) errors.push(`${where}: duplicate component id`);
      componentIds.add(c.id);
      errors.push(...validateComponent(c, where));
    }
  }
  return errors;
}

export async function loadInventory(path) {
  const inventory = JSON.parse(await readFile(path, 'utf8'));
  const errors = validateInventory(inventory);
  if (errors.length) throw new Error(`inventory.json is invalid:\n- ${errors.join('\n- ')}`);
  return { ...inventory, settings: { ...DEFAULT_SETTINGS, ...inventory.settings } };
}

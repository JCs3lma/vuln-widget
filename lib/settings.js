'use strict';

const fs = require('fs');

const DEFAULTS = {
  roots: ['D:\\Projects'],
  ignore: ['laradock', 'backup', 'backups', 'backup *', 'backups-*', '*.worktrees', '*-handoffs', '*-snapshot'],
  tracked: {},
  confirmed: {},
  onlyAction: true,
  alwaysOnTop: false,
  openAtLogin: false,
  notify: true,
  refreshHours: 6,
  opacity: 82,
  bounds: null,
};

const strings = (v) => Array.isArray(v) && v.every((s) => typeof s === 'string');
const within = (min, max) => (v) => Number.isFinite(v) && v >= min && v <= max;
const bool = (v) => typeof v === 'boolean';
const RULES = {
  roots: strings, ignore: strings,
  tracked: (v) => v && typeof v === 'object' && !Array.isArray(v) && Object.values(v).every(bool),
  confirmed: (v) => v && typeof v === 'object' && !Array.isArray(v) && strings(Object.values(v)),
  onlyAction: bool, alwaysOnTop: bool, openAtLogin: bool, notify: bool,
  refreshHours: within(1, 168), opacity: within(30, 100),
  bounds: (v) => v === null || ['x', 'y', 'width', 'height'].every((k) => Number.isFinite(v?.[k])),
};

function clean(input) {
  const out = {};
  for (const [k, ok] of Object.entries(RULES)) if (input && k in input && ok(input[k])) out[k] = input[k];
  return out;
}

function load(file) {
  try {
    return { ...DEFAULTS, ...clean(JSON.parse(fs.readFileSync(file, 'utf8'))) };
  } catch {
    return { ...DEFAULTS };
  }
}

// Until the user decides, follow projects touched in the last six months.
const isTracked = (settings, project) => settings.tracked[project.path] ?? project.lastActive > Date.now() - 183 * 864e5;

const save = (file, settings) => fs.writeFileSync(file, JSON.stringify(settings, null, 2));

module.exports = { DEFAULTS, clean, load, save, isTracked };

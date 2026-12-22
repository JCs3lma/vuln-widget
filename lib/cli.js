'use strict';

const path = require('path');
const { scan } = require('./scanner');
const { Feeds } = require('./feeds');
const { buildReport } = require('./report');
const { DEFAULTS, isTracked } = require('./settings');

(async () => {
  const roots = process.argv.length > 2 ? process.argv.slice(2) : DEFAULTS.roots;
  const { projects, missing } = await scan(roots, DEFAULTS.ignore);
  const feeds = new Feeds(path.join(require('os').tmpdir(), 'vuln-widget-cli-cache.json'), 6 * 36e5);
  await feeds.load();
  const report = await buildReport(projects.filter((p) => isTracked(DEFAULTS, p)), feeds, { today: new Date().toLocaleDateString('sv-SE') });
  await feeds.save();
  console.log(`${report.length} of ${projects.length} projects tracked`);
  for (const p of report) {
    for (const r of p.rows) console.log([p.name, r.label, r.current, r.target, r.status, r.vulns[0]?.id || '-', r.vulns.length].join(' | '));
    p.errors.forEach((e) => console.log(`${p.name} | could not read ${e}`));
  }
  missing.forEach((m) => console.log(`missing folder: ${m}`));
  feeds.errors.forEach((e) => console.log(`feed error: ${e}`));
})();

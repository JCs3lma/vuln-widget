'use strict';

const { PRODUCTS } = require('./products');
const { compare, findCycle, chooseTarget, isEol } = require('./versions');

const LOOK_BACK = 5;
const ORDER = { vulnerable: 0, eol: 1, rebuild: 2, outdated: 3, unknown: 4, ok: 5 };

// 8.3.38 -> 8.3.37, 22.24.0 -> 22.23.0
const releaseBefore = (v) => {
  const parts = v.split('.').map(Number);
  const i = parts.findLastIndex((n) => n > 0);
  if (i < 1) return null;
  parts[i]--;
  return parts.join('.');
};

// True only when every release line a composer range allows is end of life.
function rangeIsEol(range, version, cycles, today) {
  if (/>|\*/.test(range)) return false;
  const majors = new Set([...range.matchAll(/(?:^|[|\s,^~])v?(\d+)/g)].map((m) => m[1]));
  const allowed = cycles.filter((c) => majors.has(c.cycle.split('.')[0]) && compare(c.cycle, version) >= 0);
  return allowed.length > 0 && allowed.every((c) => isEol(c, today));
}

// confirmed: version the user says a floating tag was last rebuilt to.
async function evaluate(finding, feeds, today, confirmed) {
  const { product, exact } = finding;
  const version = exact ? finding.version : confirmed || finding.version;
  const known = exact || Boolean(confirmed);
  const row = {
    product, label: PRODUCTS[product].label, current: finding.current, confirmed: exact ? null : confirmed || null,
    sources: finding.sources, floating: !exact && !finding.constraint, target: null, rebuildTo: null, vulns: [], remaining: 0, status: 'unknown', note: '',
  };
  const cycles = await feeds.cycles(product);
  if (!cycles) return { ...row, note: 'Could not reach the version feed.' };

  const target = chooseTarget(cycles, version, today);
  row.target = target?.latest || null;
  const cycle = findCycle(cycles, version);
  const eol = Boolean(cycle && isEol(cycle, today));
  const eolNote = eol ? `${row.label} ${cycle.cycle} is end of life${typeof cycle.eol === 'string' ? ` since ${cycle.eol}` : ''}.` : '';

  if (row.floating) row.rebuildTo = (cycle || target)?.latest || null;

  if (!known) {
    if (finding.constraint) {
      const dead = rangeIsEol(finding.current, version, cycles, today);
      row.status = dead ? 'eol' : 'unknown';
      row.note = `Only a composer.json range was found, so the installed version is unknown.${dead ? ' Every version it allows is end of life.' : ''}`;
      return row;
    }
    row.status = eol ? 'eol' : 'rebuild';
    const latest = (cycle || target)?.latest;
    // Step back to the most recent release with known CVEs: an image built then is exposed.
    let previous = latest && releaseBefore(latest);
    for (let step = 0; previous && step < LOOK_BACK; step++) {
      row.vulns = (await feeds.vulns(product, previous)) || [];
      if (row.vulns.length) break;
      previous = releaseBefore(previous);
    }
    const newer = row.vulns.length ? await feeds.vulns(product, latest) : [];
    const open = new Set((newer || []).map((v) => v.id));
    row.remaining = row.vulns.filter((v) => open.has(v.id)).length;
    let fixed = '';
    if (row.vulns.length) fixed = ` If it was built with ${previous} or older, the CVEs shown apply; ${row.remaining ? `${row.remaining} of them are not fixed in ${latest} yet` : `${latest} fixes them`}.`;
    row.note = `${eolNote} "${finding.current}" is a floating tag, so the real version is whatever was current at the last image build.${fixed}`.trim();
    return row;
  }

  const [vulns, targetVulns] = await Promise.all([feeds.vulns(product, version), row.target ? feeds.vulns(product, row.target) : []]);
  row.vulns = vulns || [];
  const open = new Set((targetVulns || []).map((v) => v.id));
  row.remaining = row.vulns.filter((v) => open.has(v.id)).length;
  const behind = Boolean(row.target && compare(version, row.target) < 0);

  if (row.vulns.length) row.status = 'vulnerable';
  else if (eol) row.status = 'eol';
  else if (!vulns) row.status = 'unknown';
  else row.status = behind ? 'outdated' : 'ok';

  const notes = [eolNote];
  if (!vulns) notes.push('Could not reach the vulnerability feed.');
  else if (!vulns.length) notes.push('No published CVEs found for this version.');
  if (row.remaining) notes.push(`${row.remaining} of these are not fixed in ${row.target} yet.`);
  row.note = notes.filter(Boolean).join(' ');
  return row;
}

async function buildReport(projects, feeds, { today, confirmed = {} }) {
  const out = await Promise.all(
    projects.map(async (p) => {
      const rows = await Promise.all(
        p.findings.map(async (f) => {
          const key = `${p.path}|${f.product}|${f.current}`;
          return { key, ...(await evaluate(f, feeds, today, confirmed[key])) };
        })
      );
      rows.sort((a, b) => ORDER[a.status] - ORDER[b.status] || a.label.localeCompare(b.label));
      return { path: p.path, name: p.name, rows, errors: p.errors };
    })
  );
  const worst = (p) => Math.min(...p.rows.map((r) => ORDER[r.status]), 9);
  return out.sort((a, b) => worst(a) - worst(b) || a.name.localeCompare(b.name));
}

module.exports = { buildReport, evaluate, releaseBefore };

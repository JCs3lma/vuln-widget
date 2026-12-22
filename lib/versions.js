'use strict';

const { PRODUCTS } = require('./products');

const nums = (v) => String(v).split('.').map((n) => parseInt(n, 10) || 0);

function compare(a, b) {
  const x = nums(a);
  const y = nums(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] || 0) - (y[i] || 0);
    if (d) return Math.sign(d);
  }
  return 0;
}

// '8.3-fpm' -> { version: '8.3', exact: false }, 'alpine' -> { version: null, exact: false }
function parseTag(product, tag) {
  const m = /^v?(\d+(?:\.\d+)*)/.exec(tag || '');
  if (!m) return { version: null, exact: false };
  return { version: m[1], exact: m[1].split('.').length >= PRODUCTS[product].parts };
}

const inCycle = (version, cycle) => version === cycle || version.startsWith(cycle + '.');
const isEol = (c, today) => c.eol === true || (typeof c.eol === 'string' && c.eol <= today);

function findCycle(cycles, version) {
  if (!version) return null;
  return (
    cycles.find((c) => inCycle(version, c.cycle)) ||
    // A major-only tag such as '7' follows the newest 7.x line.
    cycles.filter((c) => inCycle(c.cycle, version)).sort((a, b) => compare(b.cycle, a.cycle))[0] ||
    null
  );
}

// Same release line while it is supported, otherwise the nearest newer line with at least 90 days left.
function chooseTarget(cycles, version, today) {
  const newest = [...cycles].sort((a, b) => compare(b.cycle, a.cycle));
  if (!version) return newest.find((c) => !isEol(c, today)) || null;
  const current = findCycle(cycles, version);
  if (current && !isEol(current, today)) return current;
  const horizon = new Date(Date.parse(today) + 90 * 864e5).toISOString().slice(0, 10);
  const supported = newest
    .filter((c) => compare(c.cycle, version) > 0 && !isEol(c, horizon))
    .reverse();
  const lts = supported.filter((c) => c.lts === true || (typeof c.lts === 'string' && c.lts <= today));
  return lts[0] || supported[0] || current;
}

module.exports = { compare, parseTag, findCycle, chooseTarget, isEol };

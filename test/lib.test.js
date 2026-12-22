'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { parseDockerfile, parseCompose, parseManifest, ignored, scan } = require('../lib/scanner');
const { parseTag, compare, chooseTarget, findCycle } = require('../lib/versions');
const { evaluate, releaseBefore } = require('../lib/report');
const { nvdMatches, nvdAffects } = require('../lib/feeds');
const { clean } = require('../lib/settings');

const today = '2026-12-22';
const cycles = [
  { cycle: '8.6', eol: '2030-12-31', latest: '8.6.1', lts: false },
  { cycle: '8.3', eol: '2027-12-31', latest: '8.3.38', lts: false },
  { cycle: '8.2', eol: '2026-12-31', latest: '8.2.37', lts: false },
  { cycle: '7.4', eol: '2022-11-28', latest: '7.4.33', lts: false },
];
const feeds = (vulns) => ({ cycles: async () => cycles, vulns: async (_, v) => (v in vulns ? vulns[v] : []) });
const finding = (current, version, exact) => ({ product: 'php', current, version, exact, sources: ['Dockerfile'] });

test('reads FROM, COPY --from, ARG defaults and nodesource', () => {
  const r = parseDockerfile('ARG V=8.3\nFROM php:${V}-fpm AS a\nCOPY --from=node:22-trixie-slim /a /b\nCOPY --from=a /x /y\nFROM nginx:1.30.7\nRUN curl https://deb.nodesource.com/setup_20.x\nFROM me/php:1.0.0');
  assert.deepEqual(r.map((f) => [f.product, f.current, f.exact]), [['php', '8.3-fpm', false], ['node', '22-trixie-slim', false], ['nginx', '1.30.7', true], ['node', '20.x', false]]);
});

test('reads compose images and ignores custom ones', () => {
  assert.deepEqual(parseCompose('  image: php-app:v1.0\n  image: php:dev\n  image: "mysql:8.4.8"\n  image: nginx').map((f) => [f.product, f.current]), [['mysql', '8.4.8'], ['nginx', 'latest']]);
});

test('reads lock files', () => {
  assert.equal(parseManifest('composer.lock', '{"packages":[{"name":"laravel/framework","version":"v12.1.2"}]}')[0].version, '12.1.2');
  assert.equal(parseManifest('package-lock.json', '{"packages":{"node_modules/next":{"version":"15.0.1"}}}')[0].product, 'next');
});

test('parses tags and compares numerically', () => {
  assert.deepEqual(parseTag('postgres', '16.2-alpine'), { version: '16.2', exact: true });
  assert.deepEqual(parseTag('nginx', 'alpine'), { version: null, exact: false });
  assert.equal(compare('8.3.9', '8.3.10'), -1);
});

test('target stays on a supported line and leaves a dead or dying one', () => {
  assert.equal(chooseTarget(cycles, '8.3.1', today).latest, '8.3.38');
  assert.equal(chooseTarget(cycles, '7.4.1', today).latest, '8.3.38');
  assert.equal(findCycle(cycles, '8').cycle, '8.6');
});

test('statuses', async () => {
  const v = { id: 'CVE-1' };
  const status = async (f, vulns, confirmed) => (await evaluate(f, feeds(vulns), today, confirmed)).status;
  assert.equal(await status(finding('8.3.10', '8.3.10', true), { '8.3.10': [v] }), 'vulnerable');
  assert.equal(await status(finding('8.3.10', '8.3.10', true), {}), 'outdated');
  assert.equal(await status(finding('8.3.38', '8.3.38', true), {}), 'ok');
  assert.equal(await status(finding('8.3-fpm', '8.3', false), {}), 'rebuild');
  assert.equal(await status(finding('8.3-fpm', '8.3', false), {}, '8.3.38'), 'ok');
  assert.equal(await status(finding('7.4-fpm', '7.4', false), {}), 'eol');
  assert.equal(await status(finding('8.3.38', '8.3.38', true), { '8.3.38': null }), 'unknown', 'a failed feed is never shown as ok');
});

test('a composer range is end of life only when everything it allows is', async () => {
  const range = async (current, version) => (await evaluate({ ...finding(current, version, false), constraint: true }, feeds({}), today)).status;
  assert.equal(await range('^7.2', '7.2'), 'eol');
  assert.equal(await range('^7.3|^8.0', '7.3'), 'unknown');
  assert.equal(await range('>=7.2', '7.2'), 'unknown');
});

test('finds an earlier release for floating tags', () => {
  assert.deepEqual(['8.3.38', '22.24.0', '9.0.0'].map(releaseBefore), ['8.3.37', '22.23.0', null]);
});

test('a floating tag looks back to the last release with CVEs', async () => {
  const row = await evaluate(finding('8.3-fpm', '8.3', false), feeds({ '8.3.36': [{ id: 'CVE-1' }] }), today);
  assert.equal(row.vulns.length, 1);
  assert.match(row.note, /8\.3\.36 or older.*8\.3\.38 fixes them/);
});

test('NVD ranges are checked, not trusted', () => {
  const cve = (m) => ({ configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, ...m }] }] }] });
  const affects = (m) => nvdAffects(nvdMatches(cve(m), ['oracle:mysql_server']), '8.0.42');
  const any = 'cpe:2.3:a:oracle:mysql_server:*:*:*:*:*:*:*:*';
  assert.equal(affects({ criteria: any, versionStartIncluding: '8.0.0', versionEndIncluding: '8.0.49' }), true);
  assert.equal(affects({ criteria: any, versionStartIncluding: '9.7.0', versionEndIncluding: '9.7.1' }), false);
  assert.equal(affects({ criteria: any.replace('mysql_server', 'mysql_cluster'), versionEndIncluding: '8.0.49' }), false);
});

test('ignore patterns and settings validation', () => {
  assert.ok(ignored('secrets', []) && ignored('Backup dotapps', ['backup *']) && !ignored('app', ['backup*']));
  assert.deepEqual(clean({ roots: 'x', refreshHours: 0, opacity: 80, junk: 1 }), { opacity: 80 });
});

test('scan finds projects, skips worktrees and secrets, disambiguates names', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vuln-widget-'));
  const put = (f, t) => { fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true }); fs.writeFileSync(path.join(root, f), t); };
  put('a/api/.git/HEAD', ''); put('a/api/infra/Dockerfile', 'FROM php:8.3-fpm'); put('a/api/composer.json', '{"require":{"php":"^8.2"}}');
  put('b/api/.git/HEAD', ''); put('b/api/Dockerfile', 'FROM nginx:1.30.7');
  put('wt/x/.git', 'gitdir: y'); put('wt/x/Dockerfile', 'FROM php:8.1');
  put('secrets/Dockerfile', 'FROM php:8.1');
  try {
    const { projects, missing } = await scan([root, path.join(root, 'nope')]);
    assert.deepEqual(projects.map((p) => [p.name, p.findings.map((f) => f.current)]), [['a/api', ['8.3-fpm']], ['b/api', ['1.30.7']]]);
    assert.equal(missing.length, 1);
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});

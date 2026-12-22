'use strict';

const fs = require('fs/promises');
const path = require('path');
const { IMAGES } = require('./products');
const { parseTag, compare } = require('./versions');

const ALWAYS_SKIP = new Set(['node_modules', 'vendor', '.git', '.next', '.nuxt', 'storage', 'dist', 'build', 'secrets', 'secret', 'password', 'passwords', 'credentials']);
const MAX_DEPTH = 7;
const isDockerfile = (n) => /^dockerfile(\..+)?$/i.test(n) || /\.dockerfile$/i.test(n);
const isCompose = (n) => /^(docker-)?compose([.-].+)?\.ya?ml$/i.test(n);
const isNodeVersion = (n) => n === '.nvmrc' || n === '.node-version';
const isManifest = (n) =>
  isDockerfile(n) || isCompose(n) || isNodeVersion(n) || ['composer.json', 'composer.lock', 'package-lock.json'].includes(n);

function ignored(name, patterns) {
  const n = name.toLowerCase();
  if (ALWAYS_SKIP.has(n)) return true;
  return patterns.some((p) => {
    const re = p.trim().toLowerCase().replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    return re && new RegExp(`^${re}$`).test(n);
  });
}

// Words the official images use in tags without a version. Anything else, such as php:dev, is a locally built image.
const FLOATING_WORDS = /^(latest|stable|mainline|lts|current|alpine|slim|fpm|cli|apache|zts|perl|bookworm|bullseye|trixie|debian|noble|jammy)(\d[\d.]*)?$/;

function imageFinding(ref) {
  const clean = ref.replace(/^["']|["']$/g, '').split('@')[0];
  const last = clean.split('/').pop();
  const [name, tag = 'latest'] = last.split(':');
  const namespace = clean.split('/').slice(0, -1).join('/');
  if (!IMAGES.has(name) || !['', 'library', 'docker.io', 'docker.io/library', 'public.ecr.aws/docker/library'].includes(namespace)) return null;
  const parsed = parseTag(name, tag);
  if (!parsed.version && !tag.split('-').every((w) => FLOATING_WORDS.test(w))) return null;
  return { product: name, current: tag, ...parsed };
}

function parseDockerfile(text) {
  const args = {};
  const out = [];
  const expand = (s) => s.replace(/\$\{(\w+)(?::-([^}]*))?\}|\$(\w+)/g, (_, a, def, b) => args[a || b] ?? def ?? '');
  for (const line of text.split(/\r?\n/)) {
    let m;
    if ((m = /^\s*ARG\s+(\w+)=(\S+)/i.exec(line))) args[m[1]] = m[2].replace(/^["']|["']$/g, '');
    else if ((m = /^\s*FROM\s+(?:--\S+\s+)*(\S+)/i.exec(line))) out.push(imageFinding(expand(m[1])));
    else if ((m = /^\s*COPY\s+.*--from=(\S+)/i.exec(line))) out.push(imageFinding(expand(m[1])));
    if (!/^\s*#/.test(line) && (m = /nodesource\.com\/setup_(\d+)\.x/.exec(line)))
      out.push({ product: 'node', current: `${m[1]}.x`, version: m[1], exact: false });
  }
  return out.filter(Boolean);
}

function parseCompose(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*image:\s*(\S+)/.exec(line);
    if (m) out.push(imageFinding(m[1].replace(/\$\{\w+:-([^}]*)\}/g, '$1')));
  }
  return out.filter(Boolean);
}

function locked(product, version) {
  const v = String(version || '').replace(/^v/, '');
  return /^\d+\.\d+\.\d+$/.test(v) ? [{ product, current: v, version: v, exact: true }] : [];
}

function parseManifest(name, text) {
  if (isDockerfile(name)) return parseDockerfile(text);
  if (isCompose(name)) return parseCompose(text);
  if (isNodeVersion(name)) {
    const v = text.trim();
    return /^v?\d/.test(v) ? [{ product: 'node', current: v, ...parseTag('node', v) }] : [];
  }
  const json = JSON.parse(text.replace(/^\uFEFF/, ''));
  if (name === 'composer.lock') {
    return locked('laravel', (json.packages || []).find((p) => p.name === 'laravel/framework')?.version);
  }
  if (name === 'package-lock.json') {
    const get = (p) => json.packages?.[`node_modules/${p}`]?.version || json.dependencies?.[p]?.version;
    return [...locked('next', get('next')), ...locked('nuxt', get('nuxt'))];
  }
  if (name === 'composer.json') {
    const m = /(\d+(?:\.\d+)?)/.exec(json.require?.php || '');
    return m ? [{ product: 'php', current: json.require.php, version: m[1], exact: false, constraint: true }] : [];
  }
  return [];
}

async function discover(root, patterns) {
  const projects = new Map();
  async function walk(dir, depth, project) {
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    const git = entries.find((e) => e.name === '.git');
    // A .git file outside any project is a linked worktree: a duplicate of a project already listed.
    if (git?.isFile() && !project) return;
    const files = entries.filter((e) => e.isFile() && isManifest(e.name));
    if (git?.isDirectory() || (!project && files.length)) {
      project = { path: dir, files: [] };
      projects.set(dir, project);
    }
    if (project) project.files.push(...files.map((f) => path.join(dir, f.name)));
    if (depth >= MAX_DEPTH) return;
    await Promise.all(
      entries.filter((e) => e.isDirectory() && !ignored(e.name, patterns)).map((e) => walk(path.join(dir, e.name), depth + 1, project))
    );
  }
  await walk(root, 0, null);
  return [...projects.values()].filter((p) => p.files.length);
}

// Folder name, extended with parent folders only where two projects share it.
function nameProjects(projects) {
  const suffix = (p, n) => p.path.split(/[\\/]/).slice(-n).join('/');
  for (const p of projects) {
    let n = 1;
    while (n < 6 && projects.some((o) => o !== p && suffix(o, n) === suffix(p, n))) n++;
    p.name = suffix(p, n);
  }
}

async function lastActive(project) {
  const times = await Promise.all(
    [path.join(project.path, '.git', 'logs', 'HEAD'), path.join(project.path, '.git', 'index'), ...project.files].map((f) =>
      fs.stat(f).then((s) => s.mtimeMs, () => 0)
    )
  );
  return Math.max(...times);
}

async function readProject(project) {
  const found = new Map();
  const errors = [];
  await Promise.all(
    project.files.map(async (file) => {
      const source = path.relative(project.path, file).replace(/\\/g, '/');
      try {
        for (const f of parseManifest(path.basename(file), await fs.readFile(file, 'utf8'))) {
          const key = `${f.product}|${f.current}`;
          if (!found.has(key)) found.set(key, { ...f, sources: [] });
          const entry = found.get(key);
          if (!entry.sources.includes(source)) entry.sources.push(source);
        }
      } catch (e) {
        errors.push(`${source}: ${e.message}`);
      }
    })
  );
  let findings = [...found.values()];
  // composer.json only gives an allowed range, so use it only when nothing states the real PHP version.
  if (findings.some((f) => f.product === 'php' && !f.constraint)) findings = findings.filter((f) => !f.constraint);
  findings.forEach((f) => f.sources.sort());
  findings.sort((a, b) => a.product.localeCompare(b.product) || compare(a.version || 0, b.version || 0));
  return { path: project.path, name: project.name, findings, errors, lastActive: await lastActive(project) };
}

async function scan(roots, patterns = []) {
  const byPath = new Map();
  const missing = [];
  for (const root of roots) {
    try {
      await fs.access(root);
    } catch {
      missing.push(root);
      continue;
    }
    for (const p of await discover(path.resolve(root), patterns)) byPath.set(p.path, p);
  }
  const projects = [...byPath.values()];
  nameProjects(projects);
  const read = [];
  for (const p of projects) read.push(await readProject(p));
  return { projects: read.filter((p) => p.findings.length || p.errors.length).sort((a, b) => a.name.localeCompare(b.name)), missing };
}

module.exports = { scan, parseDockerfile, parseCompose, parseManifest, ignored };

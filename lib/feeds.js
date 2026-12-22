'use strict';

const fs = require('fs/promises');
const { PRODUCTS } = require('./products');
const { compare } = require('./versions');

const SEVERITY = { critical: 4, high: 3, medium: 2, moderate: 2, low: 1 };
const isHttp = (u) => /^https?:\/\//i.test(u || '');

async function getJson(url, body) {
  const res = await fetch(url, {
    method: body ? 'POST' : 'GET',
    headers: body ? { 'content-type': 'application/json' } : {},
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  if (!res.ok) throw new Error(`${new URL(url).host} answered HTTP ${res.status}`);
  return res.json();
}

function article(urls) {
  const good = urls.filter(isHttp);
  const wanted = [/\/security\/advisories\/GHSA/i, /nodejs\.org\/.*vulnerability/i, /my\.f5\.com/i, /oracle\.com\/security-alerts/i, /nvd\.nist\.gov/i];
  for (const re of wanted) {
    const hit = good.find((u) => re.test(u));
    if (hit) return hit;
  }
  return good[0] || null;
}

const bySeverity = (a, b) => b.rank - a.rank || (b.published || '').localeCompare(a.published || '');

function fromOsv(v) {
  const cve = (v.aliases || []).find((a) => a.startsWith('CVE-'));
  const severity = String(v.database_specific?.severity || 'unknown').toLowerCase();
  return {
    id: cve || v.id,
    summary: (v.summary || v.details || '').replace(/\s+/g, ' ').slice(0, 220),
    severity: severity === 'moderate' ? 'medium' : severity,
    rank: SEVERITY[severity] || 0,
    published: v.published,
    url: article((v.references || []).map((r) => r.url)) || `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
  };
}

function nvdMatches(cve, products) {
  return (cve.configurations || [])
    .flatMap((c) => c.nodes || [])
    .flatMap((n) => n.cpeMatch || [])
    .filter((m) => m.vulnerable && products.includes(m.criteria.split(':').slice(3, 5).join(':')))
    .map(({ matchCriteriaId, vulnerable, ...m }) => m);
}

function nvdAffects(matches, version) {
  return matches.some((m) => {
    const v = m.criteria.split(':')[5];
    if (v !== '*') return v === version;
    if (m.versionStartIncluding && compare(version, m.versionStartIncluding) < 0) return false;
    if (m.versionStartExcluding && compare(version, m.versionStartExcluding) <= 0) return false;
    if (m.versionEndIncluding && compare(version, m.versionEndIncluding) > 0) return false;
    if (m.versionEndExcluding && compare(version, m.versionEndExcluding) >= 0) return false;
    return Boolean(m.versionEndIncluding || m.versionEndExcluding);
  });
}

function fromNvd({ cve }) {
  const metric = cve.metrics?.cvssMetricV40?.[0] || cve.metrics?.cvssMetricV31?.[0] || cve.metrics?.cvssMetricV30?.[0];
  const severity = (metric?.cvssData?.baseSeverity || 'unknown').toLowerCase();
  return {
    id: cve.id,
    summary: (cve.descriptions?.find((d) => d.lang === 'en')?.value || '').replace(/\s+/g, ' ').slice(0, 220),
    severity,
    rank: SEVERITY[severity] || 0,
    published: cve.published,
    url: article((cve.references || []).map((r) => r.url)) || `https://nvd.nist.gov/vuln/detail/${cve.id}`,
  };
}

class Feeds {
  constructor(cacheFile, maxAgeMs) {
    this.cacheFile = cacheFile;
    this.maxAgeMs = maxAgeMs;
    this.cache = null;
    this.errors = new Set();
    this.pending = new Map();
  }

  async load() {
    if (this.cache) return;
    try {
      this.cache = JSON.parse(await fs.readFile(this.cacheFile, 'utf8'));
    } catch {
      this.cache = {};
    }
  }

  async save() {
    const old = Date.now() - 30 * 864e5;
    for (const [k, v] of Object.entries(this.cache)) if (v.at < old) delete this.cache[k];
    await fs.writeFile(this.cacheFile, JSON.stringify(this.cache));
  }

  // Falls back to the last good answer when offline; null means nothing is known.
  cached(key, fetcher) {
    if (this.pending.has(key)) return this.pending.get(key);
    const job = (async () => {
      const hit = this.cache[key];
      if (hit && Date.now() - hit.at < this.maxAgeMs) return hit.data;
      try {
        const data = await fetcher();
        this.cache[key] = { at: Date.now(), data };
        return data;
      } catch (e) {
        this.errors.add(e.name === 'TimeoutError' ? 'A vulnerability feed timed out' : e.message);
        return hit ? hit.data : null;
      }
    })();
    this.pending.set(key, job);
    return job;
  }

  cycles(product) {
    const id = PRODUCTS[product].eol;
    return this.cached(`eol:${id}`, async () =>
      (await getJson(`https://endoflife.date/api/${id}.json`)).map(({ cycle, eol, lts, latest }) => ({ cycle: String(cycle), eol, lts, latest }))
    );
  }

  vulns(product, version) {
    const p = PRODUCTS[product];
    return this.cached(`vuln:${product}:${version}`, () => (p.osv ? this.osv(p.osv, version) : this.nvd(p.nvd, version)));
  }

  async osv([ecosystem, name], version) {
    const all = [];
    let page_token;
    do {
      const r = await getJson('https://api.osv.dev/v1/query', { version, package: { ecosystem, name }, ...(page_token && { page_token }) });
      all.push(...(r.vulns || []));
      page_token = r.next_page_token;
    } while (page_token);
    const unique = new Map(all.filter((v) => !v.withdrawn).map((v) => [fromOsv(v).id, fromOsv(v)]));
    return [...unique.values()].sort(bySeverity);
  }

  // NVD's version filter drops valid matches, so fetch each product's full list once and check versions here.
  async nvd(products, version) {
    const lists = await Promise.all(
      products.map((p) =>
        this.cached(`nvd:${p}`, async () => {
          const list = [];
          let total;
          do {
            const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString=cpe:2.3:a:${p}&resultsPerPage=2000&startIndex=${list.length}`;
            const r = await getJson(url);
            if (!r.vulnerabilities.length) break;
            list.push(...r.vulnerabilities);
            total = r.totalResults;
          } while (list.length < total);
          return list
            .filter((v) => v.cve.vulnStatus !== 'Rejected')
            .map((v) => ({ info: fromNvd(v), matches: nvdMatches(v.cve, products) }))
            .filter((v) => v.matches.length);
        })
      )
    );
    if (lists.includes(null)) throw new Error('NVD could not be reached');
    const found = new Map(lists.flat().filter((v) => nvdAffects(v.matches, version)).map((v) => [v.info.id, v.info]));
    return [...found.values()].sort(bySeverity);
  }
}

module.exports = { Feeds, nvdMatches, nvdAffects, article };

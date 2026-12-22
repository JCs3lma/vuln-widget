'use strict';

// eol: endoflife.date id. osv: [ecosystem, package] on osv.dev. nvd: CPE vendor:product pairs, for products OSV does not cover.
const PRODUCTS = {
  php: { label: 'PHP', eol: 'php', osv: ['Bitnami', 'php'], parts: 3 },
  node: { label: 'Node.js', eol: 'nodejs', osv: ['Bitnami', 'node'], parts: 3 },
  nginx: { label: 'nginx', eol: 'nginx', osv: ['Bitnami', 'nginx'], parts: 3 },
  redis: { label: 'Redis', eol: 'redis', osv: ['Bitnami', 'redis'], parts: 3 },
  mariadb: { label: 'MariaDB', eol: 'mariadb', osv: ['Bitnami', 'mariadb'], parts: 3 },
  postgres: { label: 'PostgreSQL', eol: 'postgresql', osv: ['Bitnami', 'postgresql'], parts: 2 },
  python: { label: 'Python', eol: 'python', osv: ['Bitnami', 'python'], parts: 3 },
  mysql: { label: 'MySQL', eol: 'mysql', nvd: ['oracle:mysql', 'oracle:mysql_server'], parts: 3 },
  laravel: { label: 'Laravel', eol: 'laravel', osv: ['Packagist', 'laravel/framework'], parts: 3 },
  next: { label: 'Next.js', eol: 'nextjs', osv: ['npm', 'next'], parts: 3 },
  nuxt: { label: 'Nuxt', eol: 'nuxt', osv: ['npm', 'nuxt'], parts: 3 },
};

const IMAGES = new Set(['php', 'node', 'nginx', 'redis', 'mariadb', 'postgres', 'python', 'mysql']);

module.exports = { PRODUCTS, IMAGES };

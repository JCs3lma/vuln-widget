'use strict';

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids.filter((k) => k != null));
  return e;
};
let state;
const open = new Set();

const ACTION = new Set(['vulnerable', 'eol', 'rebuild', 'outdated']);
const TEXT = { eol: 'End of life', rebuild: 'Rebuild image to update', outdated: 'Update available', unknown: 'Version unknown', ok: 'No known CVEs' };
const link = (v, className) =>
  el('a', { textContent: v.id, className, title: v.url, href: v.url, onclick: (e) => { e.preventDefault(); e.stopPropagation(); widget.open(v.url); } });

function issue(row) {
  const td = el('td', { className: row.status });
  if (!row.vulns.length) return el('td', { className: row.status, textContent: TEXT[row.status] || 'Vulnerable', title: row.note });
  if (row.status !== 'vulnerable') td.append(`${row.status === 'eol' ? 'End of life' : 'Rebuild'}, `);
  td.append(link(row.vulns[0]));
  if (row.vulns.length > 1) td.append(el('span', { className: 'more', textContent: ` +${row.vulns.length - 1}` }));
  return td;
}

function detail(row) {
  const td = el('td', { colSpan: 5 });
  if (row.note) td.append(el('p', { textContent: row.note }));
  td.append(el('p', { textContent: `Found in ${row.sources.join(', ')}` }));
  if (row.rebuildTo && row.confirmed !== row.rebuildTo) {
    td.append(el('button', {
      className: 'text', textContent: `I rebuilt this with ${row.rebuildTo}`,
      onclick: () => widget.settings({ confirmed: { ...state.settings.confirmed, [row.key]: row.rebuildTo } }),
    }));
  }
  td.append(el('ul', {}, ...row.vulns.slice(0, 15).map((v) =>
    el('li', {}, el('span', { className: `sev ${v.severity}`, textContent: v.severity }), link(v), el('span', { textContent: v.summary })))));
  if (row.vulns.length > 15) td.append(el('p', { textContent: `${row.vulns.length - 15} more not shown.` }));
  return el('tr', { className: 'detail' }, td);
}

let undoTimer;
const track = (path, tracked) => widget.settings({ tracked: { ...state.settings.tracked, [path]: tracked } });

function showUndo(project) {
  clearTimeout(undoTimer);
  const hide = () => { $('undo').hidden = true; $('status').hidden = false; };
  $('undo-text').textContent = `Removed ${project.name}. You can add it back in settings.`;
  $('undo-button').onclick = () => { hide(); track(project.path, true); };
  $('undo').hidden = false;
  $('status').hidden = true;
  undoTimer = setTimeout(hide, 10000);
}

function removeButton(project) {
  const button = el('button', {
    className: 'remove', title: 'Remove from list', ariaLabel: `Remove ${project.name} from list`,
    onclick: async (e) => { e.stopPropagation(); await track(project.path, false); showUndo(project); },
  });
  button.append($('hide').firstElementChild.cloneNode(true));
  return button;
}

function renderList() {
  const body = $('rows');
  body.replaceChildren();
  const count = {};
  for (const project of state.report) {
    project.rows.forEach((r) => (count[r.status] = (count[r.status] || 0) + 1));
    const rows = project.rows.filter((r) => !state.settings.onlyAction || ACTION.has(r.status));
    rows.forEach((row, i) => {
      const toggle = () => { open.has(row.key) ? open.delete(row.key) : open.add(row.key); renderList(); };
      const current = row.confirmed ? `${row.current} (${row.confirmed})` : row.current;
      body.append(el('tr', {
        className: `row${i ? '' : ' first'}${open.has(row.key) ? ' open' : ''}`, tabIndex: 0, onclick: toggle,
        onkeydown: (e) => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); toggle(); } },
      },
        el('td', { className: 'name', title: project.path }, i ? null : project.name, i ? null : removeButton(project)),
        el('td', { textContent: row.label }),
        el('td', { className: 'ver', textContent: current, title: current }),
        el('td', { className: 'ver target', textContent: row.target || '–' }),
        issue(row)));
      if (open.has(row.key)) body.append(detail(row));
    });
  }
  const parts = [[count.vulnerable, 'vulnerable'], [count.eol, 'end of life'], [count.rebuild, 'to rebuild'], [count.outdated, 'outdated']];
  $('summary').textContent = parts.filter(([n]) => n).map(([n, t]) => `${n} ${t}`).join(', ');
  $('empty').hidden = body.children.length > 0;
  $('empty').textContent = state.busy ? 'Checking your projects…'
    : !state.report.length ? 'No projects tracked. Choose some in settings.'
    : 'Nothing needs action.';
}

function renderProjects() {
  const q = $('project-filter').value.toLowerCase();
  $('project-count').textContent = `${state.projects.filter((p) => p.tracked).length} of ${state.projects.length} tracked`;
  $('projects').replaceChildren(...state.projects.filter((p) => p.path.toLowerCase().includes(q)).sort((a, b) => b.tracked - a.tracked).map((p) =>
    el('li', {}, el('label', { title: p.path },
      el('input', { type: 'checkbox', checked: p.tracked, onchange: (e) => track(p.path, e.target.checked) }),
      el('span', { textContent: p.name }), el('span', { className: 'path', textContent: p.path })))));
}

function renderSettings() {
  const s = state.settings;
  $('roots').replaceChildren(...s.roots.map((r) =>
    el('li', {}, r, el('button', { textContent: 'Remove', onclick: () => widget.settings({ roots: s.roots.filter((x) => x !== r) }) }))));
  renderProjects();
  for (const input of document.querySelectorAll('[data-key]')) {
    if (input === document.activeElement && input.type !== 'checkbox') continue;
    if (input.type === 'checkbox') input.checked = s[input.dataset.key];
    else input.value = s[input.dataset.key];
  }
  if (document.activeElement !== $('ignore')) $('ignore').value = s.ignore.join('\n');
}

function render(next) {
  state = next;
  document.body.classList.toggle('busy', state.busy);
  document.documentElement.style.setProperty('--bg', `${state.settings.opacity}%`);
  $('pin').classList.toggle('on', state.settings.alwaysOnTop);
  const problems = [...state.missing.map((m) => `Folder not found: ${m}`), ...state.errors, ...state.report.flatMap((p) => p.errors.map((e) => `${p.name}: could not read ${e}`))];
  $('status').className = problems.length ? 'warn' : '';
  $('status').title = problems.join('\n');
  const checked = state.checkedAt ? `Checked ${new Date(state.checkedAt).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}` : '';
  $('status').textContent = state.busy ? 'Checking…' : [checked, problems[0], problems.length > 1 ? `+${problems.length - 1} more` : ''].filter(Boolean).join('  ·  ');
  renderList();
  renderSettings();
}

$('refresh').onclick = () => widget.refresh();
$('hide').onclick = () => widget.hide();
$('pin').onclick = () => widget.settings({ alwaysOnTop: !state.settings.alwaysOnTop });
$('gear').onclick = () => {
  const show = $('settings').hidden;
  $('settings').hidden = !show;
  $('list').hidden = show;
  $('gear').classList.toggle('on', show);
};
$('add-root').onclick = async () => {
  const dir = await widget.pickFolder();
  if (dir && !state.settings.roots.includes(dir)) widget.settings({ roots: [...state.settings.roots, dir] });
};
$('project-filter').oninput = renderProjects;
$('ignore').onchange = (e) => widget.settings({ ignore: e.target.value.split('\n').map((s) => s.trim()).filter(Boolean) });
for (const input of document.querySelectorAll('[data-key]')) {
  input.onchange = () => widget.settings({ [input.dataset.key]: input.type === 'checkbox' ? input.checked : Number(input.value) });
}

widget.onState(render);
widget.state().then(render);

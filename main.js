'use strict';

const { app, BrowserWindow, Menu, Notification, Tray, dialog, ipcMain, screen, shell } = require('electron');
const fs = require('fs');
const path = require('path');
const { scan } = require('./lib/scanner');
const { Feeds } = require('./lib/feeds');
const { buildReport } = require('./lib/report');
const Settings = require('./lib/settings');

const ICON = path.join(__dirname, 'assets', 'icon.ico');
const DATA = path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });
app.setPath('userData', path.join(DATA, 'electron'));
app.setAppUserModelId('local.vuln-widget');
const file = (name) => path.join(DATA, name);

let settings = Settings.load(file('settings.json'));
let state = { report: [], projects: [], missing: [], errors: [], checkedAt: null, busy: false };
let win;
let tray;
let timer;
let rerun = false;
let quitting = false;

try {
  state = { ...state, ...JSON.parse(fs.readFileSync(file('last-report.json'), 'utf8')), busy: false };
} catch {}

const view = () => ({
  ...state,
  settings,
  projects: state.projects.map((p) => ({ ...p, tracked: Settings.isTracked(settings, p) })),
});
const push = () => win && !win.isDestroyed() && win.webContents.send('state', view());

function notifyNew(before, after) {
  if (!settings.notify || !before.length) return;
  const known = new Set(before.flatMap((p) => p.rows.flatMap((r) => r.vulns.map((v) => `${r.key}|${v.id}`))));
  const seen = new Set(before.flatMap((p) => p.rows.map((r) => r.key)));
  const fresh = after.flatMap((p) =>
    p.rows.filter((r) => seen.has(r.key) && r.vulns.some((v) => !known.has(`${r.key}|${v.id}`))).map((r) => `${p.name}: ${r.label} ${r.current} → ${r.target}`)
  );
  if (!fresh.length) return;
  const more = fresh.length > 3 ? `\n+${fresh.length - 3} more` : '';
  const n = new Notification({ title: 'New vulnerabilities', body: fresh.slice(0, 3).join('\n') + more, icon: path.join(__dirname, 'assets', 'icon.png') });
  n.on('click', showWindow);
  n.show();
}

async function refresh(force = false) {
  if (state.busy) {
    rerun = true;
    return;
  }
  state.busy = true;
  push();
  try {
    const { projects, missing } = await scan(settings.roots, settings.ignore);
    const feeds = new Feeds(file('feed-cache.json'), force ? 0 : settings.refreshHours * 36e5 * 0.9);
    await feeds.load();
    const report = await buildReport(projects.filter((p) => Settings.isTracked(settings, p)), feeds, {
      today: new Date().toLocaleDateString('sv-SE'),
      confirmed: settings.confirmed,
    });
    await feeds.save();
    notifyNew(state.report, report);
    state = {
      report,
      projects: projects.map(({ path, name, lastActive }) => ({ path, name, lastActive })),
      missing,
      errors: [...feeds.errors],
      checkedAt: Date.now(),
      busy: false,
    };
    const { busy, ...saved } = state;
    fs.writeFileSync(file('last-report.json'), JSON.stringify(saved));
  } catch (e) {
    state = { ...state, busy: false, errors: [e.message] };
  }
  push();
  schedule();
  if (rerun) {
    rerun = false;
    refresh();
  }
}

function schedule() {
  clearTimeout(timer);
  timer = setTimeout(refresh, settings.refreshHours * 36e5);
}

function saveSettings(patch) {
  settings = { ...settings, ...Settings.clean(patch) };
  Settings.save(file('settings.json'), settings);
}

function visibleBounds() {
  const b = settings.bounds;
  const area = screen.getPrimaryDisplay().workArea;
  const fits = b && screen.getAllDisplays().some(({ workArea: a }) => b.x + b.width > a.x + 80 && b.x < a.x + a.width - 80 && b.y >= a.y && b.y < a.y + a.height - 60);
  return fits ? b : { width: 700, height: 360, x: area.x + area.width - 724, y: area.y + 24 };
}

function showWindow() {
  win.show();
  win.focus();
}

function createWindow() {
  win = new BrowserWindow({
    ...visibleBounds(),
    icon: ICON,
    minWidth: 480,
    minHeight: 200,
    frame: false,
    transparent: true,
    hasShadow: false,
    skipTaskbar: true,
    maximizable: false,
    fullscreenable: false,
    minimizable: false,
    show: false,
    alwaysOnTop: settings.alwaysOnTop,
    webPreferences: { preload: path.join(__dirname, 'preload.js'), sandbox: true, contextIsolation: true },
  });
  win.loadFile('ui/index.html');
  win.once('ready-to-show', () => win.showInactive());
  let saveTimer;
  const remember = () => {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => !win.isDestroyed() && saveSettings({ bounds: win.getBounds() }), 500);
  };
  win.on('moved', remember);
  win.on('resized', remember);
  win.on('close', (e) => {
    if (quitting) return;
    e.preventDefault();
    win.hide();
  });
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (e) => e.preventDefault());
}

function createTray() {
  tray = new Tray(ICON);
  tray.setToolTip('Project versions');
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Show', click: showWindow },
      { label: 'Check now', click: () => refresh(true) },
      { type: 'separator' },
      { label: 'Quit', click: () => app.quit() },
    ])
  );
  tray.on('click', () => (win.isVisible() ? win.hide() : showWindow()));
}

function handle(channel, fn) {
  ipcMain.handle(channel, (event, arg) => {
    if (event.sender !== win.webContents) throw new Error('Unknown sender');
    return fn(arg);
  });
}

handle('state', () => view());
handle('refresh', () => void refresh(true));
handle('hide', () => win.hide());
handle('open', (url) => {
  if (typeof url === 'string' && /^https?:\/\//i.test(url)) return shell.openExternal(url);
});
handle('pick-folder', async () => {
  const r = await dialog.showOpenDialog(win, { properties: ['openDirectory'] });
  return r.canceled ? null : r.filePaths[0];
});
handle('settings', (patch) => {
  const before = settings;
  saveSettings(patch);
  if (before.alwaysOnTop !== settings.alwaysOnTop) win.setAlwaysOnTop(settings.alwaysOnTop);
  if (before.openAtLogin !== settings.openAtLogin) {
    app.setLoginItemSettings({ openAtLogin: settings.openAtLogin, path: process.execPath, args: [`"${__dirname}"`] });
  }
  // Drop removed projects at once instead of waiting for the next scan.
  const untracked = new Set(state.projects.filter((p) => !Settings.isTracked(settings, p)).map((p) => p.path));
  state.report = state.report.filter((p) => !untracked.has(p.path));
  push();
  if (['roots', 'ignore', 'tracked', 'confirmed'].some((k) => JSON.stringify(before[k]) !== JSON.stringify(settings[k]))) refresh();
  else if (before.refreshHours !== settings.refreshHours) schedule();
});

if (!app.requestSingleInstanceLock()) app.quit();
else {
  app.on('second-instance', () => win && showWindow());
  app.on('before-quit', () => (quitting = true));
  app.whenReady().then(() => {
    createWindow();
    createTray();
    refresh();
  });
}

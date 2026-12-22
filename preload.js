'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('widget', {
  state: () => ipcRenderer.invoke('state'),
  onState: (fn) => ipcRenderer.on('state', (_, s) => fn(s)),
  refresh: () => ipcRenderer.invoke('refresh'),
  hide: () => ipcRenderer.invoke('hide'),
  open: (url) => ipcRenderer.invoke('open', url),
  pickFolder: () => ipcRenderer.invoke('pick-folder'),
  settings: (patch) => ipcRenderer.invoke('settings', patch),
});

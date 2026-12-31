'use strict';
const { contextBridge, ipcRenderer, webUtils } = require('electron');

contextBridge.exposeInMainWorld('hashApi', {
  getData: () => ipcRenderer.invoke('hash:get-data'),
  saveData: (data) => ipcRenderer.invoke('hash:save-data', data),
  pickFiles: (opts) => ipcRenderer.invoke('hash:pick-files', opts || {}),
  pickFolder: () => ipcRenderer.invoke('hash:pick-folder'),
  pickSumsFile: () => ipcRenderer.invoke('hash:pick-sums'),
  hashFiles: (job) => ipcRenderer.invoke('hash:hash-files', job),
  hashText: (job) => ipcRenderer.invoke('hash:hash-text', job),
  hashBatch: (job) => ipcRenderer.invoke('hash:hash-batch', job),
  verifySums: (job) => ipcRenderer.invoke('hash:verify-sums', job),
  cancelJob: () => ipcRenderer.invoke('hash:cancel'),
  exportReport: (job, format) => ipcRenderer.invoke('hash:export', { job, format }),
  copyText: (text) => ipcRenderer.invoke('hash:copy', text),
  readClipboardText: () => ipcRenderer.invoke('hash:read-clipboard'),
  openExternal: (url) => ipcRenderer.invoke('hash:open-external', url),
  /* Dropped File objects: resolve the real path without exposing Node. */
  pathForFile: (file) => webUtils.getPathForFile(file),
  onProgress: (callback) => {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('hash:progress', listener);
    return () => ipcRenderer.removeListener('hash:progress', listener);
  },
});

/**
 * Electron preload script — exposes a safe, limited IPC bridge
 * to the renderer (React UI) via contextBridge.
 * No Node.js APIs are exposed directly.
 */
import { contextBridge, ipcRenderer } from 'electron';

contextBridge.exposeInMainWorld('secureAuth', {
  openConsole:  () => ipcRenderer.invoke('open-console'),
  getVersion:   () => ipcRenderer.invoke('get-version'),
  platform:     () => process.platform,
});

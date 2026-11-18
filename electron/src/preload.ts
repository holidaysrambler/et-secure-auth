import { contextBridge, ipcRenderer } from 'electron';

contextBridge.exposeInMainWorld('electronAPI', {
  biometricEnroll:   (deviceId: string)             => ipcRenderer.invoke('biometric-enroll', deviceId),
  biometricSign:     (challenge: string)             => ipcRenderer.invoke('biometric-sign', challenge),
  usbDetect:         ()                              => ipcRenderer.invoke('usb-detect'),
  offlineModeCheck:  ()                              => ipcRenderer.invoke('offline-mode-check'),
  offlineAuth:       (payload: { deviceId: string; method: string }) => ipcRenderer.invoke('offline-auth', payload),
  offlineStoreToken: (payload: { deviceId: string; token: string }) => ipcRenderer.invoke('offline-store-token', payload),
  offlineGetToken:  (deviceId: string)              => ipcRenderer.invoke('offline-get-token', deviceId),
  openConsole:       ()                              => ipcRenderer.invoke('open-console'),
  getVersion:        ()                              => ipcRenderer.invoke('get-version'),
  getSetupToken:     ()                              => ipcRenderer.invoke('get-setup-token'),
  openSetupUrl:      (url: string)                   => ipcRenderer.invoke('open-setup-url', url),
});

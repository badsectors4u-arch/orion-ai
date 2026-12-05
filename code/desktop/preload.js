const { contextBridge, ipcRenderer } = require("electron");

// The ONLY thing the page may do besides being a web page: tell the app which server to use.
contextBridge.exposeInMainWorld("orionDesktop", {
  saveServer: (address) => ipcRenderer.invoke("orion:save-server", address),
});

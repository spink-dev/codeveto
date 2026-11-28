import { app, BrowserWindow } from "electron";
import path from "node:path";

export function createWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
    },
  });
  void win.loadFile(path.join(app.getAppPath(), "index.html"));
  return win;
}

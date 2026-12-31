#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const newEnough = (v) => {
  const [a, b] = v.replace(/^v/, "").split(".").map(Number);
  return a > 23 || (a === 23 && b >= 5) || (a === 22 && b >= 19);
};

if (!newEnough(process.version)) {
  // The shell may still use an old Node although a newer one is installed.
  const nvm = path.join(process.env.NVM_DIR || path.join(os.homedir(), ".nvm"), "versions", "node");
  const found = fs.existsSync(nvm) ? fs.readdirSync(nvm).filter(newEnough).sort((a, b) => a.localeCompare(b, "en", { numeric: true })) : [];
  const node = process.env.PI_BUGHUNT_NODE || (found.length ? path.join(nvm, found[found.length - 1], "bin", "node") : "");
  if (!node || process.env.PI_BUGHUNT_REEXEC) {
    console.error(`pi-bughunt needs Node 22.19 or newer; this is ${process.version}. Set PI_BUGHUNT_NODE to a newer one.`);
    process.exit(1);
  }
  const r = spawnSync(node, ["--no-warnings", fileURLToPath(import.meta.url), ...process.argv.slice(2)], { stdio: "inherit", env: { ...process.env, PI_BUGHUNT_REEXEC: "1" } });
  process.exit(r.status ?? 1);
}
delete process.env.PI_BUGHUNT_REEXEC;
process.removeAllListeners("warning");
process.on("warning", (w) => {
  if (w.name !== "ExperimentalWarning") console.error(`${w.name}: ${w.message}`);
});
const { install } = await import("../src/node-hooks.mjs");
const pi = install();
if (!pi) {
  console.error("pi-bughunt needs the Pi coding agent. Install it with: npm install -g @earendil-works/pi-coding-agent");
  process.exit(1);
}
process.env.PI_BUGHUNT_PI_DIR = pi;
const { start } = await import("../src/cli.ts");
await start(process.argv.slice(2));

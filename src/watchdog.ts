import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { allHunts, withConfig, type Hunt } from "./hunts.ts";
import { openDb, setWhy, updateRunStatus } from "./ledger.ts";
import { notify } from "./notify.ts";
import { runDir } from "./runs.ts";
import { dbPath, stateDir } from "./scope.ts";
import { settingsFile } from "./settings.ts";

/**
 * Keeps hunts going without any app: the system starts `pi-bughunt watchdog check` every two minutes and
 * at login. It starts a hunt again that lost its process or used up its rounds, and nothing else: not
 * one that was stopped, never started, finished, or that reached its limit.
 */
export const ROUNDS_USED = "rounds used up";
/** How the reason of a hunt begins that ended on an error. */
export const BROKE = "something broke: ";
const MAX_CRASHES = 4;
const HOUR = 3_600_000;
const LABEL = "io.github.h0tak88r.pi-bughunt.watchdog";
const LAUNCHER = path.resolve(import.meta.dirname, "..", "bin", "pi-bughunt.mjs");

interface Memory {
  /** Times at which a hunt was found dead. */
  crashes: number[];
}

/** Why a hunt needs a new process; undefined when it is fine as it is. */
export function needsStart(h: Pick<Hunt, "state" | "run">, lock: string): "crashed" | "rounds" | undefined {
  if (h.state !== "idle") return undefined;
  if (h.run.why === ROUNDS_USED) return "rounds";
  // It ended because something broke, not because it was done or somebody stopped it.
  if (h.run.why?.startsWith(BROKE)) return "crashed";
  // The lock is removed at every normal end, so one that is left means the process was lost.
  return !h.run.why && fs.existsSync(lock) ? "crashed" : undefined;
}

function start(h: Hunt): number | undefined {
  return withConfig(h.config, () => {
    const log = path.join(runDir(h.run.id), "loop.log");
    const fd = fs.openSync(log, "a", 0o600);
    const child = spawn(process.execPath, ["--no-warnings", LAUNCHER, "hunt", "--run", String(h.run.id)], { cwd: path.dirname(stateDir()), detached: true, stdio: ["ignore", fd, fd], env: process.env });
    fs.closeSync(fd);
    child.on("error", () => {});
    child.unref();
    return child.pid;
  });
}

/** One look at every hunt. Returns what was done, for the log. */
export async function checkHunts(go: (h: Hunt) => number | undefined = start, now = Date.now()): Promise<string[]> {
  const out: string[] = [];
  for (const h of allHunts()) {
    const at = withConfig(h.config, () => ({ lock: path.join(runDir(h.run.id), "loop.pid"), memory: path.join(runDir(h.run.id), "watchdog.json"), db: dbPath() }));
    const need = needsStart(h, at.lock);
    if (!need) continue;
    const name = `${h.run.target} (run #${h.run.id})`;
    if (need === "crashed") {
      let m: Memory = { crashes: [] };
      try {
        m = JSON.parse(fs.readFileSync(at.memory, "utf8")) as Memory;
      } catch {
        /* first time */
      }
      const recent = [...(m.crashes ?? []).filter((t) => now - t < HOUR), now];
      fs.writeFileSync(at.memory, JSON.stringify({ crashes: recent }), { mode: 0o600 });
      if (recent.length >= MAX_CRASHES) {
        const why = `its process died ${recent.length} times in an hour; see loop.log in its run folder`;
        const db = openDb(at.db);
        try {
          updateRunStatus(db, h.run.id, "stopped", true);
          setWhy(db, h.run.id, why);
        } finally {
          db.close();
        }
        fs.rmSync(at.memory, { force: true });
        out.push(`${name}: stopped, ${why}`);
        await withNotify(h, `${name} was stopped: ${why}`);
        continue;
      }
    }
    const pid = go(h);
    out.push(`${name}: ${need === "crashed" ? "its process was lost" : "its rounds were used up"}; started again (process ${pid ?? "?"})`);
    if (need === "crashed") await withNotify(h, `${name}: its process was lost and was started again`);
  }
  return out;
}

async function withNotify(h: Hunt, text: string): Promise<void> {
  // notify() reads its address before it waits for anything.
  await withConfig(h.config, () => notify(`[pi-bughunt] ${text}`)).catch(() => {});
}

const logFile = (): string => path.join(stateDir(), "logs", "watchdog.log");

export function logLines(lines: string[]): void {
  if (!lines.length) return;
  fs.mkdirSync(path.dirname(logFile()), { recursive: true });
  fs.appendFileSync(logFile(), lines.map((l) => `${new Date().toISOString()} ${l}\n`).join(""), { mode: 0o600 });
}

const plist = (): string => path.join(os.homedir(), "Library", "LaunchAgents", `${LABEL}.plist`);
const unitDir = (): string => path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config"), "systemd", "user");

const xml = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** The environment a hunt needs and a login item does not get: where programs are, and our own settings. */
function env(): Record<string, string> {
  const out: Record<string, string> = { PATH: [...new Set([path.dirname(process.execPath), ...(process.env.PATH ?? "").split(":"), "/usr/local/bin", "/usr/bin", "/bin"])].filter((p) => path.isAbsolute(p)).join(":"), PI_BUGHUNT_CONFIG: path.resolve(settingsFile()) };
  return out;
}

export function launchAgent(): string {
  const vars = Object.entries(env()).map(([k, v]) => `    <key>${xml(k)}</key><string>${xml(v)}</string>`).join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>${[process.execPath, "--no-warnings", LAUNCHER, "watchdog", "check"].map((a) => `<string>${xml(a)}</string>`).join("")}</array>
  <key>EnvironmentVariables</key>
  <dict>
${vars}
  </dict>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>120</integer>
  <key>AbandonProcessGroup</key><true/>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
`;
}

export function systemdUnits(): { service: string; timer: string } {
  const q = (s: string): string => `"${s.replace(/(["\\])/g, "\\$1").replace(/%/g, "%%").replace(/\$/g, "$$$$")}"`;
  return {
    service: `[Unit]\nDescription=pi-bughunt: start hunts again that lost their process\n\n[Service]\nType=oneshot\nKillMode=process\n${Object.entries(env()).map(([k, v]) => `Environment=${q(`${k}=${v}`)}`).join("\n")}\nExecStart=${[process.execPath, "--no-warnings", LAUNCHER, "watchdog", "check"].map(q).join(" ")}\n`,
    timer: `[Unit]\nDescription=pi-bughunt watchdog\n\n[Timer]\nOnStartupSec=30\nOnUnitActiveSec=120\n\n[Install]\nWantedBy=timers.target\n`,
  };
}

const run = (cmd: string, args: string[]): string => execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

export function installWatchdog(): string {
  if (process.platform === "darwin") {
    fs.mkdirSync(path.dirname(plist()), { recursive: true });
    fs.writeFileSync(plist(), launchAgent(), { mode: 0o600 });
    const domain = `gui/${process.getuid!()}`;
    try {
      run("launchctl", ["bootout", `${domain}/${LABEL}`]);
    } catch {
      /* it was not loaded */
    }
    run("launchctl", ["bootstrap", domain, plist()]);
    return plist();
  }
  if (process.platform === "linux") {
    const u = systemdUnits();
    fs.mkdirSync(unitDir(), { recursive: true });
    fs.writeFileSync(path.join(unitDir(), "pi-bughunt-watchdog.service"), u.service, { mode: 0o600 });
    fs.writeFileSync(path.join(unitDir(), "pi-bughunt-watchdog.timer"), u.timer, { mode: 0o600 });
    run("systemctl", ["--user", "daemon-reload"]);
    run("systemctl", ["--user", "enable", "--now", "pi-bughunt-watchdog.timer"]);
    return path.join(unitDir(), "pi-bughunt-watchdog.timer");
  }
  throw new Error(`there is no watchdog for ${process.platform}; run "pi-bughunt watchdog check" every two minutes yourself`);
}

export function removeWatchdog(): boolean {
  if (process.platform === "darwin") {
    const had = fs.existsSync(plist());
    try {
      run("launchctl", ["bootout", `gui/${process.getuid!()}/${LABEL}`]);
    } catch {
      /* it was not loaded */
    }
    fs.rmSync(plist(), { force: true });
    return had;
  }
  const timer = path.join(unitDir(), "pi-bughunt-watchdog.timer");
  const had = fs.existsSync(timer);
  if (had) run("systemctl", ["--user", "disable", "--now", "pi-bughunt-watchdog.timer"]);
  fs.rmSync(timer, { force: true });
  fs.rmSync(path.join(unitDir(), "pi-bughunt-watchdog.service"), { force: true });
  return had;
}

export function watchdogStatus(): { installed: boolean; log: string } {
  const installed = process.platform === "darwin" ? fs.existsSync(plist()) : fs.existsSync(path.join(unitDir(), "pi-bughunt-watchdog.timer"));
  let log = "";
  try {
    log = fs.readFileSync(logFile(), "utf8").trim().split("\n").slice(-10).join("\n");
  } catch {
    /* nothing yet */
  }
  return { installed, log };
}

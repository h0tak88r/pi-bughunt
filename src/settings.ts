import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const EFFORTS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"] as const;
export type Effort = (typeof EFFORTS)[number];
/** script_worker: a worker whose check may run scripts. */
export type EffortRole = "chat" | "planner" | "dreamer" | "worker" | "script_worker" | "validator";
const DEFAULT_EFFORT: Record<Exclude<EffortRole, "chat">, Effort> = { planner: "high", dreamer: "high", validator: "medium", script_worker: "medium", worker: "low" };

/** Everything personal lives here, outside the package: ~/.config/pi-bughunt/config.json. */
export interface Settings {
  /** Header sent with every request, so the program can see who tests. */
  header?: { name: string; value: string };
  user_agent?: string;
  /** Where the ledger, evidence and answers are kept. */
  state_dir?: string;
  models?: {
    /** "provider/model" from Pi; without it Pi's own default model is used. */
    worker?: string;
    /** Tried in order: "provider/model" from Pi, or "claude:<model>" for the Claude Code command. */
    planner?: string[];
    dreamer?: string[];
  };
  /** How hard each agent thinks. Without it: planner and dreamer high, validator and script checks medium, other workers low, the chat as in Pi. */
  effort?: Partial<Record<EffortRole, string>>;
  /** Optional: an AutoAR server (known bugs, recon data, blind XSS, sync). */
  autoar?: { url: string; token_file?: string; platform?: string };
  /** Optional: messages about new questions and validated findings. */
  discord_webhook?: string;
  /** More folders with skills (each skill is a folder with a SKILL.md). */
  skills_dirs?: string[];
  /** Optional: run the recon tools on another machine over ssh. */
  recon?: { ssh?: string; ssh_key?: string };
  /** Python for exploit scripts; "python3" when missing. */
  python?: string;
}

const home = (): string => process.env.HOME || os.homedir();

export function expandHome(p: string): string {
  return p.replace(/^~(?=\/|$)/, home());
}

export function settingsFile(): string {
  return process.env.PI_BUGHUNT_CONFIG || path.join(home(), ".config", "pi-bughunt", "config.json");
}

let cache: { file: string; mtime: number; value: Settings } | undefined;

export function settings(): Settings {
  const file = settingsFile();
  let mtime = 0;
  try {
    mtime = fs.statSync(file).mtimeMs;
  } catch {
    return {};
  }
  if (cache?.file === file && cache.mtime === mtime) return cache.value;
  let value: Settings;
  try {
    value = JSON.parse(fs.readFileSync(file, "utf8")) as Settings;
  } catch (e) {
    throw new Error(`${file} is not valid JSON: ${e instanceof Error ? e.message : e}`);
  }
  cache = { file, mtime, value };
  return value;
}

const isEffort = (v: unknown): v is Effort => EFFORTS.includes(v as Effort);

/** The effort of a role; for the chat undefined means Pi's own setting. */
export function effortFor(role: Exclude<EffortRole, "chat">): Effort;
export function effortFor(role: EffortRole): Effort | undefined;
export function effortFor(role: EffortRole): Effort | undefined {
  const set = settings().effort?.[role];
  if (set !== undefined && !isEffort(set)) throw new Error(`effort.${role} is "${set}"; use one of ${EFFORTS.join(", ")}`);
  return set ?? (role === "chat" ? undefined : DEFAULT_EFFORT[role]);
}

/** Change one setting by its dotted name, for example models.worker. */
export function saveSetting(name: string, raw: string): Settings {
  const next = JSON.parse(JSON.stringify(settings())) as Record<string, any>;
  const keys = name.split(".");
  if (keys.some((k) => !/^[a-z_]+$/.test(k))) throw new Error(`"${name}" is not a setting`);
  if (keys[0] === "effort") {
    const roles = ["chat", ...Object.keys(DEFAULT_EFFORT)];
    if (keys.length !== 2 || !roles.includes(keys[1])) throw new Error(`use effort.NAME with one of ${roles.join(", ")}`);
    if (raw !== "" && !isEffort(raw)) throw new Error(`effort is one of ${EFFORTS.join(", ")}`);
  }
  let at = next;
  for (const k of keys.slice(0, -1)) at = at[k] = typeof at[k] === "object" && at[k] ? at[k] : {};
  const last = keys[keys.length - 1];
  const list = name === "models.planner" || name === "models.dreamer" || name === "skills_dirs";
  if (raw === "") delete at[last];
  else at[last] = list ? raw.split(",").map((s) => s.trim()).filter(Boolean) : raw;
  const file = settingsFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
  return next as Settings;
}

export const VERSION: string = (() => {
  try {
    return String(JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")).version);
  } catch {
    return "0";
  }
})();

export function researchHeader(): { name: string; value: string } {
  const h = settings().header;
  return h?.name && h.value ? h : { name: "X-Bug-Bounty", value: "pi-bughunt" };
}

export function userAgent(): string {
  return settings().user_agent || `pi-bughunt/${VERSION} (${researchHeader().value})`;
}

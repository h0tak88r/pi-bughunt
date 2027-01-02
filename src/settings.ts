import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const EFFORTS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"] as const;
export type Effort = (typeof EFFORTS)[number];
/** script_worker: a worker whose check may run scripts. */
export type EffortRole = "chat" | "recon" | "planner" | "dreamer" | "worker" | "script_worker" | "validator";
const DEFAULT_EFFORT: Record<Exclude<EffortRole, "chat">, Effort> = { recon: "medium", planner: "high", dreamer: "high", validator: "medium", script_worker: "medium", worker: "low" };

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
    /** The recon agent; without it the worker's model. */
    recon?: string;
    /** Tried in order: "provider/model" from Pi, or "claude:<model>" for the Claude Code command. */
    planner?: string[];
    dreamer?: string[];
  };
  /** How hard each agent thinks. Without it: planner and dreamer high, validator and script checks medium, other workers low, the chat as in Pi. */
  effort?: Partial<Record<EffortRole, string>>;
  /** Optional: an AutoAR server (known bugs, recon data, blind XSS, sync). */
  autoar?: { url: string; token_file?: string; platform?: string };
  /** Optional: how to make test accounts when a run has none. email: your own address, each account gets its own +tag. fallback_email: a second one, for sites that refuse the first. */
  signup?: { email?: string; fallback_email?: string; mail_command?: string; aliases?: string[] };
  /** Optional: messages about new questions and validated findings. */
  discord_webhook?: string;
  /** More folders with skills (each skill is a folder with a SKILL.md). */
  skills_dirs?: string[];
  /** Optional: run the recon tools on another machine over ssh. */
  recon?: { ssh?: string; ssh_key?: string };
  /** Python for exploit scripts; "python3" when missing. */
  python?: string;
  /** MCP servers the workers may call (the operator's own, from opencode.json and ~/.claude.json). allow/deny filter server names. */
  mcp?: { files?: string[]; allow?: string[]; deny?: string[] };
  /** Captcha solving (2captcha) for sign-up forms behind a captcha. */
  captcha?: { api_key?: string; api_key_file?: string };
  /** Browser: "operator" uses the operator's own Chrome (Interceptor) instead of the hidden one. interceptor: another path for its command, for example a wrapper a program's rules need. */
  browser?: { chrome?: "hidden" | "operator"; operator_context?: string; background_window?: boolean; interceptor?: string; hosts?: string[] | string; account?: string };
  /** Changes to the specialists (roles.ts), for example { "ios": { "skills": ["hunt-ios"], "model": "provider/model" } }. */
  agents?: Record<string, { skills?: string[] | string; model?: string }>;
  /** "full": agents get scripts, callbacks, races on our own accounts and many requests by themselves and follow what they find. The red lines in code stay. */
  autonomy?: "full" | "guided";
  /** Test devices of the app agents: the Android emulator to copy, and the virtual iPhone they may use (devices.ts). */
  devices?: { avd?: string; vphone?: string };
  /** Permissions: skip answers the planner's permission questions ("may workers do X on our own accounts?") yes at once, so a hunt runs without the operator. Never skips a question about an account, a credential or a fact only the operator knows. */
  permissions?: { skip?: boolean };
  /** Stop a hunt when it has used this much since it was started: cost in dollars (list price), tokens in millions. */
  limits?: { cost?: number | string; tokens?: number | string };
  /** A server of yours that records requests to it, for bugs where the target calls out (see callbacks.ts). */
  callback?: { url?: string; token_file?: string; token?: string; wildcard?: boolean | string };
  /** Name of the profile in use (models and effort of it win over the top-level ones). PI_BUGHUNT_PROFILE or --profile overrides it. */
  profile?: string;
  /** Named sets of models and effort, for example "deepseek" or "mix". */
  profiles?: Record<string, Profile>;
}

/** One saved set of models and effort. Keys missing here keep the top-level setting. */
export interface Profile {
  models?: Settings["models"];
  effort?: Settings["effort"];
}

const home = (): string => process.env.HOME || os.homedir();

export function expandHome(p: string): string {
  return p.replace(/^~(?=\/|$)/, home());
}

export function settingsFile(): string {
  return process.env.PI_BUGHUNT_CONFIG || path.join(home(), ".config", "pi-bughunt", "config.json");
}

let cache: { file: string; mtime: number; value: Settings } | undefined;

/** The file as written, with no profile applied: what `config set` and the profile commands change. */
export function rawSettings(): Settings {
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

/** The profile in force: --profile / PI_BUGHUNT_PROFILE first, then the setting profile. */
export function activeProfileName(): string {
  return (process.env.PI_BUGHUNT_PROFILE || rawSettings().profile || "").trim();
}

let merged: { raw: Settings; name: string; value: Settings } | undefined;

/** Settings with the active profile's models and effort laid over the top-level ones. */
export function settings(): Settings {
  const raw = rawSettings();
  const name = activeProfileName();
  if (merged?.raw === raw && merged.name === name) return merged.value;
  const p = name ? raw.profiles?.[name] : undefined;
  const value: Settings = p
    ? { ...raw, models: { ...raw.models, ...(p.models ?? {}) }, effort: { ...raw.effort, ...(p.effort ?? {}) } }
    : raw;
  merged = { raw, name, value };
  return value;
}

export function profileNames(): string[] {
  return Object.keys(rawSettings().profiles ?? {});
}

/**
 * Auto-approve the planner's permission questions (see permissions.ts). Off until the operator turns
 * it on: a yes given without them can go against a rule that only they know.
 */
export function skipPermissions(): boolean {
  const env = String(process.env.PI_BUGHUNT_SKIP_PERMISSIONS ?? "").trim().toLowerCase();
  if (env) return !["0", "false", "off", "no"].includes(env);
  const v: unknown = settings().permissions?.skip;
  return v === true || v === "true" || v === "on";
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

const EFFORT_ROLES = ["chat", ...Object.keys(DEFAULT_EFFORT)];

function writeSettings(next: Settings): Settings {
  const file = settingsFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
  cache = undefined;
  merged = undefined;
  return next;
}

/** Change one setting by its dotted name, for example models.worker or profiles.deepseek.models.worker. */
export function saveSetting(name: string, raw: string): Settings {
  const next = JSON.parse(JSON.stringify(rawSettings())) as Record<string, any>;
  const keys = name.split(".");
  if (keys.some((k) => !/^[a-z0-9_]+$/.test(k))) throw new Error(`"${name}" is not a setting`);
  if (keys[0] === "effort") {
    if (keys.length !== 2 || !EFFORT_ROLES.includes(keys[1])) throw new Error(`use effort.NAME with one of ${EFFORT_ROLES.join(", ")}`);
    if (raw !== "" && !isEffort(raw)) throw new Error(`effort is one of ${EFFORTS.join(", ")}`);
  }
  let at = next;
  for (const k of keys.slice(0, -1)) at = at[k] = typeof at[k] === "object" && at[k] ? at[k] : {};
  const last = keys[keys.length - 1];
  const list = ["planner", "dreamer", "skills_dirs"].includes(last);
  if (raw === "") delete at[last];
  else at[last] = list ? raw.split(",").map((s) => s.trim()).filter(Boolean) : raw;
  return writeSettings(next as Settings);
}

export interface ProfileSpec {
  worker?: string;
  planner?: string[];
  dreamer?: string[];
  effort?: Partial<Record<EffortRole, string>>;
}

/** Save (or replace) a profile. */
export function saveProfile(name: string, spec: ProfileSpec): Settings {
  if (!/^[a-z0-9_-]+$/i.test(name)) throw new Error(`profile name "${name}": use letters, digits, - and _`);
  for (const [role, level] of Object.entries(spec.effort ?? {})) {
    if (!EFFORT_ROLES.includes(role)) throw new Error(`effort role ${role}: use one of ${EFFORT_ROLES.join(", ")}`);
    if (level && !isEffort(level)) throw new Error(`effort.${role} is "${level}"; use one of ${EFFORTS.join(", ")}`);
  }
  const next = JSON.parse(JSON.stringify(rawSettings())) as Settings;
  const models: Settings["models"] = {};
  if (spec.worker) models.worker = spec.worker;
  if (spec.planner?.length) models.planner = spec.planner;
  if (spec.dreamer?.length) models.dreamer = spec.dreamer;
  next.profiles = { ...(next.profiles ?? {}) };
  next.profiles[name] = {
    ...(Object.keys(models).length ? { models } : {}),
    ...(spec.effort && Object.keys(spec.effort).length ? { effort: spec.effort } : {}),
  };
  return writeSettings(next);
}

export function removeProfile(name: string): Settings {
  const next = JSON.parse(JSON.stringify(rawSettings())) as Settings;
  if (next.profiles) {
    delete next.profiles[name];
    if (!Object.keys(next.profiles).length) delete next.profiles;
  }
  if (next.profile === name) delete next.profile;
  return writeSettings(next);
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

/** Hosts that the operator lets the hunt reach only through their own Chrome (setting browser.hosts): every request goes there. */
export function throughOperator(host: string): boolean {
  const set = settings().browser?.hosts;
  const hosts = (Array.isArray(set) ? set : String(set ?? "").split(",")).map((h) => h.trim().toLowerCase()).filter(Boolean);
  return hosts.includes(host.toLowerCase());
}

/** Agents decide for themselves (setting autonomy). */
export const fullAutonomy = (): boolean => String(settings().autonomy ?? "").toLowerCase() === "full";

/** The account that the operator's own Chrome is signed in with (setting browser.account); requests without an account go out as a guest. */
export const chromeAccount = (): string => String(settings().browser?.account ?? "").trim();

export function userAgent(): string {
  return settings().user_agent || `pi-bughunt/${VERSION} (${researchHeader().value})`;
}

/** The operator's own addresses whose mail a worker can read, when a mail command is set. */
export function ownMailboxes(): string[] {
  const s = settings().signup ?? {};
  if (!s.mail_command) return [];
  return [...new Set([s.email, s.fallback_email, ...(s.aliases ?? [])].filter((a): a is string => Boolean(a)).map((a) => a.trim().toLowerCase()))];
}

/** One of those addresses, also with a +tag. */
export function isOwnMail(address: string): boolean {
  const [local, domain, more] = address.trim().toLowerCase().split("@");
  if (!local || !domain || more !== undefined) return false;
  return ownMailboxes().some((o) => {
    const [base, at] = o.split("@");
    return at === domain && local.split("+")[0] === base.split("+")[0];
  });
}

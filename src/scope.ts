import type { ScopeApp } from "./apps.ts";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { AsyncLocalStorage } from "node:async_hooks";
import { DatabaseSync } from "node:sqlite";
import { banText, isBanned, type Ban } from "./rulings.ts";
import { expandHome, settings } from "./settings.ts";

export interface CellContext {
  scopeFile?: string;
  evidenceDir?: string;
  cellId?: string | number;
  dbPath?: string;
  worker?: boolean;
}

// Pi SDK may load extensions through its own module loader, creating a second copy of this
// module. Keep the AsyncLocalStorage and cwd registry on globalThis so every copy shares them.
const sg = globalThis as typeof globalThis & {
  __PI_BUGHUNT_CELL_CONTEXT__?: AsyncLocalStorage<CellContext>;
  __PI_BUGHUNT_CWD_CONTEXTS__?: Map<string, CellContext>;
};
const cellContext: AsyncLocalStorage<CellContext> = (sg.__PI_BUGHUNT_CELL_CONTEXT__ ??= new AsyncLocalStorage<CellContext>());

/** Run fn with per-session scope/evidence/cell context (safe for concurrent in-process workers). */
export function runWithCellContext<T>(ctx: CellContext, fn: () => Promise<T>): Promise<T> {
  return cellContext.run({ ...cellContext.getStore(), ...ctx }, fn);
}

export function currentCellContext(): CellContext | undefined {
  return cellContext.getStore();
}

// Pi SDK extension callbacks (tool_call hooks, tool execute) can run outside the AsyncLocalStorage
// context that created the session, so each in-process session also registers its context by its
// unique per-cell cwd (runs/run-N/work/cell-<id>). Callbacks re-enter the context from ctx.cwd.
const cwdContexts: Map<string, CellContext> = (sg.__PI_BUGHUNT_CWD_CONTEXTS__ ??= new Map<string, CellContext>());

export function registerCwdContext(cwd: string, ctx: CellContext): void {
  cwdContexts.set(path.resolve(cwd), { ...ctx });
}

export function unregisterCwdContext(cwd: string): void {
  cwdContexts.delete(path.resolve(cwd));
}

export function cellContextForCwd(cwd?: string): CellContext | undefined {
  if (!cwd || !cwd.trim()) return undefined;
  return cwdContexts.get(path.resolve(cwd));
}

export function withCwdCellContext<T>(cwd: string | undefined, fn: () => T): T {
  const ctx = cellContextForCwd(cwd);
  return ctx ? cellContext.run({ ...ctx }, fn) : fn();
}

export function isWorkerMode(): boolean {
  return process.env.PI_BUGHUNT_WORKER === "1" || Boolean(cellContext.getStore()?.worker);
}

export interface ScopeConfig {
  run_id?: number;
  target?: string;
  program?: string;
  in_scope: string[];
  out_of_scope?: string[];
  third_party?: string[];
  /** Mobile and desktop apps the program names (apps.ts). */
  apps?: ScopeApp[];
  /** The specialist of this check (roles.ts). */
  role?: string;
  /** Hosts the program names as test systems. Every other host is treated as production. */
  test_hosts?: string[];
  /** JSON file with our own test accounts (passwords inside: never copied into a prompt or evidence). */
  accounts_file?: string;
  /** Bug class of the cell. */
  cls?: string;
  /** Object ids the operator allowed on production (`pi-bughunt allow`). */
  approved?: Array<{ host: string; ids: string[] }>;
  /** Addresses the operator ruled out. Read from the ledger again for every request. */
  forbidden?: Ban[];
  /** The host this check is about. */
  host?: string;
  max_requests?: number;
  /** What the operator lets the planner hand out in this run. */
  may?: {
    script?: boolean;
    blind_xss?: boolean;
    signup?: boolean;
    race?: boolean;
    callback?: boolean;
    /** Raw requests (rawhttp.ts): on unless false; "full" also allows hidden requests, which may reach a visitor of the site. */
    raw?: boolean | "full";
    /** Hosts that an app in scope calls, below the program's own domains, count as in scope too. */
    siblings?: boolean;
    /** Real orders, payments and messages to people. Off unless the operator turns it on. */
    real?: boolean;
  };
  /** What this check was given. */
  allow?: Allowance;
  min_interval_ms?: number;
  cell_id?: number | string;
  evidence_dir?: string;
  db_path?: string;
}

/** What the planner allows one check beyond single requests (planner.ts), within the run's own limits. */
export interface Allowance {
  /** The worker may write and run Python scripts. */
  script?: boolean;
  /** The worker may place a blind XSS payload in fields of our own objects. */
  blind_xss?: boolean;
  /** The worker may send a few copies of one request of our own account at the same moment. */
  race?: boolean;
  /** The worker may use an address of the operator's own server and read which requests reached it. */
  callback?: boolean;
  /** The worker may send bytes that a normal client cannot send (rawhttp.ts), for the Server and Cloud Hunter only. */
  raw?: boolean | "full";
  /** The worker registers test accounts of ours (signup.ts); never set by the planner. */
  signup?: boolean;
  /** Requests for the check; the hard limit stays 50. */
  requests?: number;
  why?: string;
}

export const DEFAULT_MAX_REQUESTS = 10;
export const HARD_MAX_REQUESTS = 50;
export const MIN_INTERVAL_MS = 2000;

export function stateDir(): string {
  return process.env.PI_BUGHUNT_STATE_DIR || expandHome(settings().state_dir || path.join(os.homedir(), ".local", "state", "pi-bughunt"));
}

export function dbPath(): string {
  return process.env.PI_BUGHUNT_DB || path.join(stateDir(), "swarm.db");
}

export function scopeFilePath(): string | undefined {
  const fromCtx = cellContext.getStore()?.scopeFile;
  if (fromCtx && fromCtx.trim()) return fromCtx.trim();
  const p = process.env.PI_BUGHUNT_SCOPE;
  return p && p.trim() ? p.trim() : undefined;
}

export function currentDbPath(): string {
  const fromCtx = cellContext.getStore()?.dbPath;
  if (fromCtx && fromCtx.trim()) return fromCtx.trim();
  return dbPath();
}

/** The addresses ruled out in a run, as the ledger has them now: an answer counts for checks that already run. */
export function readForbidden(file: string | undefined, runId: number | undefined): Ban[] | undefined {
  if (!file || !runId || !fs.existsSync(file)) return undefined;
  const db = new DatabaseSync(file, { readOnly: true });
  try {
    db.exec("PRAGMA busy_timeout = 5000;");
    if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'forbidden'").get()) return undefined;
    return db.prepare("SELECT host, path, method FROM forbidden WHERE run_id = ?").all(runId) as unknown as Ban[];
  } finally {
    db.close();
  }
}

/** The ban of the operator this request falls under. Without a method only a ban on every method counts. */
export function bannedBy(url: URL, scope: ScopeConfig | null, method?: string): string | undefined {
  const b = (scope?.forbidden ?? []).find((x) => isBanned(x, url, hostMatches, method));
  return b && `the operator ruled out ${banText(b)}; do not try another way to it`;
}

/** Read scope JSON from PI_BUGHUNT_SCOPE (or an explicit path). Returns null when unset/unreadable -> default deny. */
export function loadScope(file?: string): ScopeConfig | null {
  const p = file || scopeFilePath();
  if (!p) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(p, "utf8")) as ScopeConfig;
    if (!parsed || !Array.isArray(parsed.in_scope)) return null;
    // A ledger that cannot be read ends in the catch: no list of what is ruled out, no request.
    return { ...parsed, forbidden: readForbidden(parsed.db_path, parsed.run_id) ?? parsed.forbidden };
  } catch {
    return null;
  }
}

/** Normalize a URL or host argument to a bare lowercase hostname. */
export function normalizeHost(input: string): string {
  let s = String(input ?? "").trim();
  if (!s) return "";
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      return new URL(s).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      return "";
    }
  }
  s = s.split("/")[0].split("@").pop() || "";
  if (s.startsWith("[")) {
    s = s.slice(1, s.indexOf("]") > 0 ? s.indexOf("]") : undefined);
  } else {
    s = s.split(":")[0];
  }
  return s.toLowerCase().replace(/\.$/, "");
}

function globMatch(host: string, rule: string): boolean {
  const esc = rule.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*");
  return new RegExp(`^${esc}$`).test(host);
}

export function hostMatches(host: string, rawRule: string): boolean {
  const h = normalizeHost(host);
  let rule = String(rawRule ?? "").trim().toLowerCase();
  if (!h || !rule) return false;
  rule = rule.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split("/")[0];
  if (rule.startsWith("*.")) {
    const suffix = rule.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  if (rule.includes("*")) return globMatch(h, rule);
  return h === rule || h === normalizeHost(rule);
}

export interface HostDecision {
  allowed: boolean;
  host: string;
  reason: string;
  rule?: string;
}

/**
 * Where a site's sign-up form usually lives: the bare domain of a wildcard in scope, when the program does
 * not list it. A sign-up check may use it to register and sign in; no other check may touch it.
 */
export function signinHosts(scope: ScopeConfig): string[] {
  const apexes = scope.in_scope.flatMap((r) => (/^\*\.[^*/:]+\.[^*/:]+$/.test(r) ? [r.slice(2).toLowerCase()] : []));
  const excluded = (h: string) => [...(scope.out_of_scope ?? []), ...(scope.third_party ?? [])].some((r) => hostMatches(h, r));
  return [...new Set(apexes)].filter((h) => !excluded(h) && !scope.in_scope.some((r) => hostMatches(h, r)));
}

export function checkHost(rawHost: string, scope: ScopeConfig | null = loadScope()): HostDecision {
  const host = normalizeHost(rawHost);
  if (!scope) return { allowed: false, host, reason: "no scope configured (PI_BUGHUNT_SCOPE unset or unreadable) - default deny" };
  if (!host) return { allowed: false, host, reason: "missing or invalid host" };
  for (const rule of [...(scope.out_of_scope ?? []), ...(scope.third_party ?? [])]) {
    if (hostMatches(host, rule)) {
      return { allowed: false, host, reason: `host ${host} matches exclusion rule ${rule}`, rule };
    }
  }
  const whole = (scope.forbidden ?? []).find((b) => b.path === "/" && !b.method && (b.host === "*" || hostMatches(host, b.host)));
  if (whole) return { allowed: false, host, reason: `the operator ruled out ${banText(whole)}` };
  for (const rule of scope.in_scope ?? []) {
    if (hostMatches(host, rule)) return { allowed: true, host, reason: `host ${host} matches in-scope rule ${rule}`, rule };
  }
  if (scope.allow?.signup && signinHosts(scope).includes(host)) return { allowed: true, host, reason: `host ${host} is open to this check for sign-up and sign-in only` };
  return { allowed: false, host, reason: `host ${host} is not in scope` };
}

export interface UrlDecision extends HostDecision {
  url?: string;
}

export function checkUrl(rawUrl: string, scope: ScopeConfig | null = loadScope()): UrlDecision {
  let parsed: URL;
  try {
    parsed = new URL(String(rawUrl ?? ""));
  } catch {
    return { allowed: false, host: "", reason: `invalid URL: ${String(rawUrl ?? "").slice(0, 120)}` };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, host: parsed.hostname, reason: `scheme ${parsed.protocol} is not allowed (http/https only)` };
  }
  const d = checkHost(parsed.hostname, scope);
  const banned = d.allowed ? bannedBy(parsed, scope) : undefined;
  if (banned) return { allowed: false, host: d.host, reason: banned, url: parsed.toString() };
  return { ...d, url: parsed.toString() };
}

interface GuardState {
  counts: Record<string, number>;
  /** Number of the next saved exchange per check, shared by the http tool and the browser. */
  seq: Record<string, number>;
  /** Per host, shared by every worker: time of the last request, and the queue of the next ones. */
  hostAt: Record<string, number>;
  hostTail: Record<string, Promise<void>>;
  /** Timeouts, 429 and 503 in a row, and until when the host is left alone. */
  hostFails: Record<string, number>;
  hostPausedUntil: Record<string, number>;
  /** Pauses in a row: the first one is short. */
  hostPauses?: Record<string, number>;
  /** Checks that were refused a request because their host was paused. */
  pausedChecks?: Record<string, boolean>;
}

const g = globalThis as typeof globalThis & { __PI_BUGHUNT_GUARD__?: GuardState };
function newGuard(): GuardState {
  return { counts: {}, seq: {}, hostAt: {}, hostTail: {}, hostFails: {}, hostPausedUntil: {} };
}
function guardState(): GuardState {
  return (g.__PI_BUGHUNT_GUARD__ ??= newGuard());
}

export const HOST_FAIL_LIMIT = 2;
export const HOST_PAUSE_MS = 30 * 60_000;
export const FIRST_PAUSE_MS = 5 * 60_000;

/** After two timeouts, 429s or 503s in a row the host is left alone: 5 minutes, and 30 when it fails again after that. */
export function noteHostResult(host: string, healthy: boolean): boolean {
  const s = guardState();
  if (healthy) {
    s.hostFails[host] = 0;
    if (s.hostPauses) s.hostPauses[host] = 0;
    return false;
  }
  s.hostFails[host] = (s.hostFails[host] ?? 0) + 1;
  if (s.hostFails[host] < HOST_FAIL_LIMIT) return false;
  const before = ((s.hostPauses ??= {})[host] ??= 0);
  s.hostPauses[host]++;
  s.hostPausedUntil[host] = Date.now() + (before ? HOST_PAUSE_MS : FIRST_PAUSE_MS);
  s.hostFails[host] = 0;
  return true;
}

/** Until when a host is left alone, or 0. */
export function pausedUntil(host: string): number {
  const until = guardState().hostPausedUntil[host.toLowerCase()] ?? 0;
  return until > Date.now() ? until : 0;
}

/** True once per check that met a paused host. */
export function metPause(checkId: string | number): boolean {
  const p = guardState().pausedChecks;
  const hit = Boolean(p?.[String(checkId)]);
  if (p) delete p[String(checkId)];
  return hit;
}

export function requestCap(scope: ScopeConfig | null): number {
  const raw = Number(scope?.max_requests ?? process.env.PI_BUGHUNT_MAX_REQUESTS ?? DEFAULT_MAX_REQUESTS);
  if (!Number.isFinite(raw) || raw <= 0) return DEFAULT_MAX_REQUESTS;
  return Math.min(HARD_MAX_REQUESTS, Math.floor(raw));
}

export function minIntervalMs(scope: ScopeConfig | null): number {
  const raw = Number(scope?.min_interval_ms ?? process.env.PI_BUGHUNT_MIN_INTERVAL_MS ?? MIN_INTERVAL_MS);
  if (!Number.isFinite(raw)) return MIN_INTERVAL_MS;
  return Math.max(MIN_INTERVAL_MS, Math.floor(raw));
}

export function currentCheckId(scope?: ScopeConfig | null): string {
  const fromCtx = cellContext.getStore()?.cellId;
  const s = scope ?? loadScope();
  return String(fromCtx ?? process.env.PI_BUGHUNT_CELL ?? s?.cell_id ?? "default");
}

/** Directory where this worker writes evidence files. Always inside the run's evidence root. */
export function evidenceDirFor(scope?: ScopeConfig | null): string {
  const fromCtx = cellContext.getStore()?.evidenceDir;
  if (fromCtx && fromCtx.trim()) return path.resolve(fromCtx.trim());
  const s = scope ?? loadScope();
  if (s?.evidence_dir && s.evidence_dir.trim()) return path.resolve(s.evidence_dir.trim());
  if (process.env.PI_BUGHUNT_EVIDENCE && process.env.PI_BUGHUNT_EVIDENCE.trim()) return path.resolve(process.env.PI_BUGHUNT_EVIDENCE.trim());
  const run = s?.run_id ?? "unknown";
  return path.join(stateDir(), "evidence", `run-${run}`, `cell-${currentCheckId(s)}`);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export interface Reservation {
  ok: boolean;
  reason?: string;
  host?: string;
  url?: string;
  used?: number;
  /** Place of this request in the check, for the evidence file name. */
  seq?: number;
  cap?: number;
  waited_ms?: number;
  /** Call when the answer is in: the next request to this host starts only then. */
  release?: () => void;
}

/**
 * Checks scope, per-check cap and spacing, then reserves one request slot. Requests to one host go
 * one after another with >= 2 s between them, whichever worker sends them. With `hold`, the slot
 * stays taken until release() is called.
 */
export async function reserveRequest(rawUrl: string, scope: ScopeConfig | null = loadScope(), opts: { hold?: boolean; checkId?: string; counter?: string; cap?: number; interval?: number } = {}): Promise<Reservation> {
  const decision = checkUrl(rawUrl, scope);
  const host = decision.host;
  if (!decision.allowed) return { ok: false, reason: decision.reason, host };
  const state = guardState();
  const seqId = opts.checkId ?? currentCheckId(scope);
  const checkId = opts.counter ?? seqId;
  const cap = opts.cap ?? requestCap(scope);
  const interval = opts.interval ?? minIntervalMs(scope);
  const refuse = (): string | undefined => {
    if ((state.counts[checkId] ?? 0) >= cap) return `per-check request cap reached (${cap} requests for check ${checkId})`;
    const until = state.hostPausedUntil[host] ?? 0;
    if (until > Date.now()) (state.pausedChecks ??= {})[seqId] = true;
    if (until > Date.now()) return `${host} stopped answering normally; it is left alone until ${new Date(until).toISOString()}. Record BLOCKED`;
    return undefined;
  };
  const early = refuse();
  if (early) return { ok: false, reason: early, host };

  const before = state.hostTail[host] ?? Promise.resolve();
  let release: () => void = () => {};
  state.hostTail[host] = new Promise<void>((resolve) => (release = resolve));
  const asked = Date.now();
  await before;
  const wait = Math.max(0, (state.hostAt[host] ?? 0) + interval - Date.now());
  if (wait > 0) await sleep(wait);
  const late = refuse();
  if (late) {
    release();
    return { ok: false, reason: late, host };
  }
  state.hostAt[host] = Date.now();
  state.counts[checkId] = (state.counts[checkId] ?? 0) + 1;
  const seq = opts.counter?.endsWith(":scripts") ? undefined : (state.seq[seqId] = (state.seq[seqId] ?? 0) + 1);
  if (!opts.hold) release();
  return { ok: true, host, url: decision.url, used: state.counts[checkId], seq, cap, waited_ms: Date.now() - asked, release };
}

/** Requests that went out on the slot of another one: they count, without a wait of their own. */
export function countMore(n: number, checkId = currentCheckId()): void {
  const s = guardState();
  s.counts[checkId] = (s.counts[checkId] ?? 0) + Math.max(0, n);
}

export function requestsUsed(checkId?: string): number {
  return guardState().counts[checkId || currentCheckId()] ?? 0;
}

export function resetCounters(): void {
  g.__PI_BUGHUNT_GUARD__ = newGuard();
}

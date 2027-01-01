import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { cookieHeader, jarCookies, seedJar, sessionFor, setJar, type Account } from "./accounts.ts";
import { checkSafety, learnOwnIds } from "./safety.ts";
import { checkUrl, noteHostResult, reserveRequest, stateDir, type ScopeConfig, signinHosts } from "./scope.ts";
import { expandHome, researchHeader, settings } from "./settings.ts";

/**
 * A hidden Chrome for one check and one account, driven through Interceptor (open, read, act).
 *
 * It is never the operator's own Chrome: each one is a separate process with its own profile. Every
 * request it makes, also those of the page's scripts, stops here first (DevTools `Fetch`): scope,
 * object ids, changes, pacing and the cap are the same as for the `http` tool, and the exchange is
 * saved in the same format, so proof.ts can read it. Names outside the scope do not even resolve.
 */
export const ATTACKER_HOST = "attacker.test";
export const BROWSER_CAP = 40;
const SCRIPT_CAP = 60;
const THIRD_PARTY_CAP = 40;
const SLOTS = 8;
const MAX_BODY = 200_000;
export const HOST_TROUBLE = /^(?:TimedOut|Connection\w*|AddressUnreachable|NameNotResolved)$/;
/** Read on each use: another hunt can have another one (setting browser.interceptor). */
const interceptor = (): string => process.env.PI_BUGHUNT_INTERCEPTOR || expandHome(settings().browser?.interceptor || "/usr/local/bin/interceptor");
const EXTENSION = process.env.PI_BUGHUNT_INTERCEPTOR_EXTENSION || "/Library/Application Support/Interceptor/extension";
const HOME_DIR = path.join(stateDir(), "browser");

export interface Owner {
  scope: ScopeConfig;
  checkId: string;
  evidenceDir: string;
  /** The worker's folder: page scripts are saved here for the `files` tool. */
  cwd: string;
  /** "guest" when there is no account. */
  name: string;
  account?: Account;
  accounts: Account[];
  jarKey: string;
}

interface Fired {
  type: string;
  message: string;
  url: string;
  in_scope: boolean;
}

interface Pending {
  release?: () => void;
  timer?: NodeJS.Timeout;
  file?: string;
  foreign: string[];
  request: { method: string; url: string; headers: Record<string, string>; body: string | null };
  script: boolean;
}

interface PageTarget {
  id: string;
  session: string;
  url: string;
  opener: boolean;
}

const g = globalThis as typeof globalThis & {
  __PI_BUGHUNT_BROWSERS__?: Map<string, Promise<Browser>>;
  __PI_BUGHUNT_LAUNCH__?: Promise<unknown>;
  __PI_BUGHUNT_CHROMES__?: Set<ChildProcess>;
  __PI_BUGHUNT_CDN__?: Map<string, { type: string; body: Buffer; cors: string }>;
};
const open: Map<string, Promise<Browser>> = (g.__PI_BUGHUNT_BROWSERS__ ??= new Map());
/** Every Chrome we started and that still runs. */
export const running: Set<ChildProcess> = (g.__PI_BUGHUNT_CHROMES__ ??= new Set());
const cdn = (g.__PI_BUGHUNT_CDN__ ??= new Map());

/** Google's Chrome for Testing: the normal Chrome no longer loads an extension from a folder. */
export function chromePath(): string | undefined {
  if (process.env.PI_BUGHUNT_CHROME) return process.env.PI_BUGHUNT_CHROME;
  const root = path.join(os.homedir(), "Library", "Caches", "ms-playwright");
  try {
    return fs
      .readdirSync(root)
      .filter((d) => /^chromium-\d+$/.test(d))
      .sort((a, b) => Number(b.slice(9)) - Number(a.slice(9)))
      .flatMap((d) => ["chrome-mac-arm64", "chrome-mac"].map((x) => path.join(root, d, x, "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing")))
      .find((p) => fs.existsSync(p));
  } catch {
    return undefined;
  }
}

/** Why there is no browser here, or undefined when there is one. */
export function browserMissing(): string | undefined {
  if (!fs.existsSync(interceptor())) return `Interceptor is not installed (${interceptor()})`;
  if (!fs.existsSync(path.join(EXTENSION, "manifest.json"))) return `Interceptor's extension folder is missing (${EXTENSION})`;
  if (!chromePath()) return "Chrome for Testing is missing; install it with: npx playwright install chromium";
  return undefined;
}

function runInterceptor(args: string[], timeoutMs = 30_000): Promise<{ code: number; text: string }> {
  return new Promise((resolve) => {
    const p = spawn(interceptor(), args, { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, INTERCEPTOR_TEXT_MAX_CHARS: "8000", INTERCEPTOR_TREE_MAX_CHARS: "8000" } });
    let text = "";
    const add = (d: Buffer) => {
      if (text.length < 60_000) text += d.toString();
    };
    p.stdout.on("data", add);
    p.stderr.on("data", add);
    const t = setTimeout(() => p.kill("SIGKILL"), timeoutMs);
    p.once("error", (e) => (clearTimeout(t), resolve({ code: 127, text: e.message })));
    p.once("close", (code) => (clearTimeout(t), resolve({ code: code ?? 1, text: text.trim() })));
  });
}

async function contexts(): Promise<string[]> {
  const r = await runInterceptor(["contexts"], 10_000);
  return r.code === 0 ? r.text.split(/\s+/).filter((x) => /^[\w-]{8,}$/.test(x)) : [];
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Take a free profile folder and empty it; Interceptor's own settings stay, so its id stays the same. */
function takeSlot(): { dir: string; free: () => void } {
  fs.mkdirSync(HOME_DIR, { recursive: true, mode: 0o700 });
  for (let n = 1; n <= SLOTS; n++) {
    const lock = path.join(HOME_DIR, `slot-${n}.lock`);
    for (let again = 0; again < 2; again++) {
      try {
        fs.writeFileSync(lock, String(process.pid), { flag: "wx" });
        const dir = path.join(HOME_DIR, `slot-${n}`);
        const profile = path.join(dir, "Default");
        if (fs.existsSync(profile)) for (const f of fs.readdirSync(profile)) if (!/^(Local Extension Settings|Extension|Preferences|Secure Preferences)/.test(f)) fs.rmSync(path.join(profile, f), { recursive: true, force: true });
        return { dir, free: () => fs.rmSync(lock, { force: true }) };
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
        const pid = Number(fs.readFileSync(lock, "utf8"));
        try {
          process.kill(pid, 0);
          break;
        } catch {
          fs.rmSync(lock, { force: true });
        }
      }
    }
  }
  throw new Error(`all ${SLOTS} browsers are in use`);
}

function isPrivate(ip: string): boolean {
  if (net.isIPv6(ip)) return !/^[23]/.test(ip);
  const [a, b] = ip.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b < 128);
}

/** A library a page needs from a public CDN. Fetched here, without cookies, so Chrome itself never leaves the scope. */
async function fromCdn(url: string): Promise<{ type: string; body: Buffer; cors: string } | undefined> {
  if (cdn.has(url)) return cdn.get(url);
  let at = url;
  for (let hop = 0; hop < 4; hop++) {
    const u = new URL(at);
    if (u.protocol !== "https:" || net.isIP(u.hostname.replace(/^\[|\]$/g, ""))) return undefined;
    const ips = await dns.lookup(u.hostname, { all: true }).catch(() => []);
    if (!ips.length || ips.some((x) => isPrivate(x.address))) return undefined;
    const res = await fetch(at, { redirect: "manual", signal: AbortSignal.timeout(10_000) }).catch(() => undefined);
    if (!res) return undefined;
    const to = res.headers.get("location");
    if (to && res.status >= 300 && res.status < 400) {
      at = new URL(to, at).toString();
      continue;
    }
    const type = res.headers.get("content-type") ?? "";
    if (!res.ok || !/javascript|css/i.test(type)) return undefined;
    const body = Buffer.from(await res.arrayBuffer());
    if (body.length > 5_000_000) return undefined;
    const hit = { type, body, cors: res.headers.get("access-control-allow-origin") ?? "" };
    cdn.set(url, hit);
    return hit;
  }
  return undefined;
}

export class Browser {
  owner: Owner;
  context = "";
  private proc: ChildProcess;
  private slot: { dir: string; free: () => void };
  private nextId = 0;
  private waiting = new Map<number, { ok: (v: any) => void; no: (e: Error) => void }>();
  private buffer = "";
  private pages: PageTarget[] = [];
  /** Service workers of extensions in this Chrome; only Interceptor is loaded. */
  private workers = new Set<string>();
  private pending = new Map<string, Pending>();
  private busy = 0;
  private lastActivity = Date.now();
  private scripts = 0;
  private outside = 0;
  private cookiesSent = "";
  private attackerHtml = "";
  private queue: Promise<unknown> = Promise.resolve();
  dead = false;
  /** Filled while a command runs. */
  fired: Fired[] = [];
  blocked: string[] = [];
  saved: string[] = [];
  scriptUsed = false;

  constructor(owner: Owner, proc: ChildProcess, slot: { dir: string; free: () => void }) {
    this.owner = owner;
    this.proc = proc;
    this.slot = slot;
    (proc.stdio[4] as NodeJS.ReadableStream).on("data", (d: Buffer) => this.onData(d));
    (proc.stdio[3] as NodeJS.WritableStream).on("error", () => {});
    proc.once("exit", () => {
      this.dead = true;
      for (const w of this.waiting.values()) w.no(new Error("the browser closed"));
      for (const p of this.pending.values()) this.done(p);
      this.waiting.clear();
      this.pending.clear();
      slot.free();
    });
  }

  send(method: string, params: Record<string, unknown> = {}, sessionId?: string): Promise<any> {
    if (this.dead) return Promise.reject(new Error("the browser closed"));
    return new Promise((ok, no) => {
      const id = ++this.nextId;
      this.waiting.set(id, { ok, no });
      (this.proc.stdio[3] as NodeJS.WritableStream).write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
    });
  }

  private decoder = new TextDecoder();
  private onData(d: Buffer): void {
    this.buffer += this.decoder.decode(d, { stream: true });
    let end: number;
    while ((end = this.buffer.indexOf("\0")) >= 0) {
      const m = JSON.parse(this.buffer.slice(0, end));
      this.buffer = this.buffer.slice(end + 1);
      if (m.id) {
        const w = this.waiting.get(m.id);
        this.waiting.delete(m.id);
        if (m.error) w?.no(new Error(m.error.message));
        else w?.ok(m.result);
      } else this.onEvent(m.method, m.params, m.sessionId);
    }
  }

  private onEvent(method: string, p: any, session?: string): void {
    if (method === "Fetch.requestPaused") {
      this.busy++;
      this.lastActivity = Date.now();
      const answer = p.responseStatusCode !== undefined || p.responseErrorReason !== undefined;
      void (answer ? this.onResponse(p) : this.onRequest(p))
        .catch(async (e) => {
          this.blocked.push(`${p.request.method} ${p.request.url.slice(0, 120)}: ${e instanceof Error ? e.message : e}`);
          await this.send("Fetch.failRequest", { requestId: p.requestId, errorReason: "Failed" }).catch(() => {});
        })
        .finally(() => {
          this.busy--;
          this.lastActivity = Date.now();
        });
    } else if (method === "Target.attachedToTarget") {
      void this.onTarget(p);
    } else if (method === "Target.targetInfoChanged") {
      const t = this.pages.find((x) => x.id === p.targetInfo.targetId);
      if (t) t.url = p.targetInfo.url;
    } else if (method === "Target.targetDestroyed") {
      this.pages = this.pages.filter((x) => x.id !== p.targetId);
    } else if (method === "Page.javascriptDialogOpening") {
      this.note(p.type, p.message, p.url);
      void this.send("Page.handleJavaScriptDialog", { accept: true }, session).catch(() => {});
    } else if (method === "Runtime.consoleAPICalled") {
      const frame = p.stackTrace?.callFrames?.[0]?.url ?? "";
      this.note(`console.${p.type}`, (p.args ?? []).map((a: any) => String(a.value ?? a.description ?? "")).join(" "), frame);
    }
  }

  private note(type: string, message: string, url: string): void {
    if (this.fired.length < 60) this.fired.push({ type, message: String(message).slice(0, 500), url, in_scope: checkUrl(url, this.owner.scope).allowed });
  }

  private async onTarget(p: any): Promise<void> {
    const { targetInfo: t, sessionId: s } = p;
    if (t.type === "service_worker" && /^chrome-extension:/.test(t.url)) this.workers.add(s);
    if (t.type === "page") this.pages.push({ id: t.targetId, session: s, url: t.url, opener: Boolean(t.openerId) });
    if (!/^chrome-extension:/.test(t.url)) {
      await Promise.all([
        this.send("Page.enable", {}, s).catch(() => {}),
        this.send("Runtime.enable", {}, s).catch(() => {}),
        this.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, s).catch(() => {}),
      ]);
    }
    await this.send("Runtime.runIfWaitingForDebugger", {}, s).catch(() => {});
  }

  private fail(p: any, reason: string): Promise<unknown> {
    const line = `${p.request.method} ${p.request.url.slice(0, 160)}: ${reason}`;
    if (!this.blocked.includes(line) && this.blocked.length < 30) this.blocked.push(line);
    return this.send("Fetch.failRequest", { requestId: p.requestId, errorReason: "BlockedByClient" });
  }

  private async onRequest(p: any): Promise<void> {
    const url: string = p.request.url;
    const method: string = p.request.method;
    const kind: string = p.resourceType;
    const { scope, accounts, account, checkId } = this.owner;
    if (!/^(https?|wss?):/i.test(url)) return void (await this.send("Fetch.continueRequest", { requestId: p.requestId }));
    const u = new URL(url);
    if (u.hostname === ATTACKER_HOST) {
      const page = kind === "Document";
      return void (await this.send("Fetch.fulfillRequest", { requestId: p.requestId, responseCode: page ? 200 : 404, responseHeaders: [{ name: "Content-Type", value: "text/html; charset=utf-8" }], body: Buffer.from(page ? this.attackerHtml : "").toString("base64") }));
    }
    const inScope = checkUrl(url, scope);
    const code = (kind === "Script" || kind === "Stylesheet") && method === "GET";
    if (!inScope.allowed) {
      if (!code || this.outside >= THIRD_PARTY_CAP) return void (await this.fail(p, inScope.reason));
      this.outside++;
      const hit = await fromCdn(url);
      if (!hit) return void (await this.fail(p, `${inScope.reason}; and it is not a public script or stylesheet`));
      const headers = [{ name: "Content-Type", value: hit.type }];
      if (hit.cors) headers.push({ name: "Access-Control-Allow-Origin", value: hit.cors });
      return void (await this.send("Fetch.fulfillRequest", { requestId: p.requestId, responseCode: 200, responseHeaders: headers, body: hit.body.toString("base64") }));
    }
    if (["Image", "Font", "Media", "Ping", "Prefetch"].includes(kind) || /\/favicon\.ico$/.test(u.pathname)) {
      // Not needed for a test, so the host is spared them. No line in the report.
      return void (await this.send("Fetch.failRequest", { requestId: p.requestId, errorReason: "BlockedByClient" }));
    }
    let body: string | null = p.request.postData ?? null;
    if (p.request.hasPostData && body === null) {
      const parts = (p.request.postDataEntries ?? []) as Array<{ bytes?: string }>;
      if (!parts.length || parts.some((x) => x.bytes === undefined)) return void (await this.fail(p, "its body cannot be checked; send it with the http tool"));
      body = Buffer.concat(parts.map((x) => Buffer.from(x.bytes!, "base64"))).toString("utf8");
    }
    const headers: Record<string, string> = { ...p.request.headers, [researchHeader().name]: researchHeader().value };
    if (!code && method !== "OPTIONS") {
      const given = new Set(Object.keys(headers).map((k) => k.toLowerCase()));
      for (const [k, v] of Object.entries(sessionFor(account, u.hostname)?.headers ?? {})) if (!given.has(k.toLowerCase())) headers[k] = v;
    }
    const safety = checkSafety({ method, url, headers: p.request.headers, body, account: account?.name }, scope, accounts, checkId);
    if (!safety.ok) return void (await this.fail(p, safety.reason ?? "not allowed"));
    if (code && ++this.scripts > SCRIPT_CAP) return void (await this.fail(p, `more than ${SCRIPT_CAP} script files in one check`));
    if (!code) await this.pullCookies();
    const cookie = cookieHeader(this.owner.jarKey, url);
    const slot = await reserveRequest(url, scope, { hold: true, ...(code ? { counter: `${checkId}:scripts`, cap: SCRIPT_CAP, interval: 1000 } : { counter: `${checkId}:browser`, cap: BROWSER_CAP }), checkId });
    if (!slot.ok) return void (await this.fail(p, slot.reason ?? "not allowed"));
    const entry: Pending = {
      release: slot.release,
      foreign: safety.foreign,
      script: code,
      request: { method, url, headers: { ...headers, ...(cookie ? { Cookie: cookie } : {}) }, body },
      file: code ? undefined : path.join(this.owner.evidenceDir, `http-${String(slot.seq).padStart(2, "0")}-${method}-${new Date().toISOString().replace(/[:.]/g, "-")}.json`),
    };
    // A page can drop a request without telling us; the host's queue must not hang on it.
    entry.timer = setTimeout(() => {
      // That says nothing about the host: most often the page went on without the answer.
      this.pending.delete(p.requestId);
      this.done(entry);
    }, 30_000);
    this.pending.set(p.requestId, entry);
    this.lastActivity = Date.now();
    await this.send("Fetch.continueRequest", { requestId: p.requestId, headers: Object.entries(headers).map(([name, value]) => ({ name, value: String(value) })) });
  }

  private done(e: Pending): void {
    clearTimeout(e.timer);
    e.release?.();
    e.release = undefined;
  }

  private async onResponse(p: any): Promise<void> {
    const entry = this.pending.get(p.requestId);
    this.pending.delete(p.requestId);
    try {
      if (entry) await this.save(p, entry);
    } finally {
      if (entry) this.done(entry);
      await this.send("Fetch.continueRequest", { requestId: p.requestId }).catch(() => {});
    }
  }

  private async save(p: any, e: Pending): Promise<void> {
    const url = new URL(e.request.url);
    const status: number = p.responseStatusCode ?? 0;
    const error: string | null = p.responseErrorReason ?? null;
    // A request that the page or the browser broke off is no sign of a host in trouble.
    if (!error || HOST_TROUBLE.test(error)) noteHostResult(url.hostname, !error && status !== 429 && status !== 503);
    const headers: Record<string, string> = {};
    for (const h of p.responseHeaders ?? []) headers[h.name.toLowerCase()] = headers[h.name.toLowerCase()] ? `${headers[h.name.toLowerCase()]}\n${h.value}` : h.value;
    let raw = Buffer.alloc(0);
    if (!error && !(status >= 300 && status < 400) && !/event-stream/i.test(headers["content-type"] ?? "")) {
      const b = await this.send("Fetch.getResponseBody", { requestId: p.requestId }).catch(() => undefined);
      if (b) raw = Buffer.from(b.body, b.base64Encoded ? "base64" : "utf8");
    }
    const text = raw.subarray(0, MAX_BODY).toString("utf8");
    if (!error) learnOwnIds(url.hostname, { method: e.request.method, url: e.request.url, account: this.owner.account?.name }, e.foreign, text, headers["location"]);
    if (raw.length) {
      const dir = path.join(this.owner.cwd, "bodies");
      fs.mkdirSync(dir, { recursive: true });
      const name = `${e.script ? "script" : "page"}-${createHash("sha1").update(e.request.url).digest("hex").slice(0, 6)}-${(url.pathname.split("/").pop() || "index").replace(/[^\w.-]/g, "_").slice(0, 60)}`;
      fs.writeFileSync(path.join(dir, /\.\w+$/.test(name) ? name : `${name}.txt`), e.script ? raw : text, { mode: 0o600 });
    }
    if (!e.file) return;
    fs.mkdirSync(this.owner.evidenceDir, { recursive: true });
    fs.writeFileSync(
      e.file,
      `${JSON.stringify(
        {
          at: new Date().toISOString(),
          check: this.owner.checkId,
          via: "browser",
          request: { ...e.request, account: this.owner.account?.name ?? null },
          response: error ? null : { status, headers, bytes: raw.length, truncated: raw.length > MAX_BODY, sha256: createHash("sha256").update(raw).digest("hex"), body: text },
          error,
        },
        null,
        2,
      )}\n`,
      { mode: 0o600 },
    );
    this.saved.push(`${e.request.method} ${e.request.url.slice(0, 160)} -> ${error ?? status} (${raw.length} bytes) ${path.basename(e.file)}`);
  }

  /** Wait until nothing has been on its way for a moment. */
  private async idle(quiet = 900, max = 90_000): Promise<void> {
    const end = Date.now() + max;
    while (!this.dead && Date.now() < end) {
      if (!this.busy && !this.pending.size && Date.now() - this.lastActivity >= quiet) return;
      await sleep(100);
    }
  }

  private async syncCookies(): Promise<void> {
    seedJar(this.owner.jarKey, this.owner.account);
    const list = jarCookies(this.owner.jarKey);
    const now = JSON.stringify(list);
    if (now === this.cookiesSent) return;
    this.cookiesSent = now;
    await this.send("Storage.setCookies", {
      cookies: list.map((c) => ({ name: c.name, value: c.value, path: c.path, ...(c.hostOnly ? { url: `${!/^(127\.|localhost)/.test(c.domain) ? "https" : "http"}://${c.domain}${c.path}` } : { domain: `.${c.domain}` }) })),
    }).catch((e) => this.blocked.push(`cookies: ${e.message}`));
  }

  /** The browser's cookies become the account's, so http continues the same session. */
  private async pullCookies(): Promise<void> {
    const r = await this.send("Storage.getCookies").catch(() => undefined);
    if (!r) return;
    const mine = (r.cookies as any[]).filter((c) => checkUrl(`https://${c.domain.replace(/^\./, "")}/`, this.owner.scope).allowed || this.owner.scope.in_scope.some((s) => s.replace(/^\*\./, "") === c.domain.replace(/^\./, "")));
    setJar(this.owner.jarKey, mine.map((c) => ({ name: c.name, value: c.value, domain: c.domain.replace(/^\./, ""), hostOnly: !c.domain.startsWith("."), path: c.path })));
    this.cookiesSent = JSON.stringify(jarCookies(this.owner.jarKey));
  }

  current(): PageTarget | undefined {
    return [...this.pages].reverse().find((p) => !p.opener && /^https?:/.test(p.url)) ?? undefined;
  }

  /** One command at a time, each with a clean report. */
  command<T>(owner: Owner, fn: () => Promise<T>): Promise<T> {
    const next = this.queue.then(async () => {
      this.owner = owner;
      this.fired = [];
      this.blocked = [];
      this.saved = [];
      await this.syncCookies();
      try {
        return await fn();
      } finally {
        await this.pullCookies();
      }
    });
    this.queue = next.catch(() => {});
    return next;
  }

  async cli(args: string[]): Promise<{ code: number; text: string }> {
    const r = await runInterceptor(["--context", this.context, "--group", "pi", ...args]);
    // Interceptor's advice is about its own commands, which a worker does not have.
    return { code: r.code, text: r.text.replace(/^(?:hint:.*|\(same page: refs.*|--- changes ---\n\(no earlier read.*)$/gm, "").replace(/^error: tree: content script unavailable.*$/m, "(this page could not be loaded)").trim() };
  }

  async goto(url: string, opts: { html?: string; fresh?: boolean } = {}): Promise<{ code: number; text: string }> {
    this.attackerHtml = opts.html ?? "";
    const r = await this.cli(["open", url, "--no-wait", opts.fresh ? "--no-reuse" : "--reuse"]);
    await sleep(300);
    await this.idle();
    return r;
  }

  async settle(): Promise<void> {
    await this.idle();
  }

  async evaluate(code: string): Promise<string> {
    const page = this.current();
    if (!page) throw new Error("no page is open; use open first");
    this.scriptUsed = true;
    const r = await this.send("Runtime.evaluate", { expression: code, awaitPromise: true, returnByValue: true, userGesture: true, timeout: 15_000 }, page.session);
    await this.idle();
    if (r.exceptionDetails) return `Error: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`;
    return typeof r.result?.value === "string" ? r.result.value : (JSON.stringify(r.result?.value) ?? String(r.result?.description ?? "undefined"));
  }

  async screenshot(file: string): Promise<void> {
    const page = this.current();
    if (!page) throw new Error("no page is open; use open first");
    const r = await this.send("Page.captureScreenshot", { format: "png" }, page.session);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, Buffer.from(r.data, "base64"), { mode: 0o600 });
  }

  /** Interceptor's id, asked from this very Chrome. Guessing it from the list could name someone else's browser. */
  async ownContext(): Promise<string> {
    for (const s of this.workers) {
      const r = await this.send("Runtime.evaluate", { expression: 'chrome.storage.local.get("contextId").then((x) => String(x.contextId ?? ""))', awaitPromise: true, returnByValue: true }, s).catch(() => undefined);
      if (r?.result?.value) return String(r.result.value);
    }
    return "";
  }

  async start(): Promise<void> {
    await this.send("Fetch.enable", { patterns: [{ urlPattern: "*", requestStage: "Request" }, { urlPattern: "*", requestStage: "Response" }] });
    await this.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
    await this.send("Target.setDiscoverTargets", { discover: true });
    await this.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
  }

  async close(): Promise<void> {
    if (this.dead) return;
    const gone = new Promise<void>((r) => this.proc.once("exit", () => r()));
    void this.send("Browser.close").catch(() => {});
    const t = setTimeout(() => this.proc.kill("SIGKILL"), 4000);
    await gone;
    clearTimeout(t);
  }
}

/** The local port Interceptor's daemon listens on; it is not always the default one. */
function interceptorPort(): string {
  const r = spawnSync("lsof", ["-a", "-c", "intercept", "-nP", "-iTCP", "-sTCP:LISTEN"], { encoding: "utf8", timeout: 5000 });
  return /127\.0\.0\.1:(\d+)/.exec(r.stdout ?? "")?.[1] ?? "19222";
}

async function launch(owner: Owner): Promise<Browser> {
  const missing = browserMissing();
  if (missing) throw new Error(missing);
  const slot = takeSlot();
  const names = [...owner.scope.in_scope, ...(owner.scope.allow?.signup ? signinHosts(owner.scope) : [])].map((r) => r.replace(/^[a-z]+:\/\//i, "").split("/")[0].split(":")[0]).filter((r) => /^[\w.*-]+$/.test(r));
  const port = interceptorPort();
  const proc = spawn(
    chromePath()!,
    [
      "--headless=new",
      `--user-data-dir=${slot.dir}`,
      "--remote-debugging-pipe",
      `--disable-extensions-except=${EXTENSION}`,
      `--load-extension=${EXTENSION}`,
      // Only the scope resolves, plus the one local port where Interceptor's daemon listens.
      `--host-resolver-rules=MAP 127.0.0.1:${port} 127.0.0.1:${port} , MAP * ~NOTFOUND , ${names.map((n) => `EXCLUDE ${n}`).join(" , ")}`,
      "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-sync",
      "--disable-quic",
      "--dns-prefetch-disable",
      // Only for the practice server on 127.0.0.1; a real target is a public address anyway.
      "--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessChecks,BlockInsecurePrivateNetworkRequests",
      "--no-pings",
      "--use-mock-keychain",
      "--password-store=basic",
      "--window-size=1280,900",
      "about:blank",
    ],
    { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] },
  );
  const b = new Browser(owner, proc, slot);
  running.add(proc);
  proc.once("exit", () => running.delete(proc));
  try {
    await b.start();
    const version = await b.send("Browser.getVersion");
    void version;
    for (let i = 0; i < 80 && !b.context && !b.dead; i++) {
      await sleep(250);
      const id = await b.ownContext();
      if (id && (await contexts()).includes(id)) b.context = id;
    }
    if (!b.context) throw new Error("Interceptor did not connect to the hidden browser within 20 s");
    return b;
  } catch (e) {
    await b.close().catch(() => {});
    throw e;
  }
}

/** The browser of this check and account; started on first use. */
export async function browserFor(owner: Owner): Promise<Browser> {
  const key = `${owner.scope.run_id ?? 0}:${owner.checkId}:${owner.name}`;
  const current = open.get(key);
  const have = await current?.catch(() => undefined);
  if (have && !have.dead) return have;
  // Another call may have started one while we waited; two would leave a browser that nobody closes.
  if (open.get(key) !== current) return browserFor(owner);
  // One start at a time: they share the slots and the machine.
  const start = (g.__PI_BUGHUNT_LAUNCH__ ?? Promise.resolve()).catch(() => {}).then(() => launch(owner));
  g.__PI_BUGHUNT_LAUNCH__ = start.catch(() => {});
  open.set(key, start);
  return start;
}

/** Last resort when the command ends: a browser that is left over would keep it alive. */
export function killBrowsers(): number {
  const n = running.size;
  for (const p of running) p.kill("SIGKILL");
  running.clear();
  return n;
}

/** Close every hidden browser of this process: the chat moves to another hunt. */
export async function closeAllBrowsers(): Promise<void> {
  const all = [...open.values()];
  open.clear();
  await Promise.all(all.map(async (b) => (await b.catch(() => undefined))?.close()));
}

/** Close the browsers of a check that has ended. */
export async function closeBrowsers(scope: ScopeConfig, checkId: string | number): Promise<void> {
  const prefix = `${scope.run_id ?? 0}:${checkId}:`;
  await Promise.all(
    [...open.entries()]
      .filter(([k]) => k.startsWith(prefix))
      .map(async ([k, b]) => {
        open.delete(k);
        await (await b.catch(() => undefined))?.close();
      }),
  );
}

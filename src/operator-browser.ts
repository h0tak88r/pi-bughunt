import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Owner } from "./browser.ts";
import { checkUrl, stateDir } from "./scope.ts";
import { expandHome, settings } from "./settings.ts";

/**
 * The operator's own Chrome, linked through Interceptor (see `interceptor contexts`).
 *
 * Unlike the hidden browser, these requests cannot be stopped one by one by DevTools: so this driver
 * checks each address before it opens a page and before it types or runs a script on one, keeps its
 * tabs in its own group ("pibughunt"), and never uses the operator's other tabs. It is slower and
 * weaker than the hidden browser and is only for pages that need the real browser (sign-up behind a
 * bot check, a captcha that the operator may enter in the same window).
 */
/** Read on each use: another hunt can have another one (setting browser.interceptor). */
const interceptor = (): string => process.env.PI_BUGHUNT_INTERCEPTOR || expandHome(settings().browser?.interceptor || "/usr/local/bin/interceptor");
export const OPERATOR_GROUP = process.env.PI_BUGHUNT_OPERATOR_GROUP || "pibughunt";

function runCli(args: string[], timeoutMs = 60_000): Promise<{ code: number; text: string }> {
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

/** A connected real browser: the one named in the settings, else the first (or the only) connected one. */
export async function operatorContext(): Promise<string | undefined> {
  const wanted = String(settings().browser?.operator_context ?? "").trim();
  const r = await runCli(["contexts"], 10_000);
  const ids = r.text.split(/\s+/).filter((x) => /^[\w-]{8,}$/.test(x));
  if (!ids.length) return undefined;
  return wanted && ids.includes(wanted) ? wanted : ids[0];
}

/** Every Chrome that is linked now: one per profile with the Interceptor extension. */
export async function operatorContexts(): Promise<string[]> {
  return (await runCli(["contexts"], 10_000)).text.split(/\s+/).filter((x) => /^[\w-]{8,}$/.test(x));
}

/** What a linked Chrome shows on a host: to see who is signed in there. */
export async function pageTextIn(context: string, url: string): Promise<string> {
  const on = ["--context", context, "--group", OPERATOR_GROUP];
  const tab = /"tabId"\s*:\s*(\d+)/.exec((await runCli([...on, "tab", "new", url], 30_000)).text)?.[1];
  if (!tab) return "";
  await sleep(5000);
  const r = await runCli([...on, "--tab", tab, "eval", "location.href+' '+document.body.innerText.slice(0,400)", "--main"], 20_000);
  return r.text;
}

export async function operatorMissing(): Promise<string | undefined> {
  if (!fs.existsSync(interceptor())) return `Interceptor is not installed (${interceptor()})`;
  const ctx = await operatorContext();
  if (!ctx) return "no real Chrome is linked: open Chrome with the Interceptor extension, or set browser.operator_context in the settings";
  return undefined;
}

export interface OperatorPage {
  id: string;
  session: string;
  url: string;
  opener: boolean;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Contexts whose pibughunt tab group already lives in its own background window. */
const backgroundMoved = new Set<string>();

/** Where the id of the background window we made for each context is kept, so a new process reuses it. */
function windowFile(): string {
  return path.join(stateDir(), "operator-window.json");
}

function knownWindow(context: string): number | undefined {
  try {
    const j = JSON.parse(fs.readFileSync(windowFile(), "utf8")) as Record<string, number>;
    return Number(j[context]) || undefined;
  } catch {
    return undefined;
  }
}

function rememberWindow(context: string, windowId: number): void {
  let j: Record<string, number> = {};
  try {
    j = JSON.parse(fs.readFileSync(windowFile(), "utf8")) as Record<string, number>;
  } catch {
    /* first time */
  }
  j[context] = windowId;
  try {
    fs.mkdirSync(path.dirname(windowFile()), { recursive: true });
    fs.writeFileSync(windowFile(), `${JSON.stringify(j, null, 2)}\n`, { mode: 0o600 });
  } catch {
    /* only a cache */
  }
}

async function windowStillOpen(context: string, windowId: number): Promise<boolean> {
  const r = await runCli(["--context", context, "--group", OPERATOR_GROUP, "window", "list"], 20_000);
  const i = r.text.indexOf("[");
  const j = r.text.lastIndexOf("]");
  if (i < 0 || j <= i) return false;
  try {
    const list = JSON.parse(r.text.slice(i, j + 1)) as Array<{ id?: number }>;
    return list.some((w) => Number(w.id) === windowId);
  } catch {
    return false;
  }
}

export class OperatorBrowser {
  owner: Owner;
  context: string;
  dead = false;
  scriptUsed = false;
  fired: Array<{ type: string; message: string; url: string; in_scope: boolean }> = [];
  blocked: string[] = [];
  saved: string[] = [];
  private url = "";
  /** The tab of this agent. */
  private tab = "";
  private queue: Promise<unknown> = Promise.resolve();

  constructor(owner: Owner, context: string) {
    this.owner = owner;
    this.context = context;
  }

  current(): OperatorPage | undefined {
    return this.url ? { id: "operator", session: "", url: this.url, opener: false } : undefined;
  }

  command<T>(owner: Owner, fn: () => Promise<T>): Promise<T> {
    const next = this.queue.then(async () => {
      this.owner = owner;
      this.fired = [];
      this.blocked = [];
      this.saved = [];
      return await fn();
    });
    this.queue = next.catch(() => {});
    return next;
  }

  async cli(args: string[]): Promise<{ code: number; text: string }> {
    // Every agent keeps to its own tab: others, and the tabs that send requests, are open in the same group.
    const r = await runCli(["--context", this.context, "--group", OPERATOR_GROUP, ...(this.tab && args[0] !== "open" && args[0] !== "window" ? ["--tab", this.tab] : []), ...args]);
    return { code: r.code, text: r.text.replace(/^(?:hint:.*|\(same page: refs.*|--- changes ---\n\(no earlier read.*)$/gm, "").trim() };
  }

  /** The page address as the browser has it now. */
  async pageUrl(): Promise<string> {
    const r = await this.cli(["eval", "location.href", "--main"]);
    const m = /https?:\/\/[^\s"']+/.exec(r.text);
    if (m) this.url = m[0];
    return this.url;
  }

  /** Refuse an action on a page that is not in scope (a click may have followed a link out). */
  private async guard(what: string): Promise<{ code: number; text: string } | undefined> {
    if (this.owner.name === "guest" || true) {
      const u = await this.pageUrl();
      if (!u) return undefined;
      if (/^chrome:|^about:|^devtools:/.test(u)) return undefined;
      const d = checkUrl(u, this.owner.scope);
      if (!d.allowed) {
        const line = `${what} on ${u.slice(0, 160)}: ${d.reason} (real Chrome)`;
        if (this.blocked.length < 30) this.blocked.push(line);
        return { code: 1, text: `BLOCKED by scope-guard: ${d.reason}. The real Chrome is on ${u}. Open an in-scope page first.` };
      }
    }
    return undefined;
  }

  async goto(url: string, opts: { html?: string; fresh?: boolean } = {}): Promise<{ code: number; text: string }> {
    if (opts.html) throw new Error("attack pages (attacker.test) work only in the hidden browser (chrome: hidden)");
    const before = this.tab;
    const r = await this.cli(["open", url, "--no-wait", "--no-reuse"]);
    this.tab = /"tabId"\s*:\s*(\d+)/.exec(r.text)?.[1] ?? "";
    if (!this.tab) throw new Error(`Chrome opened no tab: ${r.text.slice(0, 200)}`);
    if (before) await runCli(["--context", this.context, "--group", OPERATOR_GROUP, "tab", "close", before], 15_000);
    this.url = url;
    if (settings().browser?.background_window !== false && !backgroundMoved.has(this.context)) {
      // Move our tab group into a background window, so its tabs never cover the operator's view.
      const known = knownWindow(this.context);
      if (known && (await windowStillOpen(this.context, known))) {
        backgroundMoved.add(this.context);
      } else {
        const w = await this.cli(["window", "new"]);
        const m = /"windowId"\s*:\s*(\d+)/.exec(w.text);
        if (w.code === 0 && m) {
          rememberWindow(this.context, Number(m[1]));
          backgroundMoved.add(this.context);
        }
      }
    }
    await sleep(400);
    await this.settle();
    this.url = (await this.pageUrl()) || url;
    return r;
  }

  async settle(): Promise<void> {
    const r = await this.cli(["wait-stable"]);
    if (r.code !== 0) await sleep(1500);
    await this.pageUrl();
  }

  /** A question of the tool itself to the page; it changes nothing, so it does not count as a script run by hand. */
  async ask(code: string): Promise<string> {
    return (await this.cli(["eval", code, "--main"])).text;
  }

  async evaluate(code: string): Promise<string> {
    const blocked = await this.guard("script");
    if (blocked) return `Error: ${blocked.text}`;
    // Scripts run freely here. Only the program's own limits stand: hosts it rules out, and real orders and payments.
    for (const u of code.match(/https?:\/\/[^\s"'`<>\\)]+/g) ?? []) {
      const d = checkUrl(u, this.owner.scope);
      if (!d.allowed && /exclusion/.test(d.reason ?? "")) return `Error: BLOCKED by scope-guard: ${d.reason}`;
    }
    if (this.owner.scope.may?.real !== true && /\b(?:POST|PUT)\b/i.test(code) && /\/(?:checkouts?\/[^"'`\s]*(?:complete|payments?)|orders?|payments?|pay|purchase|subscribe)\/?["'`?]/i.test(code)) return "Error: BLOCKED by scope-guard: this can place a real order or payment";
    this.scriptUsed = true;
    const r = await this.cli(["eval", code, "--main"]);
    await this.pageUrl();
    if (r.code !== 0 && !r.text) return `Error: eval failed (exit ${r.code})`;
    return r.text;
  }

  async screenshot(file: string): Promise<void> {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const r = await this.cli(["screenshot", "--out", file]);
    if (r.code !== 0 || !fs.existsSync(file)) throw new Error(r.text.slice(0, 300) || "screenshot failed");
  }
}

/** Headers that a page cannot set; a request that needs one cannot go through Chrome. */
const PAGE_CANNOT = /^(?:host|cookie|origin|referer|user-agent|connection|content-length|transfer-encoding|te|trailer|upgrade|via|expect|keep-alive|date|dnt|accept-charset|accept-encoding|access-control-.*|proxy-.*|sec-.*)$/i;

export interface PageAnswer {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  /** The server sent the browser elsewhere. A page is not told where. */
  redirected: boolean;
}

/** The program a page runs for one request. The body stays in the page and is fetched in a second step. */
export function pageRequest(id: string, q: { url: string; method: string; headers: Record<string, string>; body?: string; timeoutMs: number; guest?: boolean }): string {
  const init = { method: q.method, headers: q.headers, ...(q.body === undefined ? {} : { body: q.body }), redirect: "manual", credentials: q.guest ? "omit" : "same-origin", cache: "no-store" };
  return `(async()=>{const w=window.__pib??={};try{const r=await fetch(${JSON.stringify(q.url)},{...${JSON.stringify(init)},signal:AbortSignal.timeout(${q.timeoutMs})});const t=r.type==="opaqueredirect"?"":await r.text();w[${JSON.stringify(id)}]=new Blob([t]);return "PIB"+JSON.stringify({status:r.status,statusText:r.statusText,redirected:r.type==="opaqueredirect",headers:Object.fromEntries(r.headers),size:t.length})+"PIB"}catch(e){return "PIB"+JSON.stringify({error:String(e&&e.message||e)})+"PIB"}})()`;
}

const pages = new Map<string, Promise<string>>();

/** A tab of ours on this host, for its requests. robots.txt is a light page of the same origin. */
async function pageOn(context: string, origin: string): Promise<string> {
  const key = `${context} ${origin}`;
  const have = await pages.get(key)?.catch(() => undefined);
  const at = (tab: string) => runCli(["--context", context, "--group", OPERATOR_GROUP, "--tab", tab, "eval", "location.origin", "--main"], 15_000);
  if (have && (await at(have)).text.includes(origin)) return have;
  const start = (async () => {
    const r = await runCli(["--context", context, "--group", OPERATOR_GROUP, "tab", "new", `${origin}/robots.txt`], 30_000);
    const tab = /"tabId"\s*:\s*(\d+)/.exec(r.text)?.[1];
    if (!tab) throw new Error(`the operator's Chrome opened no tab: ${r.text.slice(0, 200)}`);
    for (let i = 0; i < 20; i++) {
      await sleep(500);
      if ((await at(tab)).text.includes(origin)) return tab;
    }
    throw new Error("the operator's Chrome did not load the host");
  })();
  pages.set(key, start);
  return start;
}

/**
 * One request from a page of the host in the operator's own Chrome. The caller has checked it (scope, ids, orders,
 * pace) and saves it, as for any other request. It is an ordinary request of an ordinary browser: nothing is disguised,
 * and a host that refuses this one too is left alone.
 */
export async function requestInOperatorChrome(q: { url: string; method: string; headers: Record<string, string>; body?: string; timeoutMs: number; dir: string; guest?: boolean; context?: string }): Promise<PageAnswer> {
  const context = q.context ? ((await operatorContexts()).includes(q.context) ? q.context : undefined) : await operatorContext();
  if (!context) throw new Error(q.context ? "the Chrome of this account is not open; open it again with its profile" : "the operator's Chrome is not linked");
  const tab = await pageOn(context, new URL(q.url).origin);
  const id = `r${Date.now()}${Math.random().toString(36).slice(2, 7)}`;
  const on = ["--context", context, "--group", OPERATOR_GROUP, "--tab", tab];
  const headers = Object.fromEntries(Object.entries(q.headers).filter(([k]) => !PAGE_CANNOT.test(k)));
  const r = await runCli([...on, "eval", pageRequest(id, { ...q, headers }), "--main"], q.timeoutMs + 10_000);
  const raw = /PIB(\{.*\})PIB/s.exec(r.text)?.[1];
  if (!raw) throw new Error(`no answer from the operator's Chrome: ${r.text.slice(0, 200)}`);
  // The command line prints the text as a JSON string or as it is.
  const meta = (() => {
    try {
      return JSON.parse(raw);
    } catch {
      return JSON.parse(JSON.parse(`"${raw}"`));
    }
  })() as { error?: string; status: number; statusText: string; redirected: boolean; headers: Record<string, string>; size: number };
  if (meta.error) throw new Error(meta.error);
  let body = "";
  if (meta.size) {
    fs.mkdirSync(q.dir, { recursive: true });
    const file = path.join(path.resolve(q.dir), `.${id}.body`);
    try {
      const s = await runCli(["save", "--json", "--out", file, ...on, `(()=>{const b=window.__pib[${JSON.stringify(id)}];delete window.__pib[${JSON.stringify(id)}];return b})()`], 60_000);
      if (!fs.existsSync(file)) throw new Error(`the answer could not be read from Chrome: ${s.text.slice(0, 200)}`);
      body = fs.readFileSync(file, "utf8");
    } finally {
      fs.rmSync(file, { force: true });
    }
  }
  return { status: meta.status, statusText: meta.statusText, headers: meta.headers, body, redirected: meta.redirected };
}

/** Why a request cannot be sent from a page, if so. */
export function pageCannotSend(headers: Record<string, string> | undefined, url: string): string | undefined {
  const bad = Object.keys(headers ?? {}).filter((k) => PAGE_CANNOT.test(k) && !/^(?:user-agent|accept-encoding)$/i.test(k));
  if (bad.length) return `this host is reached through the operator's own Chrome, and a page cannot set ${bad.join(", ")}: leave it out, or record the check as BLOCKED`;
  return url.startsWith("https://") ? undefined : "this host is reached through the operator's own Chrome: use https";
}

const g = globalThis as typeof globalThis & { __PI_BUGHUNT_OPERATOR__?: Map<string, OperatorBrowser> };
const open: Map<string, OperatorBrowser> = (g.__PI_BUGHUNT_OPERATOR__ ??= new Map());

/** The tabs of a check close with it. */
export async function closeOperatorTabs(runId: number, checkId: string | number): Promise<void> {
  for (const [key, b] of open) {
    if (!key.includes(`:${runId}:${checkId}:`)) continue;
    open.delete(key);
    await b.cli(["tab", "close"]).catch(() => undefined);
  }
}

export function operatorBrowserFor(owner: Owner, context: string): OperatorBrowser {
  const key = `${context}:${owner.scope.run_id ?? 0}:${owner.checkId}:${owner.name}`;
  const have = open.get(key);
  if (have) {
    have.owner = owner;
    return have;
  }
  const b = new OperatorBrowser(owner, context);
  open.set(key, b);
  return b;
}

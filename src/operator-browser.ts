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
    const r = await runCli(["--context", this.context, "--group", OPERATOR_GROUP, ...args]);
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
    const r = await this.cli(["open", url, "--no-wait", opts.fresh ? "--no-reuse" : "--reuse"]);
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

  async evaluate(code: string): Promise<string> {
    const blocked = await this.guard("script");
    if (blocked) return `Error: ${blocked.text}`;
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

const g = globalThis as typeof globalThis & { __PI_BUGHUNT_OPERATOR__?: Map<string, OperatorBrowser> };
const open: Map<string, OperatorBrowser> = (g.__PI_BUGHUNT_OPERATOR__ ??= new Map());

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

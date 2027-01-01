import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandHome, settings } from "./settings.ts";

/**
 * Captcha solving through 2captcha, for the `captcha` action of the browser tool.
 *
 * The key comes from settings.captcha.api_key / api_key_file, the env TWOCAPTCHA_API_KEY, or
 * ~/.config/opencode/secrets/TWOCAPTCHA_API_KEY. The tasks follow 2captcha's API v2
 * (createTask / getTaskResult): GeeTest v4 and v3, Turnstile, reCAPTCHA v2 and v3, hCaptcha.
 */
export const CAPTCHA_KINDS = ["auto", "geetest_v4", "geetest_v3", "turnstile", "recaptcha_v2", "recaptcha_v3", "hcaptcha"] as const;

export function captchaKey(): string | undefined {
  const s = settings().captcha;
  if (s?.api_key?.trim()) return s.api_key.trim();
  if (process.env.TWOCAPTCHA_API_KEY?.trim()) return process.env.TWOCAPTCHA_API_KEY.trim();
  const files = [
    ...(s?.api_key_file ? [expandHome(s.api_key_file)] : []),
    path.join(os.homedir(), ".config", "opencode", "secrets", "TWOCAPTCHA_API_KEY"),
  ];
  for (const f of files) {
    try {
      const k = fs.readFileSync(f, "utf8").trim();
      if (k) return k;
    } catch {
      /* try next */
    }
  }
  return undefined;
}

const API = "https://api.2captcha.com";
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

async function api(method: string, body: Record<string, unknown>): Promise<any> {
  const key = captchaKey();
  if (!key) throw new Error("no 2captcha API key: set settings.captcha.api_key_file or write ~/.config/opencode/secrets/TWOCAPTCHA_API_KEY");
  const r = await fetch(`${API}/${method}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ clientKey: key, ...body }), signal: AbortSignal.timeout(30_000) });
  const text = await r.text();
  let j: any;
  try {
    j = JSON.parse(text);
  } catch {
    throw new Error(`2captcha ${method} answered ${r.status}: ${text.slice(0, 200)}`);
  }
  if (j.errorId) throw new Error(`2captcha ${j.errorCode || "ERROR"}: ${j.errorDescription || ""}`);
  return j;
}

export async function balance(): Promise<string> {
  return String((await api("getBalance", {})).balance ?? "?");
}

export interface SolveResult {
  taskId: string;
  solution: Record<string, unknown>;
  cost?: string;
  /** For token captchas the token itself. */
  token?: string;
}

/** One task, then wait for the answer (about 5 to 30 seconds for a slider). */
export async function solveTask(task: Record<string, unknown>, waitSeconds = 180): Promise<SolveResult> {
  const c = await api("createTask", { task });
  const taskId = String(c.taskId ?? "");
  if (!taskId) throw new Error("2captcha returned no taskId");
  const until = Date.now() + waitSeconds * 1000;
  while (Date.now() < until) {
    await sleep(4000);
    const r = await api("getTaskResult", { taskId });
    if (r.status === "ready") {
      const solution = (r.solution ?? {}) as Record<string, unknown>;
      const token = (solution.gRecaptchaResponse ?? solution.token ?? solution.validate) as string | undefined;
      return { taskId, solution, cost: r.cost, token: typeof token === "string" ? token : undefined };
    }
  }
  throw new Error(`2captcha task ${taskId} not ready after ${waitSeconds}s`);
}

export interface PageCaptcha {
  kind: string;
  sitekey?: string;
  captcha_id?: string;
  gt?: string;
  challenge?: string;
  invisible?: boolean;
}

/** What the captcha on the page looks like: kind, site key, and GeeTest init values when the page has them. */
export const DETECT_JS = `(() => {
  const out = { kind: "" };
  const q = (s) => document.querySelector(s);
  const t = q('[name="cf-turnstile"], .cf-turnstile, [data-sitekey][data-turnstile]');
  if (t) { out.kind = "turnstile"; out.sitekey = t.getAttribute("data-sitekey") || document.querySelector('input[name="cf-turnstile-response"]')?.getAttribute("data-sitekey") || ""; }
  const r = q(".g-recaptcha, [data-sitekey].g-recaptcha, textarea[name=g-recaptcha-response]");
  if (!out.kind && r) {
    out.kind = "recaptcha_v2";
    out.sitekey = r.getAttribute("data-sitekey") || (q("iframe[src*='recaptcha']")?.getAttribute("src")?.match(/k=([^&]+)/)?.[1] ?? "");
    out.invisible = r.getAttribute("data-size") === "invisible" || false;
  }
  const h = q(".h-captcha, [data-hcaptcha-widget-id], iframe[src*='hcaptcha.com']");
  if (!out.kind && h) {
    out.kind = "hcaptcha";
    out.sitekey = h.getAttribute("data-sitekey") || (q("iframe[src*='hcaptcha.com']")?.getAttribute("src")?.match(/sitekey=([^&]+)/)?.[1] ?? "");
  }
  if (!out.kind) {
    const html = document.documentElement.outerHTML;
    const id = /captcha_id["']?\\s*[:=]\\s*["']([0-9a-f]{32})["']/i.exec(html) || /captchaId["']?\\s*[:=]\\s*["']([0-9a-f]{32})["']/i.exec(html) || /captcha_id[=:]["']?([0-9a-f]{32})/i.exec(html);
    const g = typeof window.initGeetest4 === "function" || Object.keys(window).some((k) => /geetest/i.test(k)) || id;
    if (g) { out.kind = "geetest_v4"; out.captcha_id = id ? id[1] : ""; }
  }
  return JSON.stringify(out);
})()`;

export function parseDetect(text: string): PageCaptcha {
  for (const m of text.matchAll(/\{[^{}]*"kind"[^{}]*\}/g)) {
    try {
      const j = JSON.parse(m[0]) as PageCaptcha;
      if (j && typeof j === "object") return j;
    } catch {
      /* next */
    }
  }
  try {
    const j = JSON.parse(text.trim()) as PageCaptcha;
    if (j && typeof j === "object") return j;
  } catch {
    /* ignore */
  }
  return { kind: "" };
}

export interface TaskArgs {
  kind: string;
  url: string;
  sitekey?: string;
  captcha_id?: string;
  gt?: string;
  challenge?: string;
  action?: string;
  invisible?: boolean;
  userAgent?: string;
  waitSeconds?: number;
}

export function taskFor(a: TaskArgs): Record<string, unknown> {
  const common = a.userAgent ? { userAgent: a.userAgent } : {};
  switch (a.kind) {
    case "turnstile":
      if (!a.sitekey) throw new Error("turnstile needs sitekey");
      return { type: "TurnstileTaskProxyless", websiteURL: a.url, websiteKey: a.sitekey, ...(a.action ? { action: a.action } : {}), ...common };
    case "recaptcha_v2":
      if (!a.sitekey) throw new Error("recaptcha_v2 needs sitekey");
      return { type: "RecaptchaV2TaskProxyless", websiteURL: a.url, websiteKey: a.sitekey, ...common };
    case "recaptcha_v3":
      if (!a.sitekey) throw new Error("recaptcha_v3 needs sitekey");
      return { type: "RecaptchaV3TaskProxyless", websiteURL: a.url, websiteKey: a.sitekey, pageAction: a.action || "submit", minScore: 0.7, ...common };
    case "hcaptcha":
      if (!a.sitekey) throw new Error("hcaptcha needs sitekey");
      return { type: "HCaptchaTaskProxyless", websiteURL: a.url, websiteKey: a.sitekey, ...common };
    case "geetest_v4":
      if (!a.captcha_id) throw new Error("geetest_v4 needs captcha_id");
      return { type: "GeeTestTaskProxyless", websiteURL: a.url, version: 4, initParameters: { captcha_id: a.captcha_id }, ...common };
    case "geetest_v3":
      if (!a.gt || !a.challenge) throw new Error("geetest_v3 needs gt and challenge");
      return { type: "GeeTestTaskProxyless", websiteURL: a.url, gt: a.gt, challenge: a.challenge, ...common };
    default:
      throw new Error(`unknown captcha kind "${a.kind}" (have: geetest_v4, geetest_v3, turnstile, recaptcha_v2, recaptcha_v3, hcaptcha)`);
  }
}

/** Put the token where the page reads it and, when the widget names a callback, call it. */
export function injectJs(kind: string, token: string): string {
  const field = kind === "turnstile" ? "cf-turnstile-response" : kind === "hcaptcha" ? "h-captcha-response" : "g-recaptcha-response";
  const sel = kind === "turnstile" ? ".cf-turnstile" : kind === "hcaptcha" ? ".h-captcha" : ".g-recaptcha";
  return `(() => {
  const token = ${JSON.stringify(token)};
  const field = ${JSON.stringify(field)};
  let n = 0;
  for (const el of document.querySelectorAll('textarea[name="' + field + '"], input[name="' + field + '"], [id="' + field + '"]')) {
    el.value = token; n++;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }
  const box = document.querySelector(${JSON.stringify(sel)});
  const cb = box && box.getAttribute("data-callback");
  if (cb && typeof window[cb] === "function") { try { window[cb](token); return "callback " + cb + "; fields " + n; } catch (e) { return "callback error " + (e && e.message) + "; fields " + n; } }
  return "fields " + n;
})()`;
}

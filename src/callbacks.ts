import { randomBytes } from "node:crypto";
import fs from "node:fs";
import { checkUrl, loadScope } from "./scope.ts";
import { expandHome, settings } from "./settings.ts";

/** The operator's own callback server (callback-server.mjs): addresses for a check, and what reached them. */
export interface Hit {
  n: number;
  at: string;
  id: string;
  method: string;
  host: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  ip: string;
}

export function callbackSettings(): { url: URL; token: string; wildcard: boolean } | undefined {
  const c = settings().callback;
  if (!c?.url) return undefined;
  let token = String(c.token ?? "").trim();
  try {
    if (c.token_file) token = fs.readFileSync(expandHome(c.token_file), "utf8").trim();
  } catch {
    return undefined;
  }
  try {
    const url = new URL(c.url);
    return token ? { url, token, wildcard: c.wildcard === true || c.wildcard === "true" } : undefined;
  } catch {
    return undefined;
  }
}

export function callbackMissing(): string | undefined {
  return callbackSettings() ? undefined : "no callback server (settings callback.url and callback.token_file; see the README)";
}

async function api(path: string, init: RequestInit = {}): Promise<any> {
  const c = callbackSettings();
  if (!c) throw new Error(callbackMissing());
  const r = await fetch(new URL(path, c.url), { ...init, headers: { authorization: `Bearer ${c.token}`, "content-type": "application/json" }, signal: AbortSignal.timeout(15_000), redirect: "error" });
  if (!r.ok) throw new Error(r.status === 404 ? "the callback server did not accept the token" : `the callback server answered ${r.status}`);
  return r.json();
}

export interface CallbackAnswer {
  status?: number;
  type?: string;
  body?: string;
  /** Send the caller on to this address; it must be in scope. */
  location?: string;
}

/** A new address for a check. What the server answers there is chosen here. */
export async function newCallback(a: CallbackAnswer = {}): Promise<{ id: string; url: string; host: string; since: string }> {
  const c = callbackSettings();
  if (!c) throw new Error(callbackMissing());
  if (a.location) {
    // A redirect makes the target send a request: only to hosts we may test.
    const d = checkUrl(a.location, loadScope());
    if (!d.allowed) throw new Error(`the redirect address is refused: ${d.reason}`);
  }
  const id = `c${randomBytes(9).toString("hex")}`;
  const since = new Date(Date.now() - 1000).toISOString();
  await api("/_api/ids", { method: "POST", body: JSON.stringify({ id, ...a, ...(a.location && !a.status ? { status: 302 } : {}) }) });
  const host = c.wildcard ? `${id}.${c.url.host}` : c.url.host;
  return { id, host, since, url: c.wildcard ? `${c.url.protocol}//${host}/` : new URL(`/${id}/`, c.url).toString() };
}

/** Requests to an address. `loose`: also those without an id since then, for tests that send only our host name. */
export async function callbackHits(id: string, opts: { since?: string; loose?: boolean } = {}): Promise<Hit[]> {
  const q = new URLSearchParams({ id, ...(opts.loose ? { loose: "1" } : {}), ...(opts.since ? { since: opts.since } : {}) });
  return ((await api(`/_api/hits?${q}`)) as { hits: Hit[] }).hits;
}

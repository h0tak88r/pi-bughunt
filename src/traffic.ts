import type { DatabaseSync } from "node:sqlite";
import { listFeatures, listHosts, rankFeature, upsertFeature, upsertHost } from "./ledger.ts";
import { checkHost, type ScopeConfig } from "./scope.ts";
import { harRequests, type HarRequest } from "./sessions.ts";

/**
 * Traffic the operator recorded while using an application: a phone or an emulator behind a proxy, or a
 * browser. It shows the API of an app that no page links to. Nothing is sent; the routes become
 * features, and the planner sees them like those of recon.
 */

/** Burp's "Save items" XML: requests in base64. */
export function burpRequests(xml: string): HarRequest[] {
  const out: HarRequest[] = [];
  for (const m of xml.matchAll(/<item>([\s\S]*?)<\/item>/g)) {
    const tag = (n: string): string => (new RegExp(`<${n}[^>]*>(?:<!\\[CDATA\\[)?([\\s\\S]*?)(?:\\]\\]>)?</${n}>`).exec(m[1])?.[1] ?? "").trim();
    const url = tag("url");
    if (!/^https?:/i.test(url)) continue;
    const raw = /<request[^>]*base64="true"/.test(m[1]) ? Buffer.from(tag("request"), "base64").toString("utf8") : tag("request");
    const [head, ...body] = raw.split(/\r?\n\r?\n/);
    const headers = head.split(/\r?\n/).slice(1).flatMap((l) => {
      const cut = l.indexOf(":");
      return cut > 0 ? [{ name: l.slice(0, cut), value: l.slice(cut + 1).trim() }] : [];
    });
    out.push({ method: tag("method").toUpperCase() || "GET", url, headers, status: Number(tag("status")) || 0, type: tag("mimetype").toLowerCase(), body: body.join("\n\n") || undefined });
  }
  if (!out.length) throw new Error("no requests found in this XML; save them in Burp with Save items");
  return out;
}

const STATIC = /\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|otf|eot|mp4|mp3|webm|map|lottie)$/i;
const ID = /^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}|[0-9A-HJKMNP-TV-Z]{26}|(?=[\w-]*\d)[\w-]{20,})$/i;

/** /users/123/orders becomes /users/{id}/orders. */
export function routeOf(pathname: string): string {
  return pathname.split("/").map((p) => (ID.test(decodeSafe(p)) ? "{id}" : p)).join("/") || "/";
}
function decodeSafe(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Names of the fields in a body; never their values. */
function bodyFields(body: string | undefined): string[] {
  if (!body) return [];
  try {
    const names = new Set<string>();
    const walk = (v: unknown, at: string, depth: number): void => {
      if (!v || typeof v !== "object" || depth > 3 || names.size > 40) return;
      for (const [k, x] of Object.entries(Array.isArray(v) ? (v[0] ?? {}) : v)) {
        names.add(at + k);
        walk(x, `${at}${k}.`, depth + 1);
      }
    };
    walk(JSON.parse(body), "", 0);
    return [...names];
  } catch {
    return /^[\w.[\]%-]+=/.test(body) ? [...new Set([...new URLSearchParams(body).keys()])].slice(0, 40) : [];
  }
}

export interface ImportedTraffic {
  requests: number;
  routes: number;
  hosts: string[];
  /** In the file, but not in scope: never added. */
  outside: string[];
}

export function importTraffic(db: DatabaseSync, runId: number, scope: ScopeConfig, text: string, source = "recorded traffic"): ImportedTraffic {
  const all = /^\s*</.test(text) ? burpRequests(text) : harRequests(text);
  const outside = new Set<string>();
  const hosts = new Set<string>();
  const routes = new Map<string, { host: string; method: string; route: string; query: Set<string>; fields: Set<string>; statuses: Set<number>; signedIn: boolean; anonymous: boolean; n: number }>();
  for (const r of all) {
    let u: URL;
    try {
      u = new URL(r.url);
    } catch {
      continue;
    }
    const host = u.hostname.toLowerCase();
    if (!checkHost(host, scope).allowed) {
      outside.add(host);
      continue;
    }
    if (r.method === "OPTIONS" || STATIC.test(u.pathname)) continue;
    hosts.add(host);
    const route = routeOf(u.pathname);
    const key = `${host} ${r.method} ${route}`;
    const e = routes.get(key) ?? { host, method: r.method, route, query: new Set<string>(), fields: new Set<string>(), statuses: new Set<number>(), signedIn: false, anonymous: false, n: 0 };
    for (const k of u.searchParams.keys()) e.query.add(k);
    for (const f of bodyFields(r.body)) e.fields.add(f);
    if (r.status) e.statuses.add(r.status);
    if (r.headers.some((h) => /^(?:authorization|cookie)$/i.test(h.name) || /token|session|api-?key/i.test(h.name))) e.signedIn = true;
    else e.anonymous = true;
    e.n++;
    routes.set(key, e);
  }
  const live = new Map(listHosts(db, runId).map((h) => [h.host, h]));
  for (const h of hosts) if (live.get(h)?.status !== "live") upsertHost(db, runId, { host: h, ip: live.get(h)?.ip, tech: live.get(h)?.tech, notes: `seen in ${source} | ${live.get(h)?.notes ?? ""}`.slice(0, 400), status: "live" });
  const before = listFeatures(db, runId).length;
  for (const e of routes.values()) {
    const id = upsertFeature(db, runId, {
      host: e.host,
      name: e.route.slice(0, 120),
      endpoint: e.route,
      method: e.method,
      auth: e.signedIn ? (e.anonymous ? "both" : "signed in") : "anonymous",
      about: [`From ${source}, ${e.n}x, answered ${[...e.statuses].join("/") || "?"}`, e.query.size ? `query: ${[...e.query].join(", ")}` : "", e.fields.size ? `body: ${[...e.fields].join(", ")}` : ""].filter(Boolean).join("; ").slice(0, 600),
    });
    // The operator used this route, so it is not junk, whatever the recon agent thought.
    rankFeature(db, id, { skip: null });
  }
  return { requests: all.length, routes: listFeatures(db, runId).length - before, hosts: [...hosts], outside: [...outside] };
}

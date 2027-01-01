import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { accountsForHost, loadAccounts } from "./accounts.ts";
import { listCells, listFeatures, rankFeature, upsertFeature, type CellRow, type FeatureRow, type RunRow } from "./ledger.ts";
import { runDir } from "./runs.ts";
import { checkHost, reserveRequest, type ScopeConfig } from "./scope.ts";
import { researchHeader, userAgent } from "./settings.ts";

/**
 * What a signed-in user can do, read from the scripts of the applications in scope. Each group of API
 * routes (orders, cart, cards) becomes a spot of its own with the bug classes that fit it, so the work
 * goes to objects of our accounts before it goes to static files.
 */
export const SIGNED_PREFIX = "signed-in ";
export const isSignedIn = (feature: string): boolean => feature === "signed-in-app" || feature.startsWith(SIGNED_PREFIX);

const STATIC = /\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|otf|mp[34]|webm|txt|xml|webmanifest)$/i;
/** A file that is only handed out: no parameter, session or object is behind it. */
export function isStaticFile(f: Pick<FeatureRow, "name" | "endpoint">): boolean {
  const p = (f.endpoint || f.name.replace(/^(?:url|js) /, "")).split(/[?#]/)[0];
  return STATIC.test(p) || /(?:^|\/)(?:manifest|asset-manifest|package|site)\.json$/i.test(p) || /\/_next\/(?:static|image)(?:\/|$)/.test(p);
}

const QUOTED = /["'`]((?:https?:\/\/[\w.-]+(?::\d+)?)?\/[A-Za-z0-9_\-./${}:()]*)["'`?]/g;
const API = /^\/(?:api|rest|graphql|v\d+|[a-z0-9-]+-(?:service|api))(?:\/|$)/i;
/** Routes of payment providers that applications call from their own scripts (Paymob): never the target's. */
const PROVIDER = /^\/api\/(?:acceptance|ecommerce\/orders)\//i;
const MONEY = /(?:^|[/_-])(?:orders?|carts?|basket|checkout|payments?|cards?|wallets?|coupons?|promo\w*|vouchers?|gifts?|referr?al\w*|loyalty|points|credits?|subscriptions?|invoices?|refunds?|tips?|bookings?|withdraw\w*|transfers?)(?=$|[/_\s-])/i;
const PERSON = /(?:^|[/_-])(?:users?|accounts?|profiles?|address(?:es)?|customers?|members?|notifications?|messages?|documents?|files?|tickets?|favou?rites?|history)(?=$|[/_\s-])/i;
const STAFF = /(?:^|[/_-])(?:admins?|managers?|internal|staff|employees?|roles?|permissions?)(?=$|[/_\s-])/i;

export interface RouteGroup {
  name: string;
  routes: string[];
}

/** API routes of a script, grouped by what they are about. */
export function routesIn(script: string, ours: (host: string) => boolean = () => true): { groups: RouteGroup[]; hosts: string[] } {
  const routes = new Set<string>();
  for (const m of script.matchAll(QUOTED)) {
    // An address of a payment provider or another third party is not a route of the target.
    const other = /^https?:\/\/([^/:]+)/i.exec(m[1])?.[1];
    if (other && !ours(other.toLowerCase())) continue;
    const raw = m[1].replace(/^https?:\/\/[^/]+/, "");
    if (!API.test(raw) || STATIC.test(raw) || PROVIDER.test(raw)) continue;
    routes.add(raw.replace(/\$\{[^}]*\}|:[A-Za-z]\w*/g, "{id}").replace(/(.)\/+$/, "$1"));
  }
  const groups = new Map<string, string[]>();
  for (const r of [...routes].sort()) {
    const parts = r.split("/").filter((s) => s && !/^(?:api|rest|v\d+|\{id\})$/i.test(s) && !/-(?:service|api)$/i.test(s));
    // cart and cart_items, payment/cards: the same thing for a tester.
    const word = (parts[0] ?? "").toLowerCase().split(/[_-]/)[0];
    if (!word) continue;
    groups.set(word, [...(groups.get(word) ?? []), r]);
  }
  const hosts = [...new Set([...script.matchAll(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi)].map((m) => m[1].toLowerCase()))];
  return { groups: [...groups].map(([name, list]) => ({ name, routes: list })), hosts };
}

/** The classes worth a check on a group, the best first. Groups of public data get none. */
export function classesFor(g: RouteGroup): { classes: string[]; rank: number } {
  const text = g.routes.join(" ");
  const id = text.includes("{id}");
  if (STAFF.test(text)) return { classes: ["bfla", "idor"], rank: 4 };
  if (MONEY.test(text)) return { classes: ["idor", "business-logic"], rank: id ? 1 : 3 };
  if (PERSON.test(text)) return { classes: id ? ["idor", "ato"] : ["idor"], rank: id ? 2 : 6 };
  return { classes: [], rank: 20 };
}

const MAX_SCRIPTS = 6;
const MAX_BYTES = 8 * 1024 * 1024;

async function load(url: string, scope: ScopeConfig): Promise<string> {
  const slot = await reserveRequest(url, { ...scope, cell_id: "routes" }, { hold: true, counter: "routes", checkId: "routes", cap: MAX_SCRIPTS + 8 });
  if (!slot.ok) return "";
  try {
    const r = await fetch(url, { headers: { [researchHeader().name]: researchHeader().value, "user-agent": userAgent(), accept: "*/*" }, redirect: "manual", signal: AbortSignal.timeout(30_000) });
    if (!r.ok || Number(r.headers.get("content-length") ?? 0) > MAX_BYTES) return "";
    return (await r.text()).slice(0, MAX_BYTES);
  } catch {
    return "";
  } finally {
    slot.release?.();
  }
}

/** The scripts of the applications, whole, for the workers to search. */
export const scriptsDir = (runId: number): string => path.join(runDir(runId), "scripts");
const scriptFile = (runId: number, host: string, url: string): string => path.join(scriptsDir(runId), `${host}__${path.basename(new URL(url).pathname)}`);

/** Put the scripts that matter for this check where its tool "files" looks. Returns their names. */
export function giveScripts(runId: number, cell: Pick<CellRow, "host" | "feature">, cwd: string): string[] {
  let names: string[] = [];
  try {
    names = fs.readdirSync(scriptsDir(runId)).filter((n) => isSignedIn(cell.feature) || n.startsWith(`${cell.host}__`));
  } catch {
    return [];
  }
  const dir = path.join(cwd, "bodies");
  fs.mkdirSync(dir, { recursive: true });
  for (const n of names) fs.copyFileSync(path.join(scriptsDir(runId), n), path.join(dir, n));
  return names;
}

/** Read the scripts once per run and add the signed-in spots of every host with accounts of ours. */
export async function addSignedInRoutes(db: DatabaseSync, run: RunRow, scope: ScopeConfig, get: (url: string) => Promise<string> = (u) => load(u, scope)): Promise<string[]> {
  const hosts = [...new Set(loadAccounts(scope.accounts_file).flatMap((a) => a.hosts))].filter((h) => checkHost(h, scope).allowed);
  const memory = path.join(runDir(run.id), "routes.json");
  let seen: string[] = [];
  try {
    seen = JSON.parse(fs.readFileSync(memory, "utf8")) as string[];
  } catch {
    /* first time */
  }
  if (!hosts.length) return [];
  const scripts = listFeatures(db, run.id)
    .filter((f) => /\.m?js$/i.test((f.endpoint ?? "").split("?")[0]) && checkHost(f.host, scope).allowed)
    // The application's own code, not its libraries.
    .sort((a, b) => Number(/vendor|polyfill|runtime|framework|lib/i.test(a.endpoint!)) - Number(/vendor|polyfill|runtime|framework|lib/i.test(b.endpoint!)) || Number(/index|main|app/i.test(b.endpoint!)) - Number(/index|main|app/i.test(a.endpoint!)))
    .map((f) => ({ host: f.host, url: `https://${f.host}${f.endpoint}` }))
    .filter((s) => !seen.includes(`${s.url} ${hosts.join()}`) || !fs.existsSync(scriptFile(run.id, s.host, s.url)));
  // Two scripts per application: one with many parts must not use up the turn of the others.
  const per = new Map<string, number>();
  const pick = scripts.filter((s) => (per.set(s.host, (per.get(s.host) ?? 0) + 1), per.get(s.host)! <= 2)).slice(0, MAX_SCRIPTS);
  const added: string[] = [];
  for (const s of pick) {
    const text = await get(s.url);
    if (!text) continue;
    if (!seen.includes(`${s.url} ${hosts.join()}`)) seen.push(`${s.url} ${hosts.join()}`);
    fs.mkdirSync(scriptsDir(run.id), { recursive: true });
    fs.writeFileSync(scriptFile(run.id, s.host, s.url), text, { mode: 0o600 });
    const r = routesIn(text, (h) => checkHost(h, scope).allowed);
    const named = hosts.filter((h) => r.hosts.includes(h) && h !== s.host);
    const targets = named.length ? named : hosts.filter((h) => h === s.host);
    for (const host of targets) {
      const names = accountsForHost(scope.accounts_file, host).map((a) => a.name);
      if (!names.length) continue;
      for (const g of r.groups) {
        const { classes, rank } = classesFor(g);
        if (!classes.length) continue;
        const name = `${SIGNED_PREFIX}${g.name}`;
        const id = upsertFeature(db, run.id, { host, name, endpoint: g.routes[0], method: "GET", auth: `our accounts: ${names.join(", ")}`, about: `Routes from ${s.host}: ${g.routes.slice(0, 14).join(", ")}. Signed in as ${names.slice(0, 2).join(" and ")}: make or find an object of one, then read, change and delete it as the other.` });
        rankFeature(db, id, { kind: "signed-in", classes, rank });
        added.push(`${host} ${g.name}`);
      }
    }
  }
  if (pick.length) {
    fs.mkdirSync(path.dirname(memory), { recursive: true });
    fs.writeFileSync(memory, JSON.stringify(seen), { mode: 0o600 });
  }
  return [...new Set(added)];
}

/** Signed-in checks that wait on hosts where we have accounts: the hunt is not over before they ran. */
export function signedInLeft(db: DatabaseSync, run: RunRow, scope: ScopeConfig): CellRow[] {
  const money = (c: CellRow): number => Number(c.cls === "idor") * 2 + Number(MONEY.test(c.feature));
  return listCells(db, run.id, "queued")
    .filter((c) => isSignedIn(c.feature) && accountsForHost(scope.accounts_file, c.host).length > 0 && checkHost(c.host, scope).allowed)
    .sort((a, b) => money(b) - money(a) || a.id - b.id);
}

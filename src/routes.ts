import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { accountsForHost, loadAccounts } from "./accounts.ts";
import { listCells, listFeatures, rankFeature, upsertFeature, upsertHost, type CellRow, type FeatureRow, type RunRow } from "./ledger.ts";
import { runDir } from "./runs.ts";
import { checkHost, reserveRequest, type ScopeConfig } from "./scope.ts";
import { saveSession } from "./sessions.ts";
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
const API = /^\/(?:api|rest|graphql|v\d+|[a-z0-9-]+-(?:service|api)|[a-z0-9-]+\/api)(?:\/|$)/i;
/** Routes of payment providers that applications call from their own scripts (Paymob): never the target's. */
const PROVIDER = /^\/api\/(?:acceptance|ecommerce\/orders)\//i;
const MONEY = /(?:^|[/_-])(?:orders?|carts?|basket|checkout|payments?|cards?|wallets?|coupons?|promos?|promo[_-]?codes?|vouchers?|gifts?|referr?al\w*|loyalty[\w-]*|points|credits?|subscriptions?|invoices?|refunds?|tips?|bookings?|withdraw\w*|transfers?|balances?)(?=$|[/_\s-])/i;
const PERSON = /(?:^|[/_-])(?:users?|accounts?|profiles?|address(?:es)?|customers?|members?|notifications?|messages?|documents?|files?|tickets?|favou?rites?|history|chats?|conversations?|receivers?|recipients?|lists?|devices?|uploads?|instructions?|activity)(?=$|[/_\s-])/i;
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
  const hosts = [...new Set([...script.matchAll(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi)].map((m) => m[1].toLowerCase()))];
  return { groups: groupRoutes([...routes]), hosts };
}

function groupRoutes(routes: string[]): RouteGroup[] {
  const groups = new Map<string, string[]>();
  for (const r of [...new Set(routes)].sort()) {
    // What stands before /api names a service, not a thing.
    const parts = r.replace(/^\/[a-z0-9-]+(?=\/api\/)/i, "").split("/").filter((s) => s && !/^(?:api|rest|v\d+|\{id\})$/i.test(s) && !/-(?:service|api)$/i.test(s));
    // cart and cart_items: the same thing for a tester.
    const word = (parts[0] ?? "").toLowerCase().replace(/[_-]items?$/, "");
    if (word) groups.set(word, [...(groups.get(word) ?? []), r]);
  }
  return [...groups].map(([name, list]) => ({ name, routes: list }));
}

const APP_FILE = /\.(?:apk|xapk|apks|apkm|ipa)$/i;
const ROUTE_LIST = /(?:route|endpoint|api)[\w-]*\.(?:md|txt)$/i;
/** The parts of an app that hold its own code: Flutter, native Android, React Native, iOS. */
const CODE_PART = /(?:^|\/)(?:libapp\.so|classes\d*\.dex|index\.android\.bundle|main\.jsbundle|App)$|\/(?:www|public)\/.*\.js$/;

/** API routes in an app file (APK, XAPK, IPA), a library, or a list someone wrote down. */
export function routesInApp(file: string): { groups: RouteGroup[]; hosts: string[] } {
  const routes = new Set<string>();
  const hosts = new Set<string>();
  const take = (buf: Buffer): void => {
    // Printable runs only: in compiled code a route stands between other bytes.
    for (const m of buf.toString("latin1").matchAll(/[\x21-\x7e]{5,400}/g)) {
      for (const h of m[0].matchAll(/https?:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi)) hosts.add(h[1].toLowerCase());
      const r = /^[`"'|]*(\/[A-Za-z0-9_\-./{}:$]+)[`"'|,;]*$/.exec(m[0])?.[1];
      if (!r || !API.test(r) || STATIC.test(r) || PROVIDER.test(r)) continue;
      // An app adds the id to a route that ends with a slash.
      routes.add(r.replace(/\$?\{[^}]*\}|:[A-Za-z]\w*/g, "{id}").replace(/\/+$/, "/{id}"));
    }
  };
  const zip = (path_: string, depth: number): void => {
    const list = execFileSync("unzip", ["-Z1", path_], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\n").filter(Boolean);
    for (const e of list) {
      const inner = APP_FILE.test(e) && depth < 2;
      if (!inner && !CODE_PART.test(e)) continue;
      // A name with these signs would be a pattern for unzip, and no app needs one.
      if (/[*?[\]\\]/.test(e)) continue;
      const data = execFileSync("unzip", ["-p", path_, e], { maxBuffer: 512 * 1024 * 1024 });
      if (!inner) {
        take(data);
        continue;
      }
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-app-"));
      try {
        fs.writeFileSync(path.join(dir, "inner.apk"), data);
        zip(path.join(dir, "inner.apk"), depth + 1);
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  };
  if (APP_FILE.test(file)) zip(file, 0);
  else take(fs.readFileSync(file));
  return { groups: groupRoutes([...routes]), hosts: [...hosts] };
}

/** App files and route lists near the brief and the accounts of this hunt. */
export function findAppFiles(run: Pick<RunRow, "brief_path">, scope: ScopeConfig): string[] {
  const dirs = new Set<string>();
  const near = (file: string | undefined, up: boolean): void => {
    if (!file) return;
    dirs.add(path.dirname(path.resolve(file)));
    if (up) dirs.add(path.dirname(path.dirname(path.resolve(file))));
  };
  near(run.brief_path, false);
  let accounts = scope.accounts_file;
  for (let i = 0; i < 3 && accounts; i++) {
    let base: string | undefined;
    try {
      base = (JSON.parse(fs.readFileSync(accounts, "utf8")) as { base?: string }).base;
    } catch {
      /* none */
    }
    if (!base) near(accounts, true);
    accounts = base;
  }
  const out: string[] = [];
  let looked = 0;
  const walk = (dir: string, depth: number): void => {
    let list: fs.Dirent[] = [];
    try {
      list = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of list) {
      if (++looked > 4000) return;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (depth < 2 && !/^(?:\.|evidence|runs|node_modules|out|work)/.test(e.name)) walk(p, depth + 1);
      } else if (e.isFile() && (APP_FILE.test(e.name) || ROUTE_LIST.test(e.name))) out.push(p);
    }
  };
  // Never a whole home or system folder.
  const home = os.homedir();
  for (const d of dirs) if (d !== home && !home.startsWith(`${d}${path.sep}`) && d.split(path.sep).length > 3) walk(d, 0);
  // A bundle holds its parts, so the largest file says it all.
  const apps = out.filter((f) => APP_FILE.test(f)).sort((a, b) => fs.statSync(b).size - fs.statSync(a).size).slice(0, 1);
  return [...apps, ...out.filter((f) => !APP_FILE.test(f)).slice(0, 5)];
}

/**
 * An app talks to several API servers of its own with one token. Where the scope has them too, our
 * accounts get them as well: only servers the app names, under the same domain, with "api" in the name.
 */
export function linkApiHosts(db: DatabaseSync, run: RunRow, scope: ScopeConfig, named: string[]): string[] {
  const site = (h: string): string => h.split(".").slice(-2).join(".");
  const linked: string[] = [];
  for (const a of loadAccounts(scope.accounts_file)) {
    if (!a.session || !Object.keys(a.session.headers).some((k) => /^authorization$/i.test(k))) continue;
    const more = named.filter((h) => !a.hosts.includes(h) && /(?:^|-)api(?:-|$)/.test(h.split(".")[0]) && a.hosts.some((x) => site(x) === site(h)) && checkHost(h, scope).allowed);
    if (!more.length) continue;
    saveSession(db, run, a.name, undefined, [...a.hosts, ...more]);
    scope.accounts_file = (JSON.parse(run.scope_json || "{}") as ScopeConfig).accounts_file ?? scope.accounts_file;
    for (const h of more) upsertHost(db, run.id, { host: h, status: "live", notes: "API server of the app" });
    linked.push(...more);
  }
  return [...new Set(linked)];
}

/** Add what the app can do and the scripts did not show. Returns the new spots. */
export function addAppRoutes(db: DatabaseSync, run: RunRow, scope: ScopeConfig, file: string, only: string[] = []): string[] {
  const r = routesInApp(file);
  const linked = linkApiHosts(db, run, scope, r.hosts);
  const mine = [...new Set(loadAccounts(scope.accounts_file).flatMap((a) => a.hosts))].filter((h) => checkHost(h, scope).allowed);
  const named = mine.filter((h) => r.hosts.includes(h));
  const targets = only.length ? mine.filter((h) => only.includes(h)) : named.length ? named : mine.length === 1 ? mine : [];
  const added: string[] = [];
  for (const host of targets) {
    const names = accountsForHost(scope.accounts_file, host).map((a) => a.name);
    const known = new Set(listFeatures(db, run.id).filter((f) => f.host === host).flatMap((f) => `${f.endpoint ?? ""} ${f.about ?? ""}`.match(/\/[\w\-./{}]+/g) ?? []).map((x) => x.replace(/[.,]+$/, "")));
    // The other servers of the app answer for some of its services only; the common routes belong to the main one.
    const second = linked.includes(host);
    const spots = r.groups
      .map((g) => ({ ...g, routes: second ? g.routes.filter((x) => /^\/[a-z0-9-]+\/api\//i.test(x)) : g.routes }))
      .map((g) => ({ name: g.name, routes: g.routes.filter((x) => !known.has(x) && !known.has(x.replace(/\/\{id\}$/, ""))) }))
      .filter((g) => g.routes.length)
      .map((g) => ({ ...g, ...classesFor(g) }))
      .filter((g) => g.classes.length)
      .sort((a, b) => a.rank - b.rank)
      .slice(0, second ? 10 : 30);
    for (const g of spots) {
      const id = upsertFeature(db, run.id, { host, name: `${SIGNED_PREFIX}app ${g.name}`, endpoint: g.routes[0], method: "GET", auth: `our accounts: ${names.join(", ")}`, about: `Routes of the mobile app: ${g.routes.slice(0, 16).join(", ")}. Signed in as ${names.slice(0, 2).join(" and ")}. Methods and fields are not known: read first (GET, OPTIONS); an error names the missing field. Then make or find an object of one account and ask for it as the other.` });
      rankFeature(db, id, { kind: "signed-in", classes: g.classes, rank: g.rank });
      added.push(`${host} ${g.name}`);
    }
  }
  return added;
}

/** The classes worth a check on a group, the best first. Groups of public data get none. */
export function classesFor(g: RouteGroup): { classes: string[]; rank: number } {
  // The name of a service says nothing about one route of it.
  const text = g.routes.map((r) => r.replace(/^\/[a-z0-9-]+(?=\/api\/)/i, "")).join(" ");
  const id = text.includes("{id}");
  if (STAFF.test(text)) return { classes: ["bfla", "idor"], rank: 4 };
  if (MONEY.test(text)) return { classes: ["idor", "business-logic"], rank: id ? 1 : 3 };
  if (PERSON.test(text)) return { classes: /^(?:users?|accounts?|profiles?|customers?|me)$/.test(g.name) ? ["idor", "ato"] : ["idor"], rank: id ? 2 : 5 };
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
  // Apps and lists of routes that lie next to the brief or the accounts.
  const apps = findAppFiles(run, scope).filter((f) => !seen.includes(`${f} ${fs.statSync(f).size}`));
  for (const f of apps) {
    try {
      added.push(...addAppRoutes(db, run, scope, f));
      seen.push(`${f} ${fs.statSync(f).size}`);
    } catch {
      /* not readable: the scripts still are */
    }
  }
  if (pick.length || apps.length) {
    fs.mkdirSync(path.dirname(memory), { recursive: true });
    fs.writeFileSync(memory, JSON.stringify(seen), { mode: 0o600 });
  }
  return [...new Set(added)];
}

/**
 * Checks that must not run at the same time share a lane. A host takes one worker; signed-in checks of one
 * host take three, because their time goes into thinking and the requests to it still wait for each other.
 * All that touches the basket stays in one lane: two workers in one cart would mislead each other.
 */
export function laneOf(c: Pick<CellRow, "host" | "feature">): string {
  if (!isSignedIn(c.feature)) return c.host;
  if (/cart|order|coupon|checkout|payment|basket|signed-in-app/i.test(c.feature)) return `${c.host}#basket`;
  const n = [...c.feature].reduce((x, ch) => (x * 31 + ch.charCodeAt(0)) % 9973, 7) % 2;
  return `${c.host}#${n}`;
}

/** Signed-in checks that wait on hosts where we have accounts: the hunt is not over before they ran. */
export function signedInLeft(db: DatabaseSync, run: RunRow, scope: ScopeConfig): CellRow[] {
  const money = (c: CellRow): number => Number(c.cls === "idor") * 2 + Number(MONEY.test(c.feature));
  return listCells(db, run.id, "queued")
    .filter((c) => isSignedIn(c.feature) && accountsForHost(scope.accounts_file, c.host).length > 0 && checkHost(c.host, scope).allowed)
    .sort((a, b) => money(b) - money(a) || a.id - b.id);
}

import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { accountsForHost, loadAccounts, ownValues, sessionFor, type Account } from "./accounts.ts";
import { insertCells, type RunRow } from "./ledger.ts";
import { normalEndpoint } from "./notes.ts";
import { sendRequest, type Exchange } from "./request.ts";
import { learnOwnIds, objectRefs } from "./safety.ts";
import { runWithCellContext, type ScopeConfig } from "./scope.ts";
import { cellScope, evidenceRootFor, runDirFor } from "./worker.ts";

/**
 * All requests of a run, for all its agents. Every request is saved anyway; this makes the saved ones searchable
 * and lets an agent send one again as another account or as a guest. A replay is a request like any other: scope,
 * ids, orders, pace and evidence are checked where all requests are.
 */
export interface Seen {
  /** check/file number, e.g. 41/07 */
  id: string;
  file: string;
  at: string;
  method: string;
  url: string;
  account: string;
  status: number;
  bytes: number;
  type: string;
  request: { method: string; url: string; account?: string | null; headers: Record<string, string>; body: string | null };
  sha: string;
}

const cache = new Map<string, Seen | null>();

function readOne(file: string, id: string): Seen | null {
  if (cache.has(file)) return cache.get(file)!;
  let out: Seen | null = null;
  try {
    const d = JSON.parse(fs.readFileSync(file, "utf8")) as { at: string; request: Seen["request"]; response: { status: number; bytes: number; headers: Record<string, string>; sha256: string } | null };
    if (d.request?.url && d.response) out = { id, file, at: d.at, method: d.request.method, url: d.request.url, account: d.request.account || "guest", status: d.response.status, bytes: d.response.bytes, type: String(d.response.headers?.["content-type"] ?? "").split(";")[0], request: d.request, sha: d.response.sha256 };
  } catch {
    return null;
  }
  cache.set(file, out);
  return out;
}

/** Newest first. Validators are left out: they start from zero and nobody builds on them. */
export function allTraffic(runId: number): Seen[] {
  const root = evidenceRootFor(runId);
  if (!fs.existsSync(root)) return [];
  const out: Seen[] = [];
  for (const d of fs.readdirSync(root)) {
    const check = /^cell-([\w-]+)$/.exec(d)?.[1];
    if (!check) continue;
    for (const f of fs.readdirSync(path.join(root, d))) {
      const n = /^http-(\d+)-.*\.json$/.exec(f)?.[1];
      const s = n ? readOne(path.join(root, d, f), `${check}/${n}`) : null;
      if (s) out.push(s);
    }
  }
  return out.sort((a, b) => b.at.localeCompare(a.at));
}

export function searchTraffic(runId: number, q: { host?: string; path?: string; method?: string; account?: string; status?: number; text?: string }, max = 60): string[] {
  const text = q.text?.toLowerCase();
  const out: string[] = [];
  const same = new Set<string>();
  for (const s of allTraffic(runId)) {
    const u = new URL(s.url);
    if ((q.host && !u.hostname.includes(q.host.toLowerCase())) || (q.path && !`${u.pathname}${u.search}`.toLowerCase().includes(q.path.toLowerCase()))) continue;
    if ((q.method && s.method !== q.method.toUpperCase()) || (q.account && s.account !== q.account) || (q.status && s.status !== q.status)) continue;
    if (text && !fs.readFileSync(s.file, "utf8").toLowerCase().includes(text)) continue;
    const key = `${s.method} ${s.url} ${s.account} ${s.status} ${s.request.body ?? ""}`;
    if (same.has(key)) continue;
    same.add(key);
    out.push(`${s.id}  ${s.account.padEnd(6)} ${s.method} ${s.url.slice(0, 180)}${s.request.body ? `  body ${s.request.body.replace(/\s+/g, " ").slice(0, 90)}` : ""}  -> ${s.status} ${s.type} ${s.bytes}`);
    if (out.length >= max) break;
  }
  return out;
}

export function seenById(runId: number, id: string): Seen | undefined {
  return allTraffic(runId).find((s) => s.id === id.trim());
}

const CARRIES = /^(?:authorization|cookie|x-(?:access|auth|session|csrf|xsrf)[\w-]*|[\w-]*(?:token|session|api-?key)[\w-]*)$/i;

/** The same request, without what signed it in. */
export function bare(s: Seen, accounts: Account[]): { method: string; url: string; headers: Record<string, string>; body?: string } {
  const session = new Set(accounts.flatMap((a) => Object.keys(a.session?.headers ?? {})).map((k) => k.toLowerCase()));
  const headers = Object.fromEntries(Object.entries(s.request.headers).filter(([k]) => !CARRIES.test(k) && !session.has(k.toLowerCase()) && !/^(?:user-agent|host|content-length)$/i.test(k)));
  return { method: s.method, url: s.url, headers, ...(s.request.body ? { body: s.request.body } : {}) };
}

export async function replay(s: Seen, as: string, accounts: Account[], cwd: string): Promise<Exchange> {
  return sendRequest({ ...bare(s, accounts), ...(as && as !== "guest" ? { account: as } : {}) }, cwd);
}

/** Who may send to this host: our signed-in accounts, and a guest. */
export const whoCan = (scope: ScopeConfig, host: string): string[] => [...accountsForHost(scope.accounts_file, host).filter((a) => sessionFor(a, host)).map((a) => a.name), "guest"];

export interface Compared {
  rows: Array<{ as: string; status: number; bytes: number; same: boolean; holds: string[]; text: string }>;
  /** What is wrong, in words; empty when nothing is. */
  wrong: string;
}

/** What an answer says about somebody: our own values in it, such as an e-mail address or a customer number. */
const holds = (body: string, a: Account | undefined): string[] => (a ? ownValues([a]).filter((v) => body.toLowerCase().includes(v)) : []);
const squeeze = (b: string): string => b.replace(/"(?:timestamp|time|date|request_?id|trace_?id|nonce|csrf\w*)"\s*:\s*"?[^",}]*"?/gi, "").replace(/\s+/g, "");

/** An answer that only says it has nothing: an empty list, data: null, a count of 0. Two accounts that both have nothing get the same one. */
export function saysNothing(body: string): boolean {
  // `cover`: the outer object and its page counts, where a status or a message is about the request and not about anybody.
  const empty = (v: unknown, key: string, cover: boolean): boolean => {
    if (v === null || v === "" || v === false || v === 0) return true;
    if (Array.isArray(v)) return v.every((x) => empty(x, "", false));
    if (typeof v === "object") return Object.entries(v as object).every(([k, x]) => empty(x, k, key === "" ? cover : /^(?:meta|page|pageable|paging|pagination|sort)$/i.test(key)));
    return cover && /^(?:status\w*|success|ok|code|message|msg|timestamp|time|date|path|(?:request|trace|correlation)_?id|page\w*|limit|size|offset|per_?page|total_?pages|first|last|empty|unsorted|(?:un)?paged)$/i.test(key);
  };
  try {
    return empty(JSON.parse(body), "", true);
  } catch {
    return !body.trim();
  }
}

/** One reading request of an account, sent again as everybody else. */
export async function compareAs(s: Seen, scope: ScopeConfig, cwd: string, send: typeof replay = replay): Promise<Compared> {
  const accounts = loadAccounts(scope.accounts_file);
  const host = new URL(s.url).hostname;
  const owner = accounts.find((a) => a.name === s.account);
  const order = [s.account, ...whoCan(scope, host).filter((w) => w !== s.account)];
  const rows: Compared["rows"] = [];
  let first = "";
  for (const as of order) {
    const r = await send(s, as, accounts, cwd);
    if (r.blocked) {
      rows.push({ as, status: 0, bytes: 0, same: false, holds: [], text: r.text.slice(0, 160) });
      continue;
    }
    const b = squeeze(r.body);
    if (as === s.account) first = saysNothing(r.body) ? "" : b;
    rows.push({ as, status: r.status, bytes: r.body.length, same: Boolean(b) && b === first, holds: holds(r.body, owner), text: "" });
  }
  const mine = rows[0];
  const ok = (r: Compared["rows"][number]) => r.status >= 200 && r.status < 300;
  const guest = rows.find((r) => r.as === "guest");
  if (!mine || !ok(mine) || first.length < 20) return { rows, wrong: "" };
  const open = Boolean(guest && ok(guest) && guest.same);
  // An answer that everybody gets is public, unless it names our account.
  if (open && !mine.holds.length) return { rows, wrong: "" };
  const refs = objectRefs({ method: s.method, url: s.url, headers: {}, body: s.request.body ?? "" }).length > 0;
  const bad = rows.slice(1).filter((r) => ok(r) && (r.holds.length || (r.same && refs)));
  return { rows, wrong: bad.length ? `${bad.map((r) => r.as).join(" and ")} got the data of ${s.account}${mine.holds.length ? " (its own values are in the answer)" : " (the same object, word for word)"}` : "" };
}

const DONE = (runId: number): string => path.join(runDirFor(runId), "authz.json");

export interface AuthzResult {
  looked: number;
  found: Array<{ id: string; what: string; cell?: number }>;
  left: number;
}

/**
 * After a round: every new reading request that one of our accounts made is sent again as the other accounts and as a
 * guest. Only GET, one address of a kind once, and a limit per round. What differs from what should be becomes a check
 * for the authorization agent, who proves it; the scan itself decides nothing.
 */
export async function authzScan(db: DatabaseSync, run: RunRow, scope: ScopeConfig, dbFile: string, o: { max?: number; log?: (l: string) => void; send?: typeof replay } = {}): Promise<AuthzResult> {
  const out: AuthzResult = { looked: 0, found: [], left: 0 };
  const accounts = loadAccounts(scope.accounts_file);
  if (!accounts.some((a) => a.session)) return out;
  let done: string[] = [];
  try {
    done = JSON.parse(fs.readFileSync(DONE(run.id), "utf8")) as string[];
  } catch {
    /* first time */
  }
  const seen = new Set(done);
  const todo: Array<{ s: Seen; key: string }> = [];
  for (const s of allTraffic(run.id)) {
    const u = new URL(s.url);
    if (s.method !== "GET" || s.account === "guest" || s.status !== 200 || s.bytes < 20 || /authz/.test(s.id)) continue;
    if (!/json|html|xml|text\/plain/i.test(s.type) || /\.(?:js|css|map|png|svg|jpe?g|webp|woff2?)$/i.test(u.pathname)) continue;
    // A new account looks at everything again.
    const key = `${whoCan(scope, u.hostname).join()} ${u.hostname}${normalEndpoint(u.pathname)}?${[...u.searchParams.keys()].sort().join("&")}`;
    if (seen.has(key)) continue;
    seen.add(key);
    todo.push({ s, key });
  }
  const now = todo.slice(0, o.max ?? 15);
  out.left = todo.length - now.length;
  const dir = path.join(evidenceRootFor(run.id), "cell-authz");
  fs.mkdirSync(dir, { recursive: true });
  for (const { s, key } of now) {
    const host = new URL(s.url).hostname;
    const id = `authz-${Date.now()}`;
    const file = path.join(runDirFor(run.id), "scopes", "authz.json");
    const fake = { id: 0, run_id: run.id, host, feature: "authorization scan", cls: "idor", allow: JSON.stringify({ requests: 12 }) } as never;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const mine = cellScope(db, run, scope, fake, id, dir, dbFile);
    fs.writeFileSync(file, JSON.stringify(mine), { mode: 0o600 });
    try {
      // The objects in the owner's answer are ours, so the other account may ask for them.
      const body = String((JSON.parse(fs.readFileSync(s.file, "utf8")) as { response: { body: string } }).response.body ?? "");
      learnOwnIds(host, { method: "GET", url: s.url, headers: {}, body: null, account: s.account }, [], body);
      const r = await runWithCellContext({ scopeFile: file, evidenceDir: dir, cellId: id, dbPath: dbFile, worker: true }, () => compareAs(s, scope, dir, o.send));
      out.looked++;
      done.push(key);
      if (r.wrong) {
        const where = `${new URL(s.url).pathname}`;
        const [cell] = insertCells(db, run.id, [{ host, feature: `authorization of GET ${normalEndpoint(where)}`.slice(0, 120), cls: "idor", hint: `[recon] The authorization scan sent ${s.account}'s request ${s.id} (GET ${s.url.slice(0, 300)}) as the others: ${r.wrong}. Answers: ${r.rows.map((x) => `${x.as} ${x.status} ${x.bytes}`).join(", ")}. Look at it with traffic {action: "show", id: "${s.id}"}, find out whether this data is private, prove it with one request of each account, then try the sibling routes and the changing methods on our own objects.` }]);
        out.found.push({ id: s.id, what: `${where}: ${r.wrong}`, cell });
        o.log?.(`authorization scan: ${where}: ${r.wrong}${cell ? `, check #${cell} queued` : ""}`);
      }
    } catch (e) {
      o.log?.(`authorization scan: ${s.url.slice(0, 120)}: ${(e as Error).message.slice(0, 160)}`);
    }
  }
  fs.mkdirSync(path.dirname(DONE(run.id)), { recursive: true });
  fs.writeFileSync(DONE(run.id), JSON.stringify(done));
  return out;
}

import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { accountsForHost } from "./accounts.ts";
import { appOf } from "./apps.ts";
import { matchDupRule } from "./dedup.ts";
import { ESCALATION, getCell, insertCells, listCells, listFeatures, listFindings, listForbidden, listHosts, setAllowance, setRole, type CellRow, type FindingRow, type RunRow } from "./ledger.ts";
import { endpointsIn, normalEndpoint } from "./notes.ts";
import { NEEDS_ACCOUNT } from "./preflight.ts";
import { parseProof } from "./proof.ts";
import { isStaticFile } from "./routes.ts";
import { valuesIn } from "./safety.ts";
import { bannedBy, checkHost, type ScopeConfig } from "./scope.ts";
import { allTraffic, type Seen } from "./shared.ts";
import { SIGNUP } from "./signup.ts";
import { routeOf } from "./traffic.ts";
import { provenAt } from "./validator.ts";
import { evidenceRootFor, runDirFor } from "./worker.ts";

/**
 * Who made a mistake once made it again next door. After a proven bug, code queues checks for the same mistake on
 * the routes beside it and on other hosts. Only routes that recon or a request of this run has shown are used: a
 * guessed one costs a worker and says nothing.
 */
export const VARIANTS_PER_RUN = 30;
/** A variant of a variant still has a reason, one more step is a crawl. */
export const VARIANT_STEPS = 2;
/** Hosts of which nothing says that they run the same application: a look at two, not at all of them. */
const BLIND_HOSTS = 2;

const NO_VARIANTS = new Set([SIGNUP, ESCALATION, "http-smuggling"]);
const BY_PARAMETER = new Set(["xss", "sqli", "ssti", "ssrf"]);
const BY_METHOD = new Set(["idor", "bfla", "auth-bypass"]);
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const VERSION = /^v\d+(?:[._-]\d+)*$/;

interface Route {
  host: string;
  /** Normal form, to compare. */
  key: string;
  /** As the server writes it, ids left out. */
  path: string;
  methods: Set<string>;
  params: Set<string>;
  names: Set<string>;
  /** Classes the recon agent gave it, as JSON. */
  classes: string;
}

interface Spot {
  host: string;
  path: string;
  method: string;
  rank: number;
  step: string;
}

const clean = (p: string): string => routeOf(p.split(/[?#]/)[0]).replace(/(.)\/+$/, "$1");
const keyOf = (p: string): string => normalEndpoint(clean(p));
const parts = (key: string): string[] => key.split("/").filter(Boolean);
const starts = (long: string[], short: string[]): boolean => short.length > 0 && short.every((s, i) => long[i] === s);

/** Routes of this run that exist: known to recon, or asked for by a worker and not answered with 404. */
function knownRoutes(db: DatabaseSync, runId: number, seen: Seen[]): Route[] {
  const out = new Map<string, Route>();
  const put = (host: string, method: string, raw: string, params: string[], name = "", classes = ""): void => {
    const p = clean(raw);
    if (!p.startsWith("/") || isStaticFile({ name: "", endpoint: p })) return;
    const id = `${host} ${keyOf(p)}`;
    const r = out.get(id) ?? { host, key: keyOf(p), path: p, methods: new Set<string>(), params: new Set<string>(), names: new Set<string>(), classes: "" };
    r.methods.add(method);
    for (const x of params) if (/^[\w.[\]-]{1,40}$/.test(x)) r.params.add(x);
    if (name) r.names.add(name);
    r.classes += classes;
    out.set(id, r);
  };
  for (const f of listFeatures(db, runId)) {
    if (f.skip || !f.endpoint) continue;
    const about = f.about ?? "";
    put(f.host, (f.method ?? "GET").toUpperCase(), f.endpoint, [...about.matchAll(/(?:\bquery:|\bbody:|with the parameters) ([^;]+)/g)].flatMap((m) => m[1].split(/,\s*/)), f.name, f.classes ?? "");
    // A signed-in spot is a group: its other routes stand in the text.
    if (/^Routes (?:from|of) /.test(about)) for (const r of about.match(/\/[\w\-./{}]+/g) ?? []) put(f.host, "GET", r.replace(/[.,]+$/, ""), []);
  }
  for (const s of seen) {
    if (!METHODS.includes(s.method) || s.status === 404) continue;
    const u = new URL(s.url);
    put(u.hostname, s.method, u.pathname, valuesIn({ method: s.method, url: `${u.origin}/${u.search}`, body: s.request.body }).map((v) => v.key));
  }
  return [...out.values()];
}

/** The request that proved a finding. A script that ran was proven by a visit, which provenAt does not read. */
function provenBy(runId: number, cellId: number | null): { method: string; host: string; path: string } | undefined {
  const m = /^(\S+) ([^/\s]+)(\/.*)$/.exec(provenAt(runId, cellId) ?? "");
  if (m) return { method: m[1], host: m[2], path: m[3] };
  try {
    const { attack } = parseProof(fs.readFileSync(path.join(runDirFor(runId), "answers", `validate-cell-${cellId}.md`), "utf8"));
    const { visit } = JSON.parse(fs.readFileSync(path.join(evidenceRootFor(runId), `cell-${cellId}`, "validator", path.basename(attack)), "utf8")) as { visit: { url: string } };
    const u = new URL(visit.url);
    return { method: "GET", host: u.hostname, path: u.pathname };
  } catch {
    return undefined;
  }
}

/** Where a class was tested in this run: "host /route" and the checks that did it. */
function testedSpots(db: DatabaseSync, runId: number, cls: string, seen: Seen[]): Map<string, Set<number>> {
  const out = new Map<string, Set<number>>();
  const add = (host: string, p: string, id: number): void => void out.set(`${host} ${keyOf(p)}`, (out.get(`${host} ${keyOf(p)}`) ?? new Set<number>()).add(id));
  const features = listFeatures(db, runId);
  // A check that failed or was blocked has shown nothing. One that waits for the planner may never run; leads run by themselves.
  const cells = new Map(listCells(db, runId).filter((c) => c.cls === cls && c.state !== "failed" && c.verdict !== "blocked" && (!["queued", "parked"].includes(c.state) || /^\[(?:recon|app|team|variant)\] /.test(c.hint ?? ""))).map((c) => [c.id, c]));
  for (const c of cells.values()) {
    const own = /^\[variant\] [\s\S]*The same mistake on \S+ (\/\S*): /.exec(c.hint ?? "")?.[1] ?? features.find((f) => f.host === c.host && f.name === c.feature)?.endpoint;
    for (const p of [...(own ? [own] : []), ...endpointsIn(c.feature)]) add(c.host, p, c.id);
  }
  for (const f of listFindings(db, runId)) {
    const at = f.cell_id && cells.has(f.cell_id) ? provenBy(runId, f.cell_id) : undefined;
    if (at) add(at.host, at.path, f.cell_id!);
  }
  // A test has a control next to it, so a route that a check asked for only once was read and not tested.
  const once = new Set<string>();
  for (const s of seen) {
    const id = Number(s.id.split("/")[0]);
    if (!cells.has(id)) continue;
    const u = new URL(s.url);
    const k = `${id} ${u.hostname} ${keyOf(u.pathname)}`;
    if (once.has(k)) add(u.hostname, u.pathname, id);
    once.add(k);
  }
  return out;
}

/** How near a route lies to the proven one; undefined when they have nothing to do with each other. */
function nearness(at: string[], r: Route): number | undefined {
  const k = parts(r.key);
  const plain = (x: string[]): string => x.filter((s) => !VERSION.test(s)).join("/");
  if (!at.length || !k.length) return undefined;
  if (plain(k) === plain(at)) return 30;
  const noun = at.findLastIndex((s) => s !== "{id}");
  const other = k.length === at.length ? at.flatMap((s, i) => (s === k[i] ? [] : [i])) : [];
  // One other noun: /api/reports/{id} and /api/invoices/{id}. Another first part is another area or language of the site.
  if (other.length === 1 && (other[0] === noun || other[0] > 0) && at[other[0]] !== "{id}" && k[other[0]] !== "{id}") return 0;
  if (starts(k, at)) return Math.min(9, k.length - at.length);
  // The list above an entry, or the entry an action belongs to.
  if (at.length - k.length === 1 && starts(at, k) && (at.at(-1) === "{id}" || k.at(-1) === "{id}")) return 11;
  if (noun > 0 && starts(k, at.slice(0, noun))) return r.params.size || k.includes("{id}") ? 40 : 50;
  return undefined;
}

function firstStep(cls: string, f: string, params: string[]): string {
  const where = params.length ? params.slice(0, 6).join(", ") : "each parameter";
  const steps: Record<string, string> = {
    idor: "take an id that one account of ours owns here, then ask for it as the other account and without a session, next to the owner's own request",
    bfla: "send it as our account with the least rights and without a session, next to an account that may",
    "auth-bypass": `send it without a session, then in the way that worked for ${f}, next to a signed-in request`,
    xss: `put a harmless mark in ${where}, see where it lands, then run the kind of payload of ${f} with xss_check`,
    sqli: `send a quote, then a true and a false condition in ${where}, next to a control`,
    ssti: `send arithmetic in the template syntax of ${f} in ${where}, next to a control`,
    ssrf: `put the kind of address that worked for ${f} in ${where}, next to a harmless one`,
  };
  return steps[cls] ?? `repeat here the step that proved ${f}, with objects of our own and next to a control`;
}

/** How many proven bugs in a row led to this check by way of variants. */
function stepsTo(db: DatabaseSync, findings: FindingRow[], cell: CellRow): number {
  let n = 0;
  for (let c: CellRow | undefined = cell; c && n < VARIANT_STEPS; n++) {
    const from: number = Number(/^\[variant\] F(\d+) /.exec(c.hint ?? "")?.[1] ?? 0);
    if (!from) break;
    const before: number | null | undefined = findings.find((f) => f.id === from)?.cell_id;
    c = before ? getCell(db, before) : undefined;
  }
  return n;
}

/** Checks for the same mistake on sibling routes and other hosts, once per proven finding, the best first. */
export function queueVariants(db: DatabaseSync, run: RunRow, scope: ScopeConfig, cell: CellRow, finding: FindingRow, max = 6): CellRow[] {
  if (!/^(?:passed|downgraded)$/.test(finding.validator_state ?? "") || finding.report_state === "duplicate") return [];
  if (NO_VARIANTS.has(cell.cls) || appOf(cell.host)) return [];
  const all = listCells(db, run.id).filter((c) => c.hint?.startsWith("[variant] "));
  const room = Math.min(max, VARIANTS_PER_RUN - all.length);
  if (room <= 0 || all.some((c) => c.hint!.startsWith(`[variant] F${finding.id} `)) || stepsTo(db, listFindings(db, run.id), cell) >= VARIANT_STEPS) return [];
  const now: ScopeConfig = { ...scope, forbidden: listForbidden(db, run.id) };
  const proven = provenBy(run.id, cell.id);
  if (!proven || !checkHost(proven.host, now).allowed) return [];

  const seen = allTraffic(run.id);
  const routes = knownRoutes(db, run.id, seen);
  const tested = testedSpots(db, run.id, cell.cls, seen);
  const key = keyOf(proven.path);
  const at = parts(key);
  const f = `F${finding.id}`;
  // provenAt writes small letters; a server may not take them.
  const mine = routes.find((r) => r.host === proven.host && r.key === key)?.path ?? clean(proven.path);
  const spots: Spot[] = [];
  const add = (s: Spot, names: string[] = []): void => {
    const url = `https://${s.host}${s.path}`;
    if (!checkHost(s.host, now).allowed || !URL.canParse(url) || bannedBy(new URL(url), now, s.method)) return;
    if (NEEDS_ACCOUNT.has(cell.cls) && !accountsForHost(scope.accounts_file, s.host).length) return;
    // A rule for a known duplicate names the feature as recon called it, not as this check is called.
    if (names.some((n) => matchDupRule(db, s.host, n, cell.cls))) return;
    spots.push(s);
  };
  const methodOf = (r: Route): string => (r.methods.has(proven.method) ? proven.method : r.methods.has("GET") ? "GET" : [...r.methods][0]);
  const takes = (r: Route): boolean => !BY_PARAMETER.has(cell.cls) || r.params.size > 0 || r.classes.includes(`"${cell.cls}"`) || (cell.cls === "sqli" && r.key.includes("{id}"));

  for (const r of routes) {
    if (r.host !== proven.host || r.key === key || tested.has(`${r.host} ${r.key}`) || !takes(r)) continue;
    const rank = nearness(at, r);
    if (rank !== undefined) add({ host: r.host, path: r.path, method: methodOf(r), rank, step: firstStep(cell.cls, f, [...r.params]) }, [...r.names]);
  }
  if (BY_METHOD.has(cell.cls) && ![...(tested.get(`${proven.host} ${key}`) ?? [])].some((id) => id !== cell.id)) {
    add({ host: proven.host, path: mine, method: METHODS.filter((m) => m !== proven.method).join("/"), rank: 10, step: "see with OPTIONS or from the errors which of these it takes, then send one that changes nothing to an object that one account of ours owns, as the other account and without a session" });
  }

  const word = (h: string): string => /^(?!www)[a-z]{2,}/.exec(h)?.[0] ?? "";
  const above = at.slice(0, Math.max(0, at.findLastIndex((s) => s !== "{id}")));
  for (const { host } of listHosts(db, run.id, "live")) {
    if (host === proven.host || appOf(host)) continue;
    const there = routes.filter((r) => r.host === host);
    // Every host has a first page, so that says nothing.
    const same = at.length ? there.find((r) => r.key === key) : undefined;
    const known = same ?? (/^(?:root|signed-in-app)$/.test(cell.feature) ? undefined : there.find((r) => r.names.has(cell.feature) && takes(r)));
    if (tested.has(`${host} ${known?.key ?? key}`)) continue;
    const like = (word(host) !== "" && word(host) === word(proven.host)) || there.some((r) => starts(parts(r.key), above));
    const step = firstStep(cell.cls, f, [...(known ?? routes.find((r) => r.host === proven.host && r.key === key))?.params ?? []]);
    add({ host, path: known?.path ?? mine, method: known ? methodOf(known) : proven.method, rank: same ? 20 : known ? 21 : like ? 22 : 60, step: known ? step : `ask once whether this host has the route at all, and stop if not; then ${step}` }, [...(known?.names ?? [])]);
  }

  let blind = 0;
  const best = spots.sort((a, b) => a.rank - b.rank).filter((s) => s.rank < 60 || blind++ < BLIND_HOSTS).slice(0, room);
  const what = String(finding.summary ?? "").replace(/\s+/g, " ").trim().slice(0, 300).replace(/[.\s]+$/, "");
  const ids = insertCells(
    db,
    run.id,
    best.map((s) => {
      const head = `same mistake as ${f}: ${s.method} `;
      // The end of a long address says which one it is.
      const short = head.length + s.path.length > 120 ? `…${s.path.slice(head.length - 119)}` : s.path;
      return { host: s.host, feature: head + short, cls: cell.cls, hint: `[variant] ${f} (${finding.severity ?? "?"}) was proven on ${proven.method} ${proven.host}${mine}: ${what}. The same mistake on ${s.method} ${s.path}: ${s.step}. NOT CONFIRMED is a good answer; do not prove ${f} again.` };
    }),
  );
  for (const id of ids) {
    setRole(db, id, cell.role ?? null);
    setAllowance(db, id, { script: scope.may?.script !== false, callback: scope.may?.callback !== false, requests: 25, why: `the same mistake as ${f}` });
  }
  return ids.map((id) => getCell(db, id)!);
}

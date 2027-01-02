import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { addFinding, addForbidden, allowanceOf, createRun, finishCell, getCell, getRun, insertCells, listCells, listFindings, openDb, setRole, updateFinding, upsertFeature, upsertHost, type CellRow, type FindingRow, type RunRow } from "./ledger.ts";
import { addDupRule } from "./dedup.ts";
import { reconLeads } from "./planner.ts";
import { resetCounters, type ScopeConfig } from "./scope.ts";
import { queueVariants, VARIANTS_PER_RUN } from "./variants.ts";
import { evidenceRootFor, runDirFor } from "./worker.ts";

interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

/** After a proven bug the same mistake is looked for next door. A ledger and saved requests, no network and no model. */
export async function runVariantChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-variant-"));
  const keep = ["PI_BUGHUNT_CONFIG", "PI_BUGHUNT_STATE_DIR", "PI_BUGHUNT_DB", "PI_BUGHUNT_SCOPE"].map((k) => [k, process.env[k]] as const);
  for (const [k] of keep) delete process.env[k];
  const cfg = path.join(tmp, "config.json");
  fs.writeFileSync(cfg, JSON.stringify({ state_dir: path.join(tmp, "state"), header: { name: "X-T", value: "t" } }));
  process.env.PI_BUGHUNT_CONFIG = cfg;
  const check = async (name: string, fn: () => string | true) => {
    try {
      const r = fn();
      out.push({ name, ok: r === true, detail: r === true ? "" : r });
    } catch (e) {
      out.push({ name, ok: false, detail: `error=${e instanceof Error ? (e.stack ?? e.message).slice(0, 500) : e}` });
    }
  };
  const db = openDb();
  const accounts_file = path.join(tmp, "accounts.json");
  fs.writeFileSync(accounts_file, JSON.stringify({ sessions: Object.fromEntries(["A", "B"].map((n) => [n, { hosts: ["api.example.test", "api-eu.example.test", "no.example.test"], headers: { Authorization: `Bearer ${n}` } }])) }));
  const scope: ScopeConfig = { in_scope: ["*.example.test"], out_of_scope: ["no.example.test"], accounts_file, max_requests: 10, min_interval_ms: 2000 };
  const API = "api.example.test";

  let run: RunRow;
  const fresh = (...hosts: string[]): void => {
    run = getRun(db, createRun(db, { target: "variants", program: "variants", goal: "g", brief_path: "", scope_json: JSON.stringify(scope) }))!;
    for (const host of hosts) upsertHost(db, run.id, { host, status: "live" });
  };
  const route = (host: string, endpoint: string, about = "", method = "GET", name = `url ${endpoint}`): number => upsertFeature(db, run.id, { host, name, endpoint, method, about });
  const save = (dir: string, name: string, v: unknown): void => {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, name), JSON.stringify(v));
  };
  /** Requests that a check sent, as the http tool saves them. */
  const sent = (cell: number, ...list: Array<[string, string, number?]>): void =>
    list.forEach(([method, url, status], i) => save(path.join(evidenceRootFor(run.id), `cell-${cell}`), `http-${String(i + 1).padStart(2, "0")}-${method}-x.json`, { at: `2027-01-01T00:00:${String(i).padStart(2, "0")}Z`, request: { method, url, account: "A", headers: {}, body: null }, response: { status: status ?? 200, bytes: 50, headers: { "content-type": "application/json" }, sha256: "0", body: "{}" } }));
  /** A check, its finding, and what its validator saved. */
  const proven = (cls: string, method: string, url: string, o: { cell?: CellRow; state?: string; feature?: string } = {}): { cell: CellRow; f: FindingRow } => {
    const u = new URL(url);
    const id = o.cell?.id ?? insertCells(db, run.id, [{ host: u.hostname, feature: o.feature ?? `url ${u.pathname}`, cls }])[0];
    finishCell(db, id, { state: "done", verdict: "confirmed" });
    const attack = cls === "xss" ? "browser-02-x.json" : `http-02-${method}-x.json`;
    save(path.join(evidenceRootFor(run.id), `cell-${id}`, "validator"), attack, cls === "xss" ? { visit: { url } } : { request: { method, url } });
    fs.mkdirSync(path.join(runDirFor(run.id), "answers"), { recursive: true });
    fs.writeFileSync(path.join(runDirFor(run.id), "answers", `validate-cell-${id}.md`), `VERDICT: PASS\nPROOF: victim_data\nATTACK: ${attack}\nCONTROL: none`);
    const f = addFinding(db, { run_id: run.id, cell_id: id, host: u.hostname, title: "t", severity: "High", summary: "B reads the report\nof A.", validator_state: o.state ?? "passed" });
    return { cell: getCell(db, id)!, f: listFindings(db, run.id).find((x) => x.id === f)! };
  };
  const spots = (list: CellRow[]): string => list.map((c) => `${c.host.split(".")[0]} ${c.feature.replace(/^same mistake as F\d+: /, "")}`).join(" | ");
  const queue = (p: { cell: CellRow; f: FindingRow }, max?: number, s = scope): CellRow[] => queueVariants(db, run, s, p.cell, p.f, max);
  const same = (got: string, want: string): string | true => got === want || `got ${got}\nwant ${want}`;
  const OTHERS = "POST/PUT/PATCH/DELETE /api/reports/{id}";

  await check("variants: the nearest siblings first, then the other methods and the list, other hosts, other versions", () => {
    fresh(API, "api-eu.example.test");
    for (const e of ["/api/health", "/api/teams/{id}/notes/all", "/api/v2/reports/{id}", "/api/reports", "/api/Invoices/{id}", "/blog/reports/{id}", "/api/reports/{id}/export", "/api/reports/logo.png", "/about"]) route(API, e);
    const p = proven("idor", "GET", `https://${API}/api/reports/7102`);
    setRole(db, p.cell.id, "api");
    p.cell = getCell(db, p.cell.id)!;
    const got = queue(p, 9);
    const first = got[0];
    const want = `[variant] F${p.f.id} (High) was proven on GET ${API}/api/reports/{id}: B reads the report of A. The same mistake on GET /api/Invoices/{id}: take an id that one account of ours owns here, then ask for it as the other account and without a session, next to the owner's own request. NOT CONFIRMED is a good answer; do not prove F${p.f.id} again.`;
    const a = allowanceOf(first);
    const ok = same(spots(got), `api GET /api/Invoices/{id} | api GET /api/reports/{id}/export | api ${OTHERS} | api GET /api/reports | api-eu GET /api/reports/{id} | api GET /api/v2/reports/{id} | api GET /api/teams/{id}/notes/all | api GET /api/health`);
    if (ok !== true) return ok;
    if (first.hint !== want) return `${first.hint}`;
    const all = reconLeads(db, run, scope, 20).map((c) => c.id).join();
    return (first.cls === "idor" && first.role === "api" && first.state === "queued" && a.script === true && a.callback === true && a.requests === 25 && !a.race && !a.raw && all === got.map((c) => c.id).join() && got.every((c) => c.feature.length <= 120)) || JSON.stringify({ first, all });
  });

  await check("variants: at most six, once per finding, and a power the operator turned off stays off", () => {
    fresh(API);
    for (let i = 0; i < 9; i++) route(API, `/api/thing${i}/{id}`);
    const p = proven("idor", "GET", `https://${API}/api/reports/7102`);
    const got = queue(p, undefined, { ...scope, may: { script: false, callback: false } });
    const a = allowanceOf(got[0]);
    return (got.length === 6 && queue(p).length === 0 && a.script === false && a.callback === false) || `${spots(got)} ${JSON.stringify(a)}`;
  });

  await check("variants: what this class tested already is left out, also under another name; another class or a blocked check does not count", () => {
    fresh(API);
    for (const e of ["a", "b", "c", "d", "e", "f"]) route(API, `/api/${e}x/{id}`, "", "GET", e === "a" ? "Customer page" : undefined);
    const p = proven("idor", "GET", `https://${API}/api/reports/7102`);
    const [named, called, other, blocked] = insertCells(db, run.id, [{ host: API, feature: "Customer page", cls: "idor" }, { host: API, feature: "the whole API", cls: "idor" }, { host: API, feature: "url /api/dx/{id}", cls: "sqli" }, { host: API, feature: "url /api/ex/{id}", cls: "idor" }]);
    for (const id of [named, called, other]) finishCell(db, id, { state: "done", verdict: "not_confirmed" });
    finishCell(db, blocked, { state: "done", verdict: "blocked" });
    // Twice, as the owner and as the other: a test. Once: only read.
    sent(called, ["GET", `https://${API}/api/bx/1`], ["GET", `https://${API}/api/bx/2`], ["GET", `https://${API}/api/cx/1`]);
    return same(spots(queue(p, 9)), `api GET /api/cx/{id} | api GET /api/dx/{id} | api GET /api/ex/{id} | api GET /api/fx/{id} | api ${OTHERS}`);
  });

  await check("variants: routes that only the traffic shows count, those that answered 404 and raw requests do not", () => {
    fresh(API);
    const p = proven("bfla", "GET", `https://${API}/api/reports/7102`);
    sent(p.cell.id, ["DELETE", `https://${API}/api/orders/5`], ["GET", `https://${API}/api/guess/5`, 404], ["RAW", `https://${API}/api/raw/5`], ["GET", `https://${API}/api/app.js`]);
    return same(spots(queue(p)), `api DELETE /api/orders/{id} | api ${OTHERS}`);
  });

  await check("variants: out of scope, dead, without an account of ours, ruled out or a known duplicate: not offered", () => {
    fresh(API, "no.example.test", "api-us.example.test", "api-eu.example.test");
    upsertHost(db, run.id, { host: "api-old.example.test", status: "dead" });
    upsertHost(db, run.id, { host: "android:com.example.app", status: "live" });
    for (const e of ["/api/banned/{id}", "/api/known/{id}", "/api/fine/{id}"]) route(API, e);
    addForbidden(db, run.id, { host: API, path: "/api/banned", method: "" }, "the operator");
    addDupRule(db, { host_glob: API, cls: "idor", feature_glob: "url /api/known*" });
    const mine = spots(queue(proven("idor", "GET", `https://${API}/api/reports/7102`)));
    // No account is needed to look at a page without signing in.
    const open = spots(queue(proven("auth-bypass", "GET", `https://${API}/api/staff/list`)));
    return same(`${mine} || ${open}`, `api GET /api/fine/{id} | api ${OTHERS} | api-eu GET /api/reports/{id} || api POST/PUT/PATCH/DELETE /api/staff/list | api-eu GET /api/staff/list | api-us GET /api/staff/list`);
  });

  await check("variants: a host that shows the route comes before one that only looks alike, and of unknown hosts two at most", () => {
    fresh("shop.example.test", "one.example.test", "two.example.test", "three.example.test", "shop-b.example.test", "zoo.example.test");
    route("zoo.example.test", "/find", "recon found https://zoo.example.test/find with the parameters q");
    return same(spots(queue(proven("xss", "GET", "https://shop.example.test/find?q=x"), 9)), "zoo GET /find | shop-b GET /find | one GET /find | three GET /find");
  });

  await check("variants: an XSS on /search offers the sibling that takes parameters, not a picture and not a plain page", () => {
    fresh("www.example.test");
    route("www.example.test", "/about");
    route("www.example.test", "/logo.png", "recon found https://www.example.test/logo.png with the parameters size");
    route("www.example.test", "/find", "recon found https://www.example.test/find with the parameters q, page");
    const got = queue(proven("xss", "GET", "https://www.example.test/search?q=%3Csvg%3E"));
    return (spots(got) === "www GET /find" && got[0].hint!.includes("put a harmless mark in q, page,") && got[0].hint!.includes("was proven on GET www.example.test/search:")) || `${spots(got)} ${got[0]?.hint}`;
  });

  await check("variants: a killed, unproven or duplicate finding, a sign-up, an escalation, smuggling and an app get none", () => {
    fresh(API);
    route(API, "/api/invoices/{id}");
    const at = `https://${API}/api/reports/7102`;
    const bad = ["killed", "unproven", "pending"].map((state) => queue(proven("idor", "GET", at, { state, feature: state })).length);
    const twin = proven("idor", "GET", at, { feature: "twin" });
    updateFinding(db, twin.f.id, { report_state: "duplicate" });
    twin.f = listFindings(db, run.id).find((f) => f.id === twin.f.id)!;
    const classes = ["signup", "escalation", "http-smuggling"].map((cls) => queue(proven(cls, "GET", at)).length);
    const app = proven("idor", "GET", at, { cell: getCell(db, insertCells(db, run.id, [{ host: "android:com.example.app", feature: "x", cls: "idor" }])[0]) });
    // Without a saved proof nobody knows what the bug is next to.
    const bare = proven("idor", "GET", at, { feature: "no proof" });
    fs.rmSync(path.join(runDirFor(run.id), "answers", `validate-cell-${bare.cell.id}.md`));
    const got = [...bad, queue(twin).length, ...classes, queue(app).length, queue(bare).length].join();
    const down = queue(proven("idor", "GET", at, { state: "downgraded", feature: "down" })).length;
    return (got === "0,0,0,0,0,0,0,0,0" && down > 0) || `${got} ${down}`;
  });

  await check("variants: a chain ends after two steps, and the other methods of an address are offered once", () => {
    fresh(API);
    for (const e of ["a", "b", "c"]) route(API, `/api/${e}x/{id}`);
    const one = queue(proven("idor", "GET", `https://${API}/api/reports/7102`), 2);
    const two = queue(proven("idor", "GET", `https://${API}/api/ax/1`, { cell: one[0] }));
    const three = queue(proven("idor", "GET", `https://${API}/api/cx/1`, { cell: two[0] }));
    // The other methods of one address, found by the check for the other methods: the rest of them is no news.
    fresh(API);
    const methods = queue(proven("idor", "GET", `https://${API}/api/reports/7102`));
    const again = queue(proven("idor", "PUT", `https://${API}/api/reports/7102`, { cell: methods[0] }));
    return same([one, two, three, methods, again].map(spots).join(" || "), `api GET /api/ax/{id} | api GET /api/bx/{id} || api GET /api/cx/{id} | api POST/PUT/PATCH/DELETE /api/ax/{id} ||  || api ${OTHERS} || `);
  });

  await check("variants: a run gets thirty at most", () => {
    fresh(API);
    for (let i = 0; i < 60; i++) route(API, `/api/thing${i}/{id}`);
    const n = Array.from({ length: 7 }, (_, i) => queue(proven("idor", "GET", `https://${API}/api/first${i}/7102`)).length);
    const all = listCells(db, run.id).filter((c) => c.hint?.startsWith("[variant] "));
    return (n.join() === "6,6,6,6,6,0,0" && all.length === VARIANTS_PER_RUN && new Set(all.map((c) => c.hint!.split("The same mistake on ")[1])).size === all.length) || `${n} ${all.length}`;
  });

  db.close();
  for (const [k, v] of keep) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  resetCounters();
  fs.rmSync(tmp, { recursive: true, force: true });
  return out;
}

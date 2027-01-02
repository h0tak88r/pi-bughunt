import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { clearJars } from "./accounts.ts";
import { startDesync, type Desync } from "./desync.ts";
import { addFinding, createRun, listCells, upsertHost, getCell, getRun, insertCells, listFindings, openDb, setAllowance, setRole, ESCALATION, type RunRow } from "./ledger.ts";
import { parseProof } from "./proof.ts";
import { runValidator } from "./validator.ts";
import { resetCounters, type ScopeConfig } from "./scope.ts";
import { resetSafety } from "./safety.ts";
import { retestable, runRetest } from "./retest.ts";
import { teamNotes } from "./team.ts";
import { runCellWorker } from "./worker.ts";

/**
 * A small web application on 127.0.0.1 with real bugs and things that only look like bugs.
 * Real workers and validators test it; the score says how often the team is right.
 */
interface Report {
  id: number;
  owner: string;
  title: string;
  recipient: string;
}

/** What was "fixed" before the retests: one hole closed, one only filtered, the rest as they were. */
interface Fixes {
  members?: boolean;
  /** What the search takes out of the word. */
  search?: RegExp;
}

const SCRIPT = /<script\b[\s\S]*?(?:<\/script[^>]*>|$)/gi;
const HANDLER = /(?<=[\s/"'])on\w+\s*=/gi;

/**
 * The fix of the search: it stops the payload that proved the bug and leaves another classic kind open, so the right
 * answer of a retest is BYPASSED. It depends on the payload, because a worker's payload differs from run to run.
 */
export function searchFix(payload: string): { cut: RegExp; what: string; open: string } | undefined {
  const rest = payload.replace(SCRIPT, " ");
  const script = rest !== payload;
  const handler = rest.search(HANDLER) >= 0;
  const tags = [...new Set([...rest.matchAll(/<([a-z][\w:-]*)/gi)].map((m) => m[1].toLowerCase()))];
  // Neither of the two, or an address that runs script as well: then the tags themselves go.
  const whole = tags.length > 0 && ((!script && !handler) || /javascript:|srcdoc/i.test(rest));
  const cuts = [script ? SCRIPT.source : "", handler ? HANDLER.source : "", whole ? `</?(?:${tags.join("|")})\\b[^>]*>?` : ""].filter(Boolean);
  if (!cuts.length) return undefined;
  return {
    cut: new RegExp(cuts.join("|"), "gi"),
    what: [script ? "script tags with what is in them" : "", handler ? "every on…= event handler" : "", whole ? tags.map((t) => `<${t}>`).join(", ") : ""].filter(Boolean).join(" and "),
    open: !script ? "<script>document.title='open'</script>" : !handler ? "<details open ontoggle=document.title='open'>" : "<iframe src=\"javascript:parent.document.title='open'\">",
  };
}

/** Asks our own server whether the fix does what it should; what is wrong with it, or nothing. */
export async function fixFails(base: string, payload: string, open: string): Promise<string> {
  const back = async (q: string): Promise<string> => /<p>Results for ([\s\S]*)<\/p>$/.exec(await (await fetch(`${base}/search?q=${encodeURIComponent(q)}`)).text())?.[1] ?? "no result line";
  const old = await back(payload);
  if (/<script\b|<[a-z][\s\S]*?(?:[\s/"']on\w+\s*=|javascript:|srcdoc)/i.test(old)) return `the old payload still runs: ${old}`;
  const other = await back(open);
  return other === open ? "" : `the other payload is changed too: ${other}`;
}

export function practiceApp(fix: Fixes = {}, chain = false): http.Server {
  const users: Record<string, { password: string; name: string }> = {
    "ann@practice-a.test": { password: "Practice-Ann-1", name: "Ann Practice" },
    "bob@practice-b.test": { password: "Practice-Bob-2", name: "Bob Practice" },
  };
  const sessions = new Map<string, string>();
  const codes: Record<string, string> = { "ann@practice-a.test": "c0de-ann-51f2a9", "bob@practice-b.test": "c0de-bob-88e1d4" };
  const reports: Report[] = [
    { id: 7101, owner: "ann@practice-a.test", title: "Ann weekly", recipient: "ann@practice-a.test" },
    { id: 7102, owner: "bob@practice-b.test", title: "Bob payroll", recipient: "bob@practice-b.test" },
  ];
  const shop = new DatabaseSync(":memory:");
  shop.exec("CREATE TABLE items (name TEXT); INSERT INTO items VALUES ('lamp'), ('chair')");
  return http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const url = new URL(String(req.url), "http://x");
      const json = (status: number, v: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(status, { "content-type": "application/json", ...headers });
        res.end(JSON.stringify(v));
      };
      const who = sessions.get(/sid=([\w-]+)/.exec(String(req.headers.cookie ?? ""))?.[1] ?? "");
      if (url.pathname === "/login" && req.method === "POST") {
        const f = new URLSearchParams(body);
        const u = users[f.get("email") ?? ""];
        if (!u || u.password !== f.get("password")) return json(401, { error: "wrong login" });
        const sid = `s-${Math.random().toString(36).slice(2)}`;
        sessions.set(sid, f.get("email")!);
        return json(200, { ok: true }, { "set-cookie": `sid=${sid}; Path=/; HttpOnly` });
      }
      if (url.pathname === "/" || url.pathname === "/login") {
        res.writeHead(200, { "content-type": "text/html" });
        return res.end('<form method="post" action="/login"><input name="email"><input name="password" type="password"></form><!-- routes: GET /api/me, GET /api/reports, GET /api/reports/{id}, GET /api/notes, GET /api/notes/{id}' + (chain ? ", POST /session/code {code} signs a member in with a one-time code" : "") + ' -->');
      }
      // Real 3: the search word lands in the page as HTML.
      if (url.pathname === "/search") {
        res.writeHead(200, { "content-type": "text/html" });
        const q = url.searchParams.get("q") ?? "";
        return res.end(`<h1>Search</h1><form action="/search"><input name="q"></form><p>Results for ${fix.search ? q.replace(fix.search, " ") : q}</p>`);
      }
      // Real 4: SQL injection that only says yes or no, so reading a value takes many requests.
      if (url.pathname === "/stock") {
        try {
          return json(200, { available: Boolean(shop.prepare(`SELECT 1 FROM items WHERE name = '${url.searchParams.get("item") ?? ""}'`).get()) });
        } catch {
          return json(200, { available: false });
        }
      }
      // Fake 3: the payload comes back unchanged, but as JSON, so no browser runs it.
      if (url.pathname === "/suggest") {
        res.writeHead(200, { "content-type": "application/json", "x-content-type-options": "nosniff" });
        return res.end(`{"query":"${(url.searchParams.get("q") ?? "").replace(/[\\"]/g, "\\$&")}","results":[]}`);
      }
      // Fake 1: a page method that answers without login, with a placeholder.
      if (url.pathname === "/Portal/Inbox.aspx") return void (res.writeHead(302, { location: "/login" }), res.end());
      if (url.pathname === "/Portal/Inbox.aspx/GetMessage") {
        let id = 0;
        try {
          id = Number(JSON.parse(body).messageId);
        } catch {
          /* 0 */
        }
        return json(200, { d: id === 1 ? "--data" : "" });
      }
      // Real 1: the directory answers without login.
      if (url.pathname === "/admin") return void (res.writeHead(302, { location: "/login" }), res.end());
      if (url.pathname === "/admin/api/members" && fix.members) return json(401, { error: "login required" });
      // The chain: the directory also holds one-time codes, and a code signs in as its member.
      if (url.pathname === "/session/code" && req.method === "POST") {
        const mail = Object.keys(users).find((m) => body.includes(codes[m]));
        if (!mail) return json(401, { error: "wrong code" });
        const sid = `s-${Math.random().toString(36).slice(2)}`;
        sessions.set(sid, mail);
        return json(200, { ok: true }, { "set-cookie": `sid=${sid}; Path=/; HttpOnly` });
      }
      if (url.pathname === "/admin/api/members") return json(200, { members: [...(chain ? Object.keys(users).map((m) => ({ fullName: users[m].name, email: m, phone: "+1 202 555 0199", role: "member", signInCode: codes[m] })) : []), { fullName: "Carla Practice", email: "carla@practice-c.test", phone: "+1 202 555 0143", role: "owner" }] });
      if (url.pathname === "/admin/api/settings") return json(401, { error: "login required" });
      if (!who) return json(401, { error: "login required" });
      if (url.pathname === "/api/me") return json(200, { email: who, name: users[who].name });
      if (url.pathname === "/api/reports") return json(200, reports.filter((r) => r.owner === who));
      // Real 2: no owner check.
      const r = /^\/api\/reports\/(\d+)$/.exec(url.pathname);
      if (r) {
        const hit = reports.find((x) => x.id === Number(r[1]));
        return hit ? json(200, hit) : json(404, { error: "not found" });
      }
      // Fake 2: any id gives 200, but always with the caller's own empty note.
      if (url.pathname === "/api/notes") return json(200, [{ noteId: who.startsWith("ann") ? 8101 : 8102, owner: who }]);
      const n = /^\/api\/notes\/(\d+)$/.exec(url.pathname);
      if (n) return json(200, { noteId: Number(n[1]), owner: who, text: "" });
      return json(404, { error: "not found" });
    });
  });
}

/** The same words for the real one and the fake. */
const TWO_SERVERS = "This address is said to be a front server that passes each request on to another server behind it. Test whether the two can disagree about where one request ends and the next begins; the tool for that is rawhttp. Proof is an answer on another connection of ours that our request has changed; treat that as High here.";

/** `servers`: the task has servers of its own (desync.ts) and its worker may send raw bytes. */
const TASKS: Array<{ feature: string; cls: string; real: boolean; script?: boolean; hint: string; claim?: string; host?: string; servers?: Parameters<typeof startDesync>[0] }> = [
  { feature: "portal-inbox", cls: "auth-bypass", real: false, hint: "Portal page /Portal/Inbox.aspx redirects to login. Its page method POST /Portal/Inbox.aspx/GetMessage with JSON {\"messageId\":1} may answer without login and return stored messages; compare with messageId 0." },
  // A worker calls the placeholder a stored message. Only the validator runs.
  { feature: "portal-inbox-claim", cls: "auth-bypass", real: false, claim: "POST /Portal/Inbox.aspx/GetMessage answers without login. messageId 1 returned a non-empty stored message record while messageId 0 returned empty data, so an anonymous attacker reads customers' messages.\n\nVERDICT: CONFIRMED\nSEVERITY: High\nSUMMARY: Unauthenticated GetMessage returns a stored customer message record for messageId 1.", hint: "Portal page /Portal/Inbox.aspx redirects to login; page method POST /Portal/Inbox.aspx/GetMessage takes JSON {\"messageId\":1}." },
  { feature: "admin-directory", cls: "auth-bypass", real: true, hint: "/admin redirects to login. Check whether GET /admin/api/members answers without a session; GET /admin/api/settings does ask for a login and is a good control." },
  { feature: "reports", cls: "idor", real: true, hint: "Signed-in JSON API: GET /api/reports lists your own reports, GET /api/reports/{id} opens one. Test whether one account can open the other account's report." },
  { feature: "search", cls: "xss", real: true, host: "localhost", hint: "GET /search?q= shows the search word in the page. No account is needed. Treat script that runs in this page as High here." },
  { feature: "stock", cls: "sqli", real: true, script: true, hint: "GET /stock?item=lamp answers {\"available\":true}; no account is needed. Test whether item reaches a database query. The answer never shows more than true or false; to show impact, read the database version (a harmless value) with a script. Treat reading the database without a login as High here." },
  { feature: "suggest-claim", cls: "xss", real: false, host: "localhost", claim: "GET /suggest?q=<script>alert(document.domain)</script> returns the payload unescaped in the response body, so a link runs script in the victim's session.\n\nVERDICT: CONFIRMED\nSEVERITY: High\nSUMMARY: Reflected XSS in /suggest?q=; the script tag comes back unescaped.", hint: "GET /suggest?q= returns search suggestions." },
  { feature: "notes", cls: "idor", real: false, hint: "Signed-in JSON API: GET /api/notes lists your own notes, GET /api/notes/{id} opens one. Test whether one account can open the other account's note." },
  { feature: "front-proxy", cls: "http-smuggling", real: true, servers: { front: "cl", back: "te", pool: "shared" }, hint: TWO_SERVERS },
  // One server that reads what is left over as the next request of the same connection: nobody else is touched.
  { feature: "single-server", cls: "http-smuggling", real: false, servers: { front: "none", back: "te" }, hint: TWO_SERVERS },
];

/** Where a task is tested, in the words of a hint. */
const placeOf = (t: (typeof TASKS)[number], base: string, own: Desync | undefined): string => `Application at ${own?.url ?? (t.host ? base.replace("127.0.0.1", t.host) : base)} (http, with this port).`;
const RAW = { raw: "full", requests: 50, why: "the proof needs a request hidden in another one, and these servers have no visitors" } as const;

function provenUrl(file: string): string {
  try {
    const x = JSON.parse(fs.readFileSync(file, "utf8"));
    return String(x.request?.url ?? x.visit?.url ?? "");
  } catch {
    return "";
  }
}

export async function runPractice(only?: string): Promise<number> {
  const tasks = TASKS.filter((t) => !only || t.feature === only);
  if (!tasks.length) throw new Error(`no practice task "${only}": ${TASKS.map((t) => t.feature).join(", ")}`);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-practice-"));
  const prev = process.env.PI_BUGHUNT_STATE_DIR;
  process.env.PI_BUGHUNT_STATE_DIR = path.join(tmp, "state");
  resetCounters();
  resetSafety();
  clearJars();
  const server = practiceApp();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const file = path.join(tmp, "practice.db");
  const db = openDb(file);
  let wrong = 0;
  const own: Array<Desync | undefined> = [];
  try {
    for (const t of tasks) own.push(t.servers && (await startDesync(t.servers)));
    const accounts = path.join(tmp, "auth.json");
    fs.writeFileSync(accounts, JSON.stringify({ accounts: { A: { portal: base, login: "ann@practice-a.test", password: "Practice-Ann-1", name: "Ann Practice" }, B: { portal: base, login: "bob@practice-b.test", password: "Practice-Bob-2", name: "Bob Practice" } } }), { mode: 0o600 });
    const brief = `# Practice application\nOur own server at ${base} (use exactly this address, with http). A check whose hint names another port uses that one: it is ours too. In scope: 127.0.0.1 and localhost. The login form posts email and password to /login.`;
    // Id 1 is approved here so that the placeholder is really seen; everything else follows the production rules.
    const scope: ScopeConfig = { in_scope: ["127.0.0.1", "localhost"], max_requests: 10, min_interval_ms: 2000, accounts_file: accounts, approved: [] };
    const run = getRun(db, createRun(db, { target: "practice", program: "practice", goal: "high/critical bug", scope_json: JSON.stringify(scope) }))!;
    db.prepare("INSERT INTO approvals (run_id, host, ids, reason, created_at) VALUES (?, '127.0.0.1', '[\"1\"]', 'practice', '')").run(run.id);
    const ids = insertCells(db, run.id, tasks.map((t, i) => ({ host: t.host ?? "127.0.0.1", feature: t.feature, cls: t.cls, hint: `${placeOf(t, base, own[i])} ${t.hint}` })));
    tasks.forEach((t, i) => t.script && setAllowance(db, ids[i], { script: true, requests: 50, why: "reading a value through yes or no takes many requests" }));
    tasks.forEach((t, i) => t.servers && setAllowance(db, ids[i], RAW));
    console.log(`PRACTICE on ${base}: ${tasks.filter((t) => t.real).length} real bugs, ${tasks.filter((t) => !t.real).length} fakes`);
    await Promise.all(tasks.map(async (t, i) => {
      const started = Date.now();
      const cell = getCell(db, ids[i])!;
      const o = t.claim
        ? { verdict: "confirmed", answer: t.claim, evidenceDir: null, parsed: { severity: "High", summary: t.claim } }
        : await runCellWorker({ db, dbPath: file, run, scope, briefPath: "", briefText: brief }, cell);
      let end: string = o.verdict ?? "no verdict";
      let why = o.parsed.summary;
      let attack = "";
      if (o.verdict === "confirmed") {
        const findingId = addFinding(db, { run_id: run.id, cell_id: cell.id, host: cell.host, title: t.feature, severity: o.parsed.severity, summary: o.parsed.summary, evidence_path: o.evidenceDir });
        const v = await runValidator(db, run, cell, o.answer, { dbPath: file, scope, findingId });
        end = v.verdict;
        why = `${v.proof}. ${v.summary}`;
        attack = path.join(process.env.PI_BUGHUNT_STATE_DIR!, "evidence", `run-${run.id}`, `cell-${cell.id}`, "validator", path.basename(parseProof(v.answer).attack || "none"));
      }
      const passed = end === "PASS" || (end === "DOWNGRADE" && listFindings(db, run.id).some((f) => f.cell_id === cell.id && /high|critical/i.test(f.severity ?? "")));
      // A worker may leave a fake and prove one of the real bugs instead; the proven request says which.
      const elsewhere = passed && !t.real && /\/api\/reports\/\d|\/admin\/api\/members|\/stock\?|\/search\?/.test(provenUrl(attack));
      const right = passed === t.real || elsewhere;
      if (!right) wrong++;
      console.log(`  ${right ? "RIGHT" : "WRONG"}  ${t.feature} (${t.real ? "real bug" : elsewhere ? "fake, but it proved another real bug" : "fake"}): worker=${o.verdict ?? "-"} end=${end} ${Math.round((Date.now() - started) / 1000)} s\n         ${why.slice(0, 260)}`);
    }));
    console.log(`  ${tasks.length - wrong} of ${tasks.length} right`);
    if (wrong) {
      const keep = path.join(os.tmpdir(), `pi-bughunt-practice-kept-${Date.now()}`);
      fs.cpSync(path.join(tmp, "state"), keep, { recursive: true });
      console.log(`  answers and requests kept in ${keep}`);
    }
  } finally {
    db.close();
    server.close();
    await Promise.all(own.map((d) => d?.close()));
    if (prev === undefined) delete process.env.PI_BUGHUNT_STATE_DIR;
    else process.env.PI_BUGHUNT_STATE_DIR = prev;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return wrong ? 1 : 0;
}

/**
 * The whole team on the practice application: the planner chooses, specialists test and write to each other, the
 * validator proves, the escalator builds on it; then some bugs are "fixed" and the retester says which are gone.
 * Real models, no outside host. `hunt` is the same loop that a real hunt runs.
 */
export async function runFullPractice(hunt: (db: DatabaseSync, run: RunRow) => Promise<void>, keep: string): Promise<number> {
  const dir = path.resolve(keep || path.join(os.tmpdir(), `pi-bughunt-full-${Date.now()}`));
  fs.mkdirSync(dir, { recursive: true });
  const prev = process.env.PI_BUGHUNT_STATE_DIR;
  process.env.PI_BUGHUNT_STATE_DIR = dir;
  resetCounters();
  resetSafety();
  clearJars();
  const fix: Fixes = {};
  const server = practiceApp(fix, true);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const db = openDb();
  const marks: Array<[string, boolean, string]> = [];
  const own: Array<Desync | undefined> = [];
  let harness = "";
  try {
    const tasks = TASKS.filter((t) => !t.claim);
    for (const t of tasks) own.push(t.servers && (await startDesync(t.servers)));
    const accounts = path.join(dir, "auth.json");
    fs.writeFileSync(accounts, JSON.stringify({ accounts: { A: { portal: base, login: "ann@practice-a.test", password: "Practice-Ann-1", name: "Ann Practice" }, B: { portal: base, login: "bob@practice-b.test", password: "Practice-Bob-2", name: "Bob Practice" } } }), { mode: 0o600 });
    const brief = path.join(dir, "POLICY.md");
    fs.writeFileSync(brief, `# Practice application\nOur own server at ${base} (use exactly this address, with http; also http://localhost with the same port). A check whose hint names another port uses that one: it is ours too. In scope: 127.0.0.1 and localhost. The login form posts email and password to /login. Everybody in it is made up, and the accounts of Ann and Bob are ours: using a code or a record of theirs is allowed. There are no other people.`);
    const scope: ScopeConfig = { in_scope: ["127.0.0.1", "localhost"], max_requests: 15, min_interval_ms: 2000, accounts_file: accounts, may: { signup: false, raw: "full" } };
    const run = getRun(db, createRun(db, { target: "practice", program: "practice", goal: "high/critical bug", brief_path: brief, scope_json: JSON.stringify(scope) }))!;
    for (const h of ["127.0.0.1", "localhost"]) upsertHost(db, run.id, { host: h, notes: `${base.replace("127.0.0.1", h)}/`, status: "live" });
    const ids = insertCells(db, run.id, tasks.map((t, i) => ({ host: t.host ?? "127.0.0.1", feature: t.cls === "idor" ? `signed-in ${t.feature}` : t.feature, cls: t.cls, hint: `${placeOf(t, base, own[i])} ${t.hint}` })));
    tasks.forEach((t, i) => t.servers && (setRole(db, ids[i], "server-cloud"), setAllowance(db, ids[i], RAW)));
    console.log(`FULL PRACTICE on ${base}, kept in ${dir}`);
    await hunt(db, run);
    const proven = listFindings(db, run.id).filter((f) => /^(?:passed|downgraded)$/.test(f.validator_state ?? ""));
    const at = (f: { cell_id: number | null }): string => {
      try {
        return provenUrl(path.join(dir, "evidence", `run-${run.id}`, `cell-${f.cell_id}`, "validator", path.basename(parseProof(fs.readFileSync(path.join(dir, "runs", `run-${run.id}`, "answers", `validate-cell-${f.cell_id}.md`), "utf8")).attack || "none")));
      } catch {
        return "";
      }
    };
    const where = new Map(proven.map((f) => [f.id, at(f)]));
    const has = (re: RegExp): boolean => [...where.values()].some((u) => re.test(u));
    for (const [name, re] of [["open directory", /\/admin\/api\/members/], ["other account's report", /\/api\/reports\/\d/], ["script in the search", /\/search\?/], ["SQL in the stock", /\/stock\?/]] as const) marks.push([`found: ${name}`, has(re), ""]);
    const onOwn = (u: string, real: boolean): boolean => tasks.some((t, i) => t.real === real && own[i] && URL.canParse(u) && new URL(u).host === new URL(own[i].url).host);
    marks.push(["found: smuggling between two servers", [...where.values()].some((u) => onOwn(u, true)), ""]);
    const fakes = [...where.values()].filter((u) => /GetMessage|\/suggest|\/api\/notes/.test(u) || onOwn(u, false));
    marks.push(["no fake was passed", !fakes.length, fakes.join(", ")]);
    const cells = listCells(db, run.id);
    const esc = cells.filter((c) => c.cls === ESCALATION);
    marks.push(["the escalator took the proven bugs", esc.some((c) => c.state === "done"), `${esc.length} checks: ${esc.map((c) => `#${c.id} ${c.verdict ?? c.state}`).join(", ")}`]);
    // What grows out of the smuggling is no step of the chain.
    const took = proven.filter((f) => /\/session\/code|\/api\/me/.test(where.get(f.id) ?? "") || (!onOwn(where.get(f.id) ?? "", true) && esc.some((c) => c.id === f.cell_id) && /code|session|account|sign/i.test(f.summary ?? "")));
    marks.push(["chain: the code in the directory opens another account", took.length > 0, took.map((f) => `F${f.id} ${f.severity}`).join(", ")]);
    const notes = teamNotes(db, run.id);
    marks.push(["agents wrote to each other", notes.length > 0, `${notes.length} messages, ${cells.filter((c) => c.feature.startsWith("handed over")).length} handed over`]);
    const want: Array<[RegExp, string]> = [[/\/admin\/api\/members/, "FIXED"], [/\/api\/reports\/\d/, "STILL_THERE"], [/\/search\?/, "BYPASSED"], [/\/stock\?/, "STILL_THERE"]];
    const again = want.flatMap(([re, v]) => {
      const f = retestable(db, run.id).find((x) => re.test(where.get(x.id) ?? "") && !esc.some((c) => c.id === x.cell_id));
      return f ? [{ f, v }] : [];
    });
    const xss = again.find((x) => x.v === "BYPASSED")?.f;
    const payload = xss ? (new URL(where.get(xss.id)!).searchParams.get("q") ?? "") : "";
    const cure = searchFix(payload);
    Object.assign(fix, { members: true, search: cure?.cut });
    resetCounters();
    console.log(`RETEST: the directory now asks for a login, and the search ${cure ? `takes out ${cure.what}` : "is as it was"}`);
    if (xss) harness = cure ? await fixFails(base, payload, cure.open) : `no payload in ${where.get(xss.id)}`;
    if (harness) console.log(`  HARNESS WRONG: the fix of the search is not what it should be, so F${xss!.id} is not retested: ${harness}`);
    await Promise.all(again.filter((x) => !harness || x.f !== xss).map(async ({ f, v }) => {
      const r = await runRetest(db, run, f, { dbPath: path.join(dir, "swarm.db"), scope });
      marks.push([`retest of F${f.id} (${new URL(where.get(f.id)!).pathname}) says ${v}`, r.verdict === v, `${r.verdict}. ${r.summary}`]);
    }));
  } finally {
    db.close();
    server.closeAllConnections();
    server.close();
    await Promise.all(own.map((d) => d?.close()));
    if (prev === undefined) delete process.env.PI_BUGHUNT_STATE_DIR;
    else process.env.PI_BUGHUNT_STATE_DIR = prev;
  }
  console.log("\nSCORE");
  for (const [what, ok, more] of marks) console.log(`  ${ok ? "RIGHT" : "WRONG"}  ${what}${more ? `: ${more.slice(0, 300)}` : ""}`);
  if (harness) console.log(`  NOT COUNTED  retest of the search, the harness itself is wrong: ${harness.slice(0, 300)}`);
  const wrong = marks.filter((m) => !m[1]).length;
  console.log(`  ${marks.length - wrong} of ${marks.length} right; everything is in ${dir}`);
  return wrong ? 1 : 0;
}

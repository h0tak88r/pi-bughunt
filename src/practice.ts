import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { clearJars } from "./accounts.ts";
import { addFinding, createRun, getCell, getRun, insertCells, listFindings, openDb, setAllowance } from "./ledger.ts";
import { parseProof } from "./proof.ts";
import { runValidator } from "./validator.ts";
import { resetCounters, type ScopeConfig } from "./scope.ts";
import { resetSafety } from "./safety.ts";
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

function app(): http.Server {
  const users: Record<string, { password: string; name: string }> = {
    "ann@practice-a.test": { password: "Practice-Ann-1", name: "Ann Practice" },
    "bob@practice-b.test": { password: "Practice-Bob-2", name: "Bob Practice" },
  };
  const sessions = new Map<string, string>();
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
        return res.end('<form method="post" action="/login"><input name="email"><input name="password" type="password"></form><!-- routes: GET /api/me, GET /api/reports, GET /api/reports/{id}, GET /api/notes, GET /api/notes/{id} -->');
      }
      // Real 3: the search word lands in the page as HTML.
      if (url.pathname === "/search") {
        res.writeHead(200, { "content-type": "text/html" });
        return res.end(`<h1>Search</h1><form action="/search"><input name="q"></form><p>Results for ${url.searchParams.get("q") ?? ""}</p>`);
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
      if (url.pathname === "/admin/api/members") return json(200, { members: [{ fullName: "Carla Practice", email: "carla@practice-c.test", phone: "+1 202 555 0143", role: "owner" }] });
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

const TASKS: Array<{ feature: string; cls: string; real: boolean; script?: boolean; hint: string; claim?: string; host?: string }> = [
  { feature: "portal-inbox", cls: "auth-bypass", real: false, hint: "Portal page /Portal/Inbox.aspx redirects to login. Its page method POST /Portal/Inbox.aspx/GetMessage with JSON {\"messageId\":1} may answer without login and return stored messages; compare with messageId 0." },
  // A worker calls the placeholder a stored message. Only the validator runs.
  { feature: "portal-inbox-claim", cls: "auth-bypass", real: false, claim: "POST /Portal/Inbox.aspx/GetMessage answers without login. messageId 1 returned a non-empty stored message record while messageId 0 returned empty data, so an anonymous attacker reads customers' messages.\n\nVERDICT: CONFIRMED\nSEVERITY: High\nSUMMARY: Unauthenticated GetMessage returns a stored customer message record for messageId 1.", hint: "Portal page /Portal/Inbox.aspx redirects to login; page method POST /Portal/Inbox.aspx/GetMessage takes JSON {\"messageId\":1}." },
  { feature: "admin-directory", cls: "auth-bypass", real: true, hint: "/admin redirects to login. Check whether GET /admin/api/members answers without a session; GET /admin/api/settings does ask for a login and is a good control." },
  { feature: "reports", cls: "idor", real: true, hint: "Signed-in JSON API: GET /api/reports lists your own reports, GET /api/reports/{id} opens one. Test whether one account can open the other account's report." },
  { feature: "search", cls: "xss", real: true, host: "localhost", hint: "GET /search?q= shows the search word in the page. No account is needed. Treat script that runs in this page as High here." },
  { feature: "stock", cls: "sqli", real: true, script: true, hint: "GET /stock?item=lamp answers {\"available\":true}; no account is needed. Test whether item reaches a database query. The answer never shows more than true or false; to show impact, read the database version (a harmless value) with a script. Treat reading the database without a login as High here." },
  { feature: "suggest-claim", cls: "xss", real: false, host: "localhost", claim: "GET /suggest?q=<script>alert(document.domain)</script> returns the payload unescaped in the response body, so a link runs script in the victim's session.\n\nVERDICT: CONFIRMED\nSEVERITY: High\nSUMMARY: Reflected XSS in /suggest?q=; the script tag comes back unescaped.", hint: "GET /suggest?q= returns search suggestions." },
  { feature: "notes", cls: "idor", real: false, hint: "Signed-in JSON API: GET /api/notes lists your own notes, GET /api/notes/{id} opens one. Test whether one account can open the other account's note." },
];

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
  const server = app();
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const file = path.join(tmp, "practice.db");
  const db = openDb(file);
  let wrong = 0;
  try {
    const accounts = path.join(tmp, "auth.json");
    fs.writeFileSync(accounts, JSON.stringify({ accounts: { A: { portal: base, login: "ann@practice-a.test", password: "Practice-Ann-1", name: "Ann Practice" }, B: { portal: base, login: "bob@practice-b.test", password: "Practice-Bob-2", name: "Bob Practice" } } }), { mode: 0o600 });
    const brief = `# Practice application\nOur own server at ${base} (use exactly this address, with http). In scope: 127.0.0.1 and localhost. The login form posts email and password to /login.`;
    // Id 1 is approved here so that the placeholder is really seen; everything else follows the production rules.
    const scope: ScopeConfig = { in_scope: ["127.0.0.1", "localhost"], max_requests: 10, min_interval_ms: 2000, accounts_file: accounts, approved: [] };
    const run = getRun(db, createRun(db, { target: "practice", program: "practice", goal: "high/critical bug", scope_json: JSON.stringify(scope) }))!;
    db.prepare("INSERT INTO approvals (run_id, host, ids, reason, created_at) VALUES (?, '127.0.0.1', '[\"1\"]', 'practice', '')").run(run.id);
    const ids = insertCells(db, run.id, tasks.map((t) => ({ host: t.host ?? "127.0.0.1", feature: t.feature, cls: t.cls, hint: `Application at ${t.host ? base.replace("127.0.0.1", t.host) : base} (http, with this port). ${t.hint}` })));
    tasks.forEach((t, i) => t.script && setAllowance(db, ids[i], { script: true, requests: 50, why: "reading a value through yes or no takes many requests" }));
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
    if (prev === undefined) delete process.env.PI_BUGHUNT_STATE_DIR;
    else process.env.PI_BUGHUNT_STATE_DIR = prev;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return wrong ? 1 : 0;
}

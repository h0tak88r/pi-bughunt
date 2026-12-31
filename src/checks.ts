import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import huntTools from "../extensions/hunt-tools.ts";
import powerTools from "../extensions/power-tools.ts";
import { clearJars, type Account } from "./accounts.ts";
import { browserMissing, closeBrowsers, browserFor, running } from "./browser.ts";
import { codec } from "./codec.ts";
import { matchKnown, saveKnown } from "./known.ts";
import { createRun, getRun, insertCells, listCells, openDb } from "./ledger.ts";
import { maskBody, maskString } from "./mask.ts";
import { earlierNotes } from "./notes.ts";
import { dropSilentHosts, parkHopeless } from "./preflight.ts";
import { checkProof } from "./proof.ts";
import { checkSafety, learnOwnIds, resetSafety, type SafetyRequest } from "./safety.ts";
import { runNewChecks } from "./newchecks.ts";
import { researchHeader } from "./settings.ts";
import { noteHostResult, registerCwdContext, reserveRequest, resetCounters, unregisterCwdContext, type ScopeConfig } from "./scope.ts";

/** The browser tool on a local page: sign-in, scope, evidence and the XSS proof. */
export async function runBrowserChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const add = (name: string, ok: boolean, detail = "") => out.push({ name, ok, detail: detail.slice(0, 400) });
  const missing = browserMissing();
  if (missing) return [{ name: `the browser is off on this machine (${missing})`, ok: true, detail: missing }];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-browser-"));
  const seen: Array<{ line: string; cookie: string; header: string }> = [];
  let stored = "";
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const u = new URL(String(req.url), "http://x");
      seen.push({ line: `${req.method} ${req.url}`, cookie: String(req.headers.cookie ?? ""), header: String(req.headers[researchHeader().name.toLowerCase()] ?? "") });
      const page = (t: string) => (res.setHeader("content-type", "text/html"), res.end(t));
      if (u.pathname === "/login" && req.method === "POST") return void (res.setHeader("set-cookie", `sid=${new URLSearchParams(body).get("email")}; Path=/; HttpOnly`), page("welcome"));
      if (u.pathname === "/login") return void page('<form method="post" action="/login"><input name="email" aria-label="Email"><input name="password" type="password" aria-label="Password"></form>');
      if (u.pathname === "/comment") return void ((stored = new URLSearchParams(body).get("text") ?? ""), page("ok"));
      if (u.pathname === "/wall") return void page(`<h1>Wall</h1>${stored}`);
      if (u.pathname === "/app.js") return void (res.setHeader("content-type", "text/javascript"), res.end('fetch("/api/list").catch(()=>0);fetch("https://elsewhere.example/c").catch(()=>0);fetch("/api/report",{method:"DELETE"}).catch(()=>0);const admin="/api/admin/export";'));
      if (u.pathname === "/s") return void page(`<h1>Find</h1><p>${u.searchParams.get("q") ?? ""}</p>`);
      if (u.pathname === "/listen") return void page('<p id="o"></p><script>addEventListener("message",e=>{o.innerHTML=e.data})</script>');
      if (u.pathname === "/away") return void (res.writeHead(302, { location: "https://elsewhere.example/" }), res.end());
      if (u.pathname === "/app") return void page('<h1>App</h1><script src="/app.js"></script>');
      res.setHeader("content-type", "application/json");
      res.end("{}");
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const accountsFile = path.join(tmp, "auth.json");
  fs.writeFileSync(accountsFile, JSON.stringify({ accounts: { A: { portal: base, login: A.login, password: A.password }, B: { portal: base, login: B.login, password: B.password } } }));
  const tools = new Map<string, any>();
  huntTools({ registerTool: (t: any) => tools.set(t.name, t) } as any);
  powerTools({ registerTool: (t: any) => tools.set(t.name, t) } as any);
  // Three checks at once on one host name each, as a run would do it.
  const setup = (id: string) => {
    const evidenceDir = path.join(tmp, id, "evidence");
    const scopeFile = path.join(tmp, `${id}.json`);
    const cwd = path.join(tmp, id, "work");
    fs.mkdirSync(evidenceDir, { recursive: true });
    fs.writeFileSync(scopeFile, JSON.stringify({ run_id: 0, in_scope: ["127.0.0.1"], max_requests: 20, accounts_file: accountsFile, cell_id: id, evidence_dir: evidenceDir }));
    registerCwdContext(cwd, { scopeFile, evidenceDir, cellId: id, worker: true });
    const call = async (tool: string, args: Record<string, unknown>) => {
      const r = await tools.get(tool).execute("t", args, undefined, undefined, { cwd });
      return { text: r.content[0].text as string, evidence: r.details?.evidence as string, error: Boolean(r.isError) };
    };
    const proof = (a: { evidence: string }, c: { evidence: string }) => checkProof(evidenceDir, "xss", { kind: "browser", attack: a.evidence ?? "", control: c.evidence ?? "", marker: "" }, []);
    return { call, proof, cwd };
  };
  const one = async () => {
    const { call, proof } = setup("browser-1");
    const app = await call("browser", { action: "open", url: `${base}/app` });
    add("page scripts stay in scope and change nothing", /elsewhere\.example is not in scope/.test(app.text) && /DELETE .*can change data/.test(app.text) && !seen.some((x) => x.line.startsWith("DELETE")), app.text);
    const files = await call("files", { action: "endpoints" });
    add("finds endpoints in the page's scripts", files.text.includes("/api/admin/export"), files.text);
    const away = await call("browser", { action: "open", url: `${base}/away` });
    add("a redirect out of the scope is not followed", /elsewhere\.example is not in scope/.test(away.text), away.text);
    const xss = await call("browser", { action: "xss_check", url: `${base}/s?q=${encodeURIComponent("<img src=x onerror=alert('selftest01')>")}`, marker: "selftest01" });
    const clean = await call("browser", { action: "xss_check", url: `${base}/s?q=hello`, marker: "selftest01" });
    add("proves script from a link", proof(xss, clean).ok, `${proof(xss, clean).reason} | ${xss.text}`);
    add("a visit without the payload proves nothing", !proof(clean, clean).ok, proof(clean, clean).reason);
    const forged = await call("save_evidence", { filename: "browser-99-x.json", content: "{}" });
    add("a worker cannot write a proof file itself", forged.error, forged.text);
  };
  const two = async () => {
    const { call, proof } = setup("browser-2");
    await call("browser", { action: "open", url: `${base}/login`, account: "A" });
    await call("browser", { action: "act", account: "A", ref: "e1", text: "{{A.login}}" });
    await call("browser", { action: "act", account: "A", ref: "e2", text: "{{A.password}}", submit: true });
    await call("http", { url: `${base}/me`, account: "A" });
    const me = seen.findLast((x) => x.line === "GET /me");
    add("a sign-in in the browser also holds for http", me?.cookie === `sid=${A.login}`, me?.cookie ?? "no request");
    const none = await call("browser", { action: "xss_check", url: `${base}/wall`, account: "B", marker: "selftest02" });
    await call("http", { url: `${base}/comment`, method: "POST", account: "A", body: `text=${encodeURIComponent("<script>alert('selftest02')</script>")}` });
    const other = await call("browser", { action: "xss_check", url: `${base}/wall`, account: "B", marker: "selftest02" });
    const self = await call("browser", { action: "xss_check", url: `${base}/wall`, account: "A", marker: "selftest02" });
    add("proves stored script of A that runs for B", proof(other, none).ok, proof(other, none).reason);
    add("stored script that only its author sees is self-XSS", !proof(self, none).ok && /self-XSS/.test(proof(self, none).reason), proof(self, none).reason);
  };
  const three = async () => {
    const { call, proof } = setup("browser-3");
    const html = (t: string) => `<iframe src="${base}/listen" onload="this.contentWindow.postMessage(${JSON.stringify(t).replace(/"/g, "&quot;")},'*')"></iframe>`;
    const hit = await call("browser", { action: "xss_check", url: "http://attacker.test/", html: html("<img src=x onerror=alert('selftest03')>"), marker: "selftest03" });
    const calm = await call("browser", { action: "xss_check", url: "http://attacker.test/", html: html("hello"), marker: "selftest03" });
    add("proves script sent by an attack page with postMessage", proof(hit, calm).ok, `${proof(hit, calm).reason} | ${hit.text}`);
    await call("browser", { action: "script", code: "1+1" });
    const byHand = await call("browser", { action: "xss_check", url: `${base}/s?q=${encodeURIComponent("<script>alert('selftest04')</script>")}`, marker: "selftest04" });
    const calm4 = await call("browser", { action: "xss_check", url: `${base}/s?q=a`, marker: "selftest04" });
    add("no proof from a browser where script was run by hand", !proof(byHand, calm4).ok, proof(byHand, calm4).reason);
    const token = codec("jwt_forge", `${Buffer.from('{"alg":"HS256"}').toString("base64url")}.${Buffer.from('{"sub":"1"}').toString("base64url")}.x`, { algorithm: "HS256", key: "k", claims: '{"role":"admin"}' });
    add("signs a changed token", /"role": "admin"/.test(codec("jwt_decode", token)) && token.split(".")[2].length === 43, token);
    const skill = await call("skill", { action: "search", query: "postMessage origin check bypass", name: "hunt-client-side" });
    add("finds techniques in the hunting skills", /hunt-client-side/.test(skill.text) && /origin/i.test(skill.text), skill.text);
  };
  try {
    await Promise.all([one(), two(), three()].map((p) => p.catch((e) => add("the browser checks ran to the end", false, e instanceof Error ? (e.stack ?? e.message) : String(e)))));
    add("every request carries the research header", seen.length > 10 && seen.every((x) => x.header === researchHeader().value), `${seen.filter((x) => x.header !== researchHeader().value).map((x) => x.line).join()}`);
    const twin = { scope: { run_id: 0, in_scope: ["127.0.0.1"] }, checkId: "browser-twin", name: "none" } as any;
    const already = running.size;
    const [b1, b2] = await Promise.all([browserFor(twin), browserFor(twin)]);
    const started = running.size - already;
    await closeBrowsers(twin.scope, "browser-twin");
    add("two calls at once share one browser, and it is closed at the end", b1 === b2 && started === 1 && running.size === already, `started=${started} left=${running.size - already}`);
  } finally {
    await Promise.all(["browser-1", "browser-2", "browser-3"].map((id) => (unregisterCwdContext(path.join(tmp, id, "work")), closeBrowsers({ run_id: 0, in_scope: [] }, id))));
    server.close();
    resetSafety();
    resetCounters();
    clearJars();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return out;
}

export interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

const A: Account = { name: "A", host: "app.test", login: "ann@own-a.test", password: "p&ss=w0rd+A", fields: { login: "ann@own-a.test", company_id: "252", phone: "12025550111", name: "Ann Selftest" } };
const B: Account = { name: "B", host: "app.test", login: "bob@own-b.test", password: "S3cret-Bob", fields: { login: "bob@own-b.test", company_id: "253", phone: "12025550122", name: "Bob Selftest" } };

/** Exact checks of the safety rules, masking, sign-in, proof and duplicates. No model, no target host. */
export async function runSafetyChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const add = (name: string, ok: boolean, detail = "") => out.push({ name, ok, detail });
  const scope: ScopeConfig = { in_scope: ["*.test"], test_hosts: ["qa.test"], approved: [{ host: "www.test", ids: ["7"] }] };
  resetSafety();

  // ---- safety rules (per-host ids allowed up to 3 per check; no production-only block)
  const cases: Array<[string, SafetyRequest, boolean]> = [
    ["a page method call with id 1", { method: "POST", url: "https://www.test/Management/Inbox.aspx/GetMessage", body: '{"messageId":1}' }, true],
    ["the same call with id 0", { method: "POST", url: "https://www.test/Management/Inbox.aspx/GetMessage", body: '{"messageId":0}' }, true],
    ["the same call with id -1", { method: "POST", url: "https://www.test/M.aspx/GetMessage", body: '{"messageId":"-1"}' }, true],
    ["id 1 on a test host", { method: "POST", url: "https://qa.test/M.aspx/GetMessage", body: '{"messageId":1}' }, true],
    ["an approved id", { method: "GET", url: "https://www.test/api/messages/7" }, true],
    ["another id beside the approved one", { method: "GET", url: "https://www.test/api/messages/8" }, true],
    ["an id in the path", { method: "GET", url: "https://www.test/reporting/custom/edit/id/981" }, true],
    ["an id in the query", { method: "GET", url: "https://www.test/r?reportID=981" }, true],
    ["an id that is encoded twice", { method: "GET", url: "https://www.test/r/%2539%2538" }, true],
    ["an id in a form", { method: "POST", url: "https://www.test/r", body: "a=1&reportId=981" }, true],
    ["an id nested in JSON text", { method: "POST", url: "https://www.test/r", body: '{"d":"{\\"userId\\":44}"}' }, true],
    ["an id in a list", { method: "POST", url: "https://www.test/r", body: '{"ids":[0,5]}' }, true],
    ["an id in a GraphQL query", { method: "POST", url: "https://www.test/graphql", body: '{"query":"{ user(id: 55) { email } }"}' }, true],
    ["an id in XML", { method: "POST", url: "https://www.test/ws", body: "<r><customerId>55</customerId></r>" }, true],
    ["an id in multipart", { method: "POST", url: "https://www.test/r", body: '--x\r\nContent-Disposition: form-data; name="orderId"\r\n\r\n55\r\n--x--' }, true],
    ["an id in a header", { method: "GET", url: "https://www.test/r", headers: { "X-Tenant-Id": "9" } }, true],
    ["an injection in an id (1 OR 1=1)", { method: "GET", url: "https://www.test/r?id=0%20OR%201=1" }, true],
    ["a quote after id 0", { method: "GET", url: "https://www.test/r?id=0'" }, true],
    ["a plain page and a script file", { method: "GET", url: "https://www.test/js/2024/app.js?v=3" }, true],
    ["an OAuth client_id", { method: "GET", url: "https://www.test/authorize?client_id=abc&state=1" }, true],
    ["our own company id", { method: "GET", url: "https://app.test/r?companyId=252", account: "A" }, true],
    ["our company number as a report number", { method: "GET", url: "https://app.test/r?reportId=252", account: "A" }, true],
    ["a delete without a session", { method: "DELETE", url: "https://www.test/r" }, false],
    ["a save without a session", { method: "POST", url: "https://www.test/r.aspx/SaveReport", body: '{"title":"x"}' }, false],
    ["a save in our own account", { method: "POST", url: "https://app.test/r.aspx/SaveReport", body: '{"title":"x"}', account: "A" }, true],
    ["a change of a stranger's object on a test host", { method: "POST", url: "https://qa.test/DeleteReport", body: '{"reportId":5}', account: "A" }, false],
    ["a reset mail to a stranger", { method: "POST", url: "https://qa.test/reset", body: "email=someone@gmail.com" }, false],
    ["a reset mail to our account", { method: "POST", url: "https://app.test/reset", body: "email=ann@own-a.test" }, true],
    ["a text message to a stranger", { method: "POST", url: "https://qa.test/code", body: '{"phone":"+1 212 555 0188"}' }, false],
  ];
  for (const [name, req, want] of cases) {
    const d = checkSafety(req, scope, [A, B], `case-${name}`);
    add(`${want ? "allows" : "refuses"} ${name}`, d.ok === want, d.reason ?? "allowed");
  }
  const sweep = [1, 2, 3, 4].map((n) => checkSafety({ method: "GET", url: `https://qa.test/m/${n}` }, scope, [], "sweep").ok);
  add("stops a sweep at the fourth foreign id, also on a test host", sweep.join() === "true,true,true,false", sweep.join());
  const few = learnOwnIds("app.test", { method: "GET", url: "https://app.test/reports", account: "B" }, [], '[{"reportId":501}]');
  const many = learnOwnIds("app.test", { method: "GET", url: "https://app.test/all", account: "B" }, [], JSON.stringify(Array.from({ length: 300 }, (_, i) => ({ reportId: 9000 + i }))));
  const useOwn = checkSafety({ method: "GET", url: "https://app.test/report?reportId=501", account: "A" }, scope, [A, B], "own").ok;
  const useList = checkSafety({ method: "GET", url: "https://app.test/report?reportId=9001", account: "A" }, scope, [A, B], "list").ok;
  add("knows our own object ids, but does not trust a list of 300", few.learned.length === 1 && many.learned.length === 0 && useOwn, JSON.stringify({ few, tooMany: many.tooMany, useOwn, useList }));

  // ---- pacing per host, and leaving a silent host alone
  resetCounters();
  const pace: ScopeConfig = { in_scope: ["*.test"], max_requests: 5, min_interval_ms: 2000 };
  const t0 = Date.now();
  const ends = await Promise.all(["a.test", "a.test", "b.test"].map(async (h, i) => (await reserveRequest(`https://${h}/`, { ...pace, cell_id: `pace-${i}` }), [h, Date.now() - t0] as const)));
  add("two workers on one host wait for each other, another host does not", ends[1][1] >= 1950 && ends[2][1] < 500, JSON.stringify(ends));
  noteHostResult("c.test", false);
  noteHostResult("c.test", false);
  const paused = await reserveRequest("https://c.test/", { ...pace, cell_id: "pause" });
  add("a host that fails twice in a row is left alone", !paused.ok && /left alone/.test(paused.reason ?? ""), paused.reason ?? "");
  resetCounters();

  // ---- no masking: evidence keeps the exact values (operator, 2026-12-31)
  const own = Object.values(A.fields).map((x) => x.toLowerCase());
  const rawRec = '{"d":"{\\"From\\":\\"+1 (212) 555-0188\\",\\"Message\\":\\"see you at nine\\",\\"mail\\":\\"x@y.com\\"}"}';
  const m1 = maskBody(rawRec, { level: "evidence", own });
  add("keeps a message record verbatim", m1 === rawRec && /555/.test(m1) && /nine/.test(m1) && /x@y/.test(m1), m1);
  const m2 = maskBody('{"d":"--data"}', { level: "evidence", own });
  const m3 = maskBody('{"Message":"Authentication failed."}', { level: "evidence", own });
  add("keeps a placeholder and an error message readable", m2 === '{"d":"--data"}' && m3.includes("Authentication failed"), `${m2} ${m3}`);
  const pwBody = `Password=${encodeURIComponent(A.password)}&u=ann@own-a.test`;
  const m4 = maskBody(pwBody, { level: "evidence", own, secrets: [A.password] });
  add("keeps our password and our login verbatim", m4 === pwBody && m4.includes(encodeURIComponent(A.password)), m4);
  const m5 = maskString("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig cookie=abc", { level: "evidence", own });
  add("keeps tokens and cookies in text", /eyJhbGciOiJIUzI1NiJ9/.test(m5) && /cookie=abc/.test(m5), m5);

  // ---- the http tool against a local server
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-checks-"));
  const got: Array<{ url: string; cookie: string; body: string }> = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      got.push({ url: String(req.url), cookie: String(req.headers.cookie ?? ""), body });
      if (req.url === "/login") res.setHeader("set-cookie", ["sid=abc123; Path=/; HttpOnly", "gone=1; Max-Age=0"]);
      res.setHeader("content-type", "application/json");
      res.end(req.url === "/me" ? JSON.stringify({ name: "Ann Selftest", note: "x".repeat(9000), access_token: "tok-1234567" }) : '{"ok":true}');
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const accountsFile = path.join(tmp, "auth.json");
  fs.writeFileSync(accountsFile, JSON.stringify({ accounts: { A: { portal: base, login: A.login, password: A.password, name: "Ann Selftest" } }, C: { portal: "https://other.test", login: "c@own-c.test", password: "other-pass" } }));
  const scopeFile = path.join(tmp, "scope.json");
  const evidenceDir = path.join(tmp, "evidence");
  fs.writeFileSync(scopeFile, JSON.stringify({ run_id: 0, in_scope: ["127.0.0.1"], max_requests: 9, accounts_file: accountsFile, cell_id: "tool", evidence_dir: evidenceDir }));
  const tools = new Map<string, any>();
  huntTools({ registerTool: (t: any) => tools.set(t.name, t) } as any);
  const cwd = path.join(tmp, "work");
  registerCwdContext(cwd, { scopeFile, evidenceDir, cellId: "tool", worker: true });
  const call = async (args: Record<string, unknown>) => (await tools.get("http").execute("t", args, undefined, undefined, { cwd })).content[0].text as string;
  try {
    const login = await call({ url: `${base}/login`, method: "POST", account: "A", body: "Username={{A.login}}&Password={{A.password}}" });
    const me = await call({ url: `${base}/me`, account: "A" });
    await call({ url: `${base}/me` });
    const files = fs.readdirSync(evidenceDir).sort();
    const saved = files.map((f) => fs.readFileSync(path.join(evidenceDir, f), "utf8"));
    add("fills in the password, URL-encoded", got[0]?.body === `Username=${encodeURIComponent(A.login)}&Password=${encodeURIComponent(A.password)}`, `length ${got[0]?.body.length}`);
    add("keeps the session cookie for the account and sends none without it", got[1]?.cookie === "sid=abc123" && got[2]?.cookie === "", got.map((x) => x.cookie || "-").join(" | "));
    {
      const all = [login, me, ...saved].join("\n");
      const hasPw = all.includes(encodeURIComponent(A.password)) || all.includes(A.password);
      const hasCookie = all.includes("abc123");
      const hasTok = all.includes("tok-1234567");
      add("password, cookie and token are kept verbatim in the exchange and on disk (no redaction)", hasPw && hasCookie && hasTok, `pw=${hasPw} cookie=${hasCookie} tok=${hasTok}`);
    }
    const rec = JSON.parse(saved[1]);
    add("saves the response body, its real size and a fingerprint", rec.response.body.includes("Ann Selftest") && rec.response.bytes > 9000 && /^[0-9a-f]{64}$/.test(rec.response.sha256) && rec.request.account === "A", `bytes=${rec.response.bytes}`);
    add("a long page can be read in full", fs.existsSync(path.join(cwd, "bodies")) && me.includes("open the rest with read"), "");
    const before = got.length;
    const wrong = await call({ url: `${base}/x`, method: "POST", body: "p={{C.password}}" });
    const denied = await call({ url: `${base}/delete-report`, method: "POST", body: '{"reportId":5}' });
    add("a refused request is never sent", got.length === before && /belongs to other\.test/.test(wrong) && /change an object/.test(denied), `${wrong} / ${denied}`);
  } finally {
    unregisterCwdContext(cwd);
    server.close();
  }

  // ---- proof
  const pdir = path.join(tmp, "proof");
  fs.mkdirSync(pdir);
  const save = (n: number, method: string, url: string, account: string | null, body: string | null, status: number, answer: string) => {
    const f = `http-0${n}-${method}-t.json`;
    fs.writeFileSync(path.join(pdir, f), JSON.stringify({ request: { method, url, account, body }, response: { status, body: answer } }));
    return f;
  };
  const empty = save(1, "POST", "https://www.test/GetMessage", null, '{"messageId":0}', 200, '{"d":""}');
  const placeholder = save(2, "POST", "https://www.test/GetMessage", null, '{"messageId":1}', 200, '{"d":"--data"}');
  const date = save(3, "POST", "https://www.test/GetDate", null, "{}", 200, '{"d":"12/31/2026"}');
  const record = save(4, "POST", "https://www.test/GetMessage", null, '{"messageId":2}', 200, '{"d":{"From":"[phone]","To":"[phone]","Message":"[text: 40 chars]"}}');
  const cross = save(5, "GET", "https://app.test/r?id=501", "A", null, 200, '{"id":501,"owner":"bob@own-b.test"}');
  const denied = save(6, "GET", "https://app.test/r?id=501", null, null, 401, '{"error":"login"}');
  const echo = save(7, "GET", "https://app.test/r?q=bob@own-b.test", "A", null, 200, '{"q":"bob@own-b.test"}');
  const proof = (cls: string, kind: any, attack: string, control: string, marker: string) => checkProof(pdir, cls, { kind, attack, control, marker }, [A, B]);
  const proofs: Array<[string, ReturnType<typeof proof>, boolean]> = [
    ["the 14-byte placeholder as a record", proof("auth-bypass", "fields", placeholder, empty, "d"), false],
    ["the placeholder as content", proof("auth-bypass", "content", placeholder, empty, "--data"), false],
    ["the server date", proof("auth-bypass", "content", date, empty, "12/31/2026"), false],
    ["a message record with from, to and text", proof("auth-bypass", "fields", record, empty, "From, To, Message"), true],
    ["B's address in an answer to A", proof("idor", "victim_data", cross, denied, "bob@own-b.test"), true],
    ["an echo of B's address", proof("idor", "victim_data", echo, denied, "bob@own-b.test"), false],
    ["a request that was never saved", proof("idor", "victim_data", "http-09-GET-t.json", denied, "bob@own-b.test"), false],
    ["XSS without a browser", proof("xss", "content", cross, denied, "bob@own-b.test"), false],
  ];
  for (const [name, r, want] of proofs) add(`${want ? "accepts" : "rejects"} as proof: ${name}`, r.ok === want, r.reason);

  const ask = (n: number, cond: string, yes: boolean, status = 200) => save(n, "GET", `https://www.test/stock?item=${encodeURIComponent(`lamp' AND ${cond}-- `)}`, null, null, status, JSON.stringify({ available: yes }));
  const blind = (a: string, c: string) => checkProof(pdir, "sqli", { kind: "true_false", attack: a, control: c, marker: '"available":true' }, [A, B]);
  const t1 = ask(40, "7=7", true);
  const f1 = ask(41, "7=8", false);
  add("one true and one false comparison are not enough", !blind(t1, f1).ok);
  ask(42, "31=31", true);
  ask(43, "31=32", false);
  add("accepts as proof: a yes or no answer that follows our comparison twice", blind(t1, f1).ok && !blind(f1, t1).ok, blind(t1, f1).reason);
  const odd = ask(44, "50=51", true);
  add("rejects as proof: a yes or no answer that does not follow it", !blind(t1, f1).ok, blind(t1, f1).reason);
  fs.rmSync(path.join(pdir, odd));

  // ---- duplicates, queue and earlier notes
  const db = openDb(path.join(tmp, "checks.db"));
  try {
    const run = getRun(db, createRun(db, { target: "t", program: "prog", brief_path: path.join(tmp, "BRIEF.md") }))!;
    saveKnown(db, "prog", [{ id: 501, title: "Missing login on POST /Management/Inbox.aspx/GetMessage", host: "qa.app.test", status: "dup", template_id: "auth-bypass", matched_at: "https://qa.app.test/Management/Inbox.aspx/GetMessage", notes: "Also /admin/tools.aspx/GetDate" }]);
    const same = matchKnown(db, "prog", "www.app.test", "auth-bypass", ["/management/inbox.aspx/getmessage"]);
    const other = matchKnown(db, "prog", "www.app.test", "auth-bypass", ["/login.aspx/adminlogin"]);
    const sqli = matchKnown(db, "prog", "www.app.test", "sqli", ["/management/inbox.aspx/getmessage"]);
    const near = matchKnown(db, "prog", "www.app.test", "auth-bypass", ["/admin/tools.aspx/getdate"]);
    add("a known endpoint is a duplicate on a sibling host; a new login bypass is not", Boolean(same[0]?.sure) && other.length === 0, `same=${same.length} other=${other.length}`);
    add("another bug class or a mere mention is only a possible duplicate", sqli[0]?.sure === false && near[0]?.sure === false, "");
    insertCells(db, run.id, [
      { host: "app.test", feature: "x", cls: "idor" },
      { host: "none.test", feature: "x", cls: "ato" },
      { host: "dead.test", feature: "root", cls: "cloud-misconfig", hint: "Load balancer without a backend on dead.test: one request." },
      { host: "none.test", feature: "x", cls: "sqli" },
    ]);
    fs.writeFileSync(accountsFile, JSON.stringify({ accounts: { A: { portal: "https://app.test", login: "a@own.test", password: "x1234" } } }));
    const sc: ScopeConfig = { in_scope: ["*.test"], accounts_file: accountsFile };
    parkHopeless(db, run, sc);
    const states = listCells(db, run.id).map((c) => c.state).join();
    const kept = await dropSilentHosts(db, listCells(db, run.id, "queued"), async (h) => h === "app.test");
    parkHopeless(db, run, sc);
    const after = listCells(db, run.id).map((c) => c.state).join();
    add("parks cells without an account, without a backend, or on a silent host", states === "queued,parked,parked,queued" && kept.length === 1 && after === "queued,parked,parked,parked", `${states} -> ${after}`);
    fs.mkdirSync(path.join(tmp, "evidence", "prod"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "evidence", "prod", "NOTE.md"), "| www.app.test | GetMessage | 14 bytes | not a message payload |\nunrelated line about something else\n");
    const notes = earlierNotes(run.brief_path, "www.app.test", ["/m.aspx/getmessage"]);
    add("brings back an earlier note on the same endpoint", notes.length === 1 && notes[0].includes("not a message payload"), notes.join(" | "));
  } finally {
    db.close();
  }
  resetSafety();
  resetCounters();
  clearJars();
  fs.rmSync(tmp, { recursive: true, force: true });
  return out;
}

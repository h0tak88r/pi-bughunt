import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { accountsForHost, clearJars, fillPlaceholders, loadAccounts, seedJar, cookieHeader, sessionFor } from "./accounts.ts";
import { callbackServer } from "./callback-server.mjs";
import { callbackHits, newCallback } from "./callbacks.ts";
import { createDashboardServer, refuseForeign } from "./dashboard.ts";
import { allHunts } from "./hunts.ts";
import { addForbidden, addBlocker, addFinding, addUsage, answerBlocker, createRun, digDeeper, finishCell, getCell, getRun, insertCells, insertDreamCells, KNOWN_CLASSES, listForbidden, removeForbidden, leadsOf, listBlockers, listCells, listFeatures, listFindings, openDb, openLeads, renderStatus, reopenCell, setNeed, setNote, setOutcome, setRunScope, SIGNED_IN, updateFinding, upsertHost, usageOf, type RunRow } from "./ledger.ts";
import { BUG_CLASSES } from "./matrix.ts";
import { askedBefore, autoAnswer, WORK_ANSWER } from "./permissions.ts";
import { grepFiles } from "./pagefiles.ts";
import { boardText, permitted, reconLeads, retryable } from "./planner.ts";
import { applySignedIn, buildMatrix } from "./matrix.ts";
import { parkHopeless } from "./preflight.ts";
import { crawlSkips } from "./recon.ts";
import { addAppRoutes, addSignedInRoutes, giveScripts, laneOf, signedInLeft } from "./routes.ts";
import { readRulings } from "./rulings.ts";
import { burst, runRace } from "./race.ts";
import { cvssScore, draftReport, extraFields, redact } from "./report.ts";
import { sendRequest } from "./request.ts";
import { checkHost, FIRST_PAUSE_MS, HOST_PAUSE_MS, noteHostResult, pausedUntil, resetCounters, runWithCellContext, type ScopeConfig } from "./scope.ts";
import { mayLookUp } from "./smartrecon.ts";
import { checkSafety } from "./safety.ts";
import { alikeFinding, sameFinding, titleOf } from "./validator.ts";
import { clampAllowance } from "./planner.ts";
import { targetAllowed, siblingHosts, appDir, appFile, appHost, appOverview, appSecrets, appsInScope, appTool as appToolThere, playFile, playSignIn } from "./apps.ts";
import { appData, listAvds, pickAvd, quote, startDevice } from "./devices.ts";
import { searchSkills } from "./skills.ts";
import { checkProof, ranInPage } from "./proof.ts";
import { ROLE_BY_ID, roleOf, roleSkills } from "./roles.ts";
import { authzScan, bare, saysNothing, searchTraffic } from "./shared.ts";
import { costOf, METERED_CAP, refuseSpend } from "./spend.ts";
import { scopeFromCsv } from "./program.ts";
import { expiresAt, readSession, saveSession, shellWords } from "./sessions.ts";
import { importTraffic, routeOf } from "./traffic.ts";
import { exportRun, importRun, listTrash, restoreRun, trashRun } from "./trash.ts";
import { BROKE, checkHunts, launchAgent, needsStart, ROUNDS_USED, systemdUnits } from "./watchdog.ts";
import { allowedTools, POWER_TOOLS, buildWorkerPrompt, cellScope, evidenceRootFor, nearbyLines, parseVerdict, runDirFor, scopeFromRun } from "./worker.ts";

interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

const jwt = (exp: number): string => `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ sub: "1", exp })).toString("base64url")}.c2lnbmF0dXJl`;
const listen = (s: http.Server): Promise<number> => new Promise((r) => s.listen(0, "127.0.0.1", () => r((s.address() as { port: number }).port)));
const close = (s: http.Server): Promise<void> => new Promise((r) => (s.closeAllConnections?.(), s.close(() => r())));

/** Accounts on several hosts, retries, leads, trash, watchdog, drafts, race, callbacks. Local servers only. */
export async function runMustChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const tmp = fs.mkdtempSync(path.join((await import("node:os")).tmpdir(), "pi-bughunt-must-"));
  const keep = ["PI_BUGHUNT_CONFIG", "PI_BUGHUNT_STATE_DIR", "PI_BUGHUNT_DB", "PI_BUGHUNT_SCOPE", "PI_BUGHUNT_SKIP_PERMISSIONS"].map((k) => [k, process.env[k]] as const);
  for (const [k] of keep) delete process.env[k];
  const cfg = path.join(tmp, "config.json");
  const put = (v: Record<string, unknown>) => fs.writeFileSync(cfg, JSON.stringify({ state_dir: path.join(tmp, "state"), header: { name: "X-T", value: "t" }, ...v }));
  put({});
  process.env.PI_BUGHUNT_CONFIG = cfg;
  const check = async (name: string, fn: () => Promise<string | true> | string | true) => {
    try {
      const r = await fn();
      out.push({ name, ok: r === true, detail: r === true ? "" : r });
    } catch (e) {
      out.push({ name, ok: false, detail: `error=${e instanceof Error ? (e.stack ?? e.message).slice(0, 500) : e}` });
    }
  };
  const db = openDb();
  const scope: ScopeConfig = { in_scope: ["*.example.test", "127.0.0.1"], out_of_scope: ["no.example.test"], max_requests: 30, min_interval_ms: 2000 };
  const newRun = (target = "must"): RunRow => getRun(db, createRun(db, { target, program: target, goal: "g", brief_path: "", scope_json: JSON.stringify(scope) }))!;
  const run = newRun();
  const cell = (host: string, cls: string, feature = "root") => insertCells(db, run.id, [{ host, feature, cls }])[0];
  const done = (id: number, verdict: "blocked" | "partial" | "not_confirmed", o: Partial<Parameters<typeof setOutcome>[2]> = {}) => {
    finishCell(db, id, { state: "done", verdict });
    setOutcome(db, id, { summary: `summary of ${id}`, severity: "None", leads: [], ...o });
  };

  await check("the dashboard refuses other pages and other names", async () => {
    const s = createDashboardServer(db, run);
    const port = await listen(s);
    const ask = (method: string, p: string, headers: Record<string, string> = {}) =>
      new Promise<number>((resolve, reject) => {
        const q = http.request({ host: "127.0.0.1", port, method, path: p, headers: { host: `127.0.0.1:${port}`, ...headers } }, (r) => (r.resume(), resolve(r.statusCode ?? 0)));
        q.on("error", reject);
        q.end();
      });
    try {
      const got = [await ask("GET", "/api/health"), await ask("GET", "/api/health", { host: "evil.test" }), await ask("POST", "/api/answer-auto", { origin: "https://evil.test" }), await ask("POST", "/api/answer-auto"), await ask("GET", "/api/answer-auto"), await ask("GET", "/api/hunt/start"), await ask("GET", "/api/blockers", { "sec-fetch-site": "cross-site", "sec-fetch-mode": "no-cors" }), await ask("POST", "/api/answer-auto", { origin: `http://127.0.0.1:${port}`, "sec-fetch-site": "same-origin" })].join();
      const link = refuseForeign({ method: "GET", headers: { host: "localhost:1", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" } });
      return (got === "200,403,403,200,404,404,403,200" && link === undefined) || `${got} ${link}`;
    } finally {
      await close(s);
    }
  });

  await check("permission questions wait for the operator until the setting is on", () => {
    const q = "May workers add a product to our own cart?";
    const off = autoAnswer(q);
    put({ permissions: { skip: true } });
    const on = autoAnswer(q);
    put({});
    put({ permissions: { skip: true } });
    const kind = (t: string) => (autoAnswer(t) ?? "operator").split(/[ ,]/)[0];
    const got = [
      "Permission for cells 113/114 to send one request that proves unauthenticated access to an uploaded file.",
      "Confirm permission for one single request that may return an uploaded document.",
      "May workers add a product to our own guest cart, without placing an order?",
      "May workers place a real order on our own account?",
      "Permission to send a message to support with a payload",
      "Is it ok to test internal.example.test, which is out of scope?",
      "Permission to delete one comment of another customer",
      "Confirm whether the temporary WAF block that stopped a.example.test has expired.",
      "Two own customer accounts (phone and OTP) for session tests on api.example.test.",
      "Please provide a session token for the partner portal",
    ].map(kind).join();
    put({});
    return (off === undefined && Boolean(on) && got === "Yes,Yes,Yes,No,No,No,No,Nobody,operator,operator") || `${off} ${on} ${got}`;
  });

  await check("the operator is never asked for a screenshot or a check by hand", () => {
    const ours = [
      "Manual check of #219, which the program requires before a report: open https://www.example.test/p?key=1 and the same path on https://b.example.test in your Chrome, and save a screenshot showing the title and the console line. Then open both without the parameter (expected: 404). Also confirm that this space is yours.",
      "Please take a screenshot of the alert on a.example.test.",
      "Reproduce the stored XSS of #12 by hand and record a short video.",
    ];
    const theirs = [
      "Please take a screenshot of the code that the SMS to your phone shows.",
      "Place a real order on our account and save a screenshot of the receipt.",
      "Open https://a.example.test/login in your Chrome and sign in with the company account.",
      "The public API key of a space that you own, with one published entry.",
    ];
    put({});
    const off = ours.map((q) => autoAnswer(q) === WORK_ANSWER).join();
    put({ permissions: { skip: true } });
    const on = [...ours.map((q) => autoAnswer(q) === WORK_ANSWER), ...theirs.map((q) => autoAnswer(q) === WORK_ANSWER)].join();
    put({});
    return (off === "true,true,true" && on === "true,true,true,false,false,false,false") || `${off} | ${on}`;
  });

  await check("our own mailbox is known: no question for it, and a password reset for it may be sent", () => {
    const q = "An own test account in the customer realm whose mailbox we can read, so the password-reset flow can be tried once to see where the reset link points.";
    const phone = "Two own accounts (phone and SMS code) whose mailbox we can read.";
    const reset = (mail: string, url = "https://sso.example.test/realms/x/login-actions/reset-credentials?tab_id=AbC123&client_id=app&execution=0f8fad5b-d9cb-469f-a165-70867728950e") => checkSafety({ method: "POST", url, headers: {}, body: `username=${encodeURIComponent(mail)}` }, scope, [], `mail-${mail}`);
    const none = [autoAnswer(q), reset("me+pb1@box.test").ok].join();
    put({ permissions: { skip: true }, signup: { email: "me@box.test", aliases: ["other@box2.test"], mail_command: "true" } });
    const got = [autoAnswer(q)?.includes("me@box.test, other@box2.test"), autoAnswer(phone) === undefined, reset("me+pb1@box.test").ok, reset("other@box2.test").ok, reset("you@box.test").ok, reset("me@box.test.evil.test").ok, reset("me+pb1@box.test", "https://sso.example.test/api/users/update?user_id=77").ok].join();
    const board = boardText(db, run, scope, "").includes("never ask for a mailbox");
    put({});
    return (none === ",false" && got === "true,true,true,true,false,false,false" && board) || `${none} | ${got} | ${board}`;
  });

  await check("the same wish in other words is asked once", () => {
    const at = new Date().toISOString();
    const q = (question: string, status: string, created_at = at) => ({ question, status, created_at });
    const token = "A Google ID token (openid/email scope) from a free personal Gmail account that the operator owns, so cell 80 can test the admin sign-in.";
    const again = "A Google ID token (openid email scope) from a free personal Gmail account the operator owns, so cell 91 can check the audience claim.";
    const other = "An own test account in the customer realm whose mailbox we can read, to try the password reset once.";
    const got = [askedBefore(again, [q(token, "answered")]), askedBefore(again, [q(token, "open", "2020-01-01T00:00:00Z")]), askedBefore(again, [q(token, "answered", "2020-01-01T00:00:00Z")]), askedBefore(other, [q(token, "open")]), askedBefore(`${again} The one given has expired.`, [q(token, "answered")]), askedBefore(`${again} The one given has expired.`, [q(token, "open")])].map(Boolean).join();
    return got === "true,true,false,false,false,true" || got;
  });

  await check("the planner sees the newest results in words, also after 60 checks", () => {
    const ids = Array.from({ length: 75 }, (_, i) => cell("a.example.test", "xss", `f${i}`));
    for (const [i, id] of ids.entries()) {
      done(id, i === 74 ? "partial" : "not_confirmed", i === 74 ? { severity: "High", leads: ["odd header X-Internal"] } : {});
      db.prepare("UPDATE cells SET ended_at = ? WHERE id = ?").run(new Date(1e12 + i * 1000).toISOString(), id);
    }
    const b = boardText(db, run, scope, "");
    const last = ids[74];
    return (b.includes(`#${last} partial`) && b.includes(`summary of ${last}`) && b.includes("odd header X-Internal") && b.includes(`#${ids[0]} `) && !b.includes(`summary of ${ids[0]}\n`)) || b.slice(-1500);
  });

  await check("blocked checks come back when their reason is gone, twice at most", () => {
    const [late, paused, asked, answered, lonely, closed] = ["late", "paused", "asked", "answered", "lonely", "closed"].map((f) => cell("b.example.test", "idor", f));
    done(late, "blocked", { stop: "timeout" });
    done(paused, "blocked", { stop: "paused" });
    done(asked, "blocked");
    setNeed(db, asked, "allowance: script, to sign");
    done(answered, "blocked");
    answerBlocker(db, addBlocker(db, { run_id: run.id, cell_id: answered, question: "q" }), "yes");
    done(lonely, "blocked");
    setNeed(db, lonely, "a second account on this host");
    done(closed, "not_confirmed", { stop: "timeout" });
    const ids = () => retryable(db, run, { ...scope, accounts_file: (JSON.parse(getRun(db, run.id)!.scope_json || "{}") as ScopeConfig).accounts_file }).map((c) => c.id);
    const first = ids();
    saveSession(db, run, "B", readSession("Bearer abcdefghijklmnopqrstuvwxyz"), ["b.example.test"]);
    const second = ids();
    setNote(db, lonely, SIGNED_IN);
    db.prepare("UPDATE cells SET ended_at = ? WHERE id = ?").run(new Date(Date.now() + 60_000).toISOString(), lonely);
    const third = ids();
    for (const _ of [1, 2]) {
      reopenCell(db, late);
      done(late, "blocked", { stop: "timeout" });
    }
    const fourth = ids();
    const want = [late, paused, asked, answered].join();
    return (first.join() === want && second.join() === [late, paused, asked, answered, lonely].join() && third.join() === want && !fourth.includes(late)) || JSON.stringify({ first, second, third, fourth });
  });

  await check("an idea is queued on the host it tests, and dried-up spots get no more", () => {
    upsertHost(db, run.id, { host: "api.example.test", status: "live" });
    upsertHost(db, run.id, { host: "www.example.test", status: "live" });
    const ref = cell("www.example.test", "auth-bypass", "url /manifest.json");
    done(ref, "not_confirmed");
    const ev = [{ test: `cell-${ref}`, quote: "q" }];
    const before = listCells(db, run.id).length;
    insertDreamCells(db, run.id, [
      { kind: "direction", text: "one", host: "api.example.test", feature: "/v1/menus", class: "idor", evidence: ev },
      { kind: "direction", text: "the gateway api.example.test answers without a session", evidence: ev },
      { kind: "direction", text: "three", host: "evil.test", feature: "x", class: "nonsense", evidence: ev },
    ]);
    const made = listCells(db, run.id).slice(before).map((c) => `${c.host}|${c.feature}|${c.cls}`).join();
    for (const i of [1, 2, 3, 4]) finishCell(db, insertCells(db, run.id, [{ host: "api.example.test", feature: `dry${i}`, cls: "sqli" }])[0], { state: "done", verdict: "blocked" });
    db.prepare("UPDATE cells SET feature = 'dry' WHERE feature LIKE 'dry_'").run();
    const dry = insertDreamCells(db, run.id, [{ kind: "direction", text: "again", host: "api.example.test", feature: "dry", class: "sqli", evidence: ev }]);
    const classes = BUG_CLASSES.map((c) => c.id).join() === KNOWN_CLASSES.join();
    return (made === "api.example.test|/v1/menus|idor,api.example.test|root|auth-bypass,www.example.test|x|auth-bypass" && dry.inserted === 0 && classes) || `${made} dry=${dry.inserted} classes=${classes}`;
  });

  await check("reads a session from cURL, headers, cookies, JSON and HAR, and when it ends", () => {
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const t = jwt(exp);
    const curl = readSession(`curl 'https://api.example.test/me?x=1' \\\n  -H 'authorization: Bearer ${t}' -H 'X-Device-Id: d1' -H 'User-Agent: x' -H $'x-q: it\\'s' -b 'sid=abc; t=1' --data-raw '{"a":1}'`);
    const head = readSession(`GET /me HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer ${t}\r\nCookie: a=b`);
    const json = readSession(JSON.stringify({ data: { accessToken: t, refreshToken: "r".repeat(20), name: "x" } }));
    const cookies = readSession("sid=abc; other=def");
    const har = JSON.stringify({ log: { entries: [{ request: { method: "GET", url: "https://api.example.test/a", headers: [{ name: "Authorization", value: "Bearer old" }] }, response: { status: 200 } }, { request: { method: "GET", url: "https://api.example.test/b", headers: [{ name: "Authorization", value: `Bearer ${t}` }] }, response: { status: 200 } }, { request: { method: "GET", url: "https://tracker.test/b", headers: [{ name: "Authorization", value: "Bearer secret" }] }, response: { status: 200 } }] } });
    const fromHar = readSession(har, (h) => h.endsWith("example.test"));
    const bad = ["hello there", "{}", ""].map((x) => {
      try {
        readSession(x);
        return "read";
      } catch {
        return "no";
      }
    });
    const ok =
      curl.hosts.join() === "api.example.test" && curl.headers.authorization === `Bearer ${t}` && curl.headers["X-Device-Id"] === "d1" && curl.headers["x-q"] === "it's" && !("User-Agent" in curl.headers) && curl.cookies === "sid=abc; t=1" && curl.tokens.access_token === t &&
      head.hosts.join() === "api.example.test" && head.cookies === "a=b" && json.headers.Authorization === `Bearer ${t}` && json.tokens.refreshToken?.length === 20 && !("name" in json.tokens) &&
      cookies.cookies === "sid=abc; other=def" && fromHar.headers.Authorization === `Bearer ${t}` && fromHar.hosts.join() === "api.example.test" &&
      Date.parse(expiresAt(curl)!) === exp * 1000 && bad.join() === "no,no,no" && shellWords(`a 'b c' "d\\"e" f\\ g`).join("|") === `a|b c|d"e|f g`;
    return ok || JSON.stringify({ curl, head, json, cookies, fromHar, bad });
  });

  await check("one account works on the hosts the operator names, and nowhere else", () => {
    const file = path.join(tmp, "acc.json");
    fs.writeFileSync(file, JSON.stringify({ accounts: { A: { portal: "https://login.example.test/", also: ["https://app.example.test", "api.example.test"], login: "a@x.test", password: "pw-123456" }, C: { portal: "https://c.example.test", login: "c", password: "pw" } } }));
    const r2 = newRun("acc");
    setRunScope(db, r2.id, JSON.stringify({ ...scope, accounts_file: file }));
    const row = getRun(db, r2.id)!;
    const over = jwt(Math.floor(Date.now() / 1000) - 10);
    saveSession(db, row, "C", readSession(`Bearer ${over}`), ["c2.example.test"]);
    saveSession(db, row, "D", readSession(`sid=s1; x=2`), ["d.example.test"]);
    saveSession(db, row, "A", undefined, ["extra.example.test"]);
    let refused = "";
    try {
      saveSession(db, row, "D", readSession("sid=s1"), ["no.example.test"]);
    } catch (e) {
      refused = (e as Error).message;
    }
    const f = (JSON.parse(row.scope_json!) as ScopeConfig).accounts_file!;
    const all = loadAccounts(f);
    const at = (h: string) => accountsForHost(f, h).map((a) => a.name).join();
    clearJars();
    seedJar("k", all.find((a) => a.name === "D"));
    const pass = fillPlaceholders("{{A.password}}", all, "api.example.test", "plain").text;
    const wrong = fillPlaceholders("{{A.password}}", all, "b.example.test", "plain").error ?? "";
    const mode = fs.statSync(f).mode & 0o777;
    const ok = [at("app.example.test"), at("extra.example.test"), at("c2.example.test"), at("d.example.test"), at("zzz.example.test")].join("|") === "A|A|C|D|" && !sessionFor(all.find((a) => a.name === "C"), "c2.example.test") && pass === "pw-123456" && wrong.includes("never sent") && refused.includes("not in scope") && cookieHeader("k", "https://d.example.test/") === "sid=s1; x=2" && cookieHeader("k", "https://app.example.test/") === "" && mode === 0o600;
    return ok || JSON.stringify({ hosts: [at("app.example.test"), at("extra.example.test"), at("c2.example.test"), at("d.example.test")], pass, wrong, refused, mode: mode.toString(8) });
  });

  // A server that forgets to check a balance while it waits.
  let coupons = 1;
  let used = 0;
  const seen: http.IncomingHttpHeaders[] = [];
  const shop = http.createServer((req, res) => {
    seen.push(req.headers);
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      if (coupons < 1) return void res.writeHead(409).end("used");
      setTimeout(() => {
        coupons--;
        used++;
        res.end(JSON.stringify({ ok: true, body }));
      }, 120);
    });
  });
  const port = await listen(shop);
  const evidence = path.join(tmp, "ev");
  const scopeFile = path.join(tmp, "scope.json");
  const r3 = newRun("race");
  const inCell = <T>(id: number, allow: object, fn: () => Promise<T>): Promise<T> => {
    const acc = (JSON.parse(getRun(db, r3.id)!.scope_json!) as ScopeConfig).accounts_file;
    fs.writeFileSync(scopeFile, JSON.stringify({ ...scope, run_id: r3.id, cell_id: id, accounts_file: acc, allow, evidence_dir: evidence, max_requests: 12 }));
    return runWithCellContext({ scopeFile, evidenceDir: evidence, cellId: id, dbPath: path.join(tmp, "state", "swarm.db"), worker: true }, fn);
  };
  saveSession(db, r3, "A", readSession("Authorization: Bearer token-of-account-a\nCookie: sid=aaa"), ["127.0.0.1"]);

  await check("a request as an account carries its pasted session; one without an account does not", async () => {
    resetCounters();
    coupons = 9;
    seen.length = 0;
    await inCell(501, {}, async () => {
      await sendRequest({ url: `http://127.0.0.1:${port}/me`, account: "A" }, tmp);
      await sendRequest({ url: `http://127.0.0.1:${port}/me?t={{A.access_token}}`, account: "A", headers: { Authorization: "Bearer {{A.access_token}}x" } }, tmp);
      await sendRequest({ url: `http://127.0.0.1:${port}/me` }, tmp);
    });
    const got = seen.map((h) => `${h.authorization ?? "-"}/${h.cookie ?? "-"}`).join(" ");
    return got === "Bearer token-of-account-a/sid=aaa Bearer token-of-account-ax/sid=aaa -/-" || got;
  });

  await check("a race sends its copies together, only with permission, an account and a change", async () => {
    resetCounters();
    fs.rmSync(evidence, { recursive: true, force: true });
    coupons = 1;
    used = 0;
    const url = `http://127.0.0.1:${port}/redeem`;
    const req = { url, method: "POST", account: "A", body: '{"code":"X"}' };
    const denied = await inCell(502, {}, () => runRace(req, 5));
    const guest = await inCell(502, { race: true }, () => runRace({ ...req, account: undefined }, 5));
    const read = await inCell(502, { race: true }, () => runRace({ ...req, method: "GET" }, 5));
    const many = await inCell(502, { race: true }, () => runRace(req, 11));
    const none = used;
    const won = await inCell(502, { race: true }, () => runRace(req, 5));
    const left = await inCell(502, { race: true }, () => runRace(req, 10));
    const ok = ![denied, guest, read, many, left].some((x) => x.ok) && none === 0 && won.ok && used === 5 && /5x HTTP 200/.test(won.text) && /requests are left/.test(left.text);
    return ok || JSON.stringify({ denied, guest, read, many, none, won, left, used });
  });

  await check("reads chunked answers of a burst", async () => {
    const s = http.createServer((_q, r) => (r.write("ab"), setTimeout(() => r.end("cd"), 20)));
    const p = await listen(s);
    try {
      const a = await burst(new URL(`http://127.0.0.1:${p}/x?y=1`), "POST", { A: "b" }, "z", 3);
      return a.every((x) => x.status === 200 && x.body === "abcd") || JSON.stringify(a);
    } finally {
      await close(s);
    }
  });
  await close(shop);

  await check("the callback server records calls, answers as asked, and keeps its list private", async () => {
    const token = "t".repeat(32);
    const s = callbackServer(token);
    const p = await listen(s);
    try {
      put({ callback: { url: `http://127.0.0.1:${p}`, token } });
      const c = await inCell(503, { callback: true }, () => newCallback({ body: '{"keys":[]}', type: "application/json" }));
      const r = await fetch(`${c.url}jwks?a=1`, { headers: { "user-agent": "target" } });
      const body = await r.text();
      await fetch(`http://127.0.0.1:${p}/plain`);
      const hits = await callbackHits(c.id, { since: c.since });
      const loose = await callbackHits(c.id, { since: c.since, loose: true });
      const closed = (await fetch(`http://127.0.0.1:${p}/_api/hits`)).status;
      const away = await inCell(503, { callback: true }, () => newCallback({ location: "http://169.254.169.254/" }).then(() => "made", (e: Error) => e.message));
      put({});
      return (body === '{"keys":[]}' && hits.length === 1 && hits[0].headers["user-agent"] === "target" && loose.length === 2 && closed === 404 && away.includes("refused")) || JSON.stringify({ body, hits, loose: loose.length, closed, away });
    } finally {
      put({});
      await close(s);
    }
  });

  await check("recorded traffic becomes routes in scope, without values", () => {
    const har = JSON.stringify({ log: { entries: [
      { request: { method: "POST", url: "https://m.example.test/api/users/12345/orders?page=2", headers: [{ name: "Authorization", value: "Bearer s3cr3t" }], postData: { text: '{"item":{"sku":"SECRETVALUE"},"qty":1}' } }, response: { status: 201 } },
      { request: { method: "POST", url: "https://m.example.test/api/users/99/orders", headers: [] }, response: { status: 401 } },
      { request: { method: "GET", url: "https://m.example.test/logo.png", headers: [] }, response: { status: 200 } },
      { request: { method: "GET", url: "https://ads.test/x", headers: [] }, response: { status: 200 } },
    ] } });
    const r = importTraffic(db, run.id, scope, har);
    const f = listFeatures(db, run.id, "m.example.test");
    const burp = importTraffic(db, run.id, scope, `<items><item><url><![CDATA[https://m2.example.test/v2/me]]></url><method><![CDATA[GET]]></method><request base64="true"><![CDATA[${Buffer.from("GET /v2/me HTTP/1.1\r\nHost: m2.example.test\r\nCookie: a=b\r\n\r\n").toString("base64")}]]></request><status>200</status></item></items>`);
    const ok = r.routes === 1 && r.outside.join() === "ads.test" && f.length === 1 && f[0].endpoint === "/api/users/{id}/orders" && f[0].auth === "both" && /query: page/.test(f[0].about!) && /item\.sku/.test(f[0].about!) && !/SECRETVALUE|s3cr3t/.test(f[0].about!) && burp.routes === 1 && routeOf("/a/0f8fad5b-d9cb-469f-a165-70867728950e/menu") === "/a/{id}/menu";
    return ok || JSON.stringify({ r, f, burp });
  });

  await check("the recon agent looks things up, and never lets others open pages for it", () => {
    const yes = ["tavily_search", "shodan_search", "search_disclosed_reports", "searchDocumentation", "fetch_program_scopes"].filter(mayLookUp).length;
    const no = ["tavily_crawl", "tavily_extract", "tavily_map", "tavily_research", "submit_report", "fetch_attachment", "sendFeedback"].filter(mayLookUp);
    return (yes === 5 && !no.length) || `${yes} ${no}`;
  });

  await check("leads are listed by weight, and digging queues one once", () => {
    const r = newRun("leads");
    const mk = (verdict: "partial" | "not_confirmed", severity: string, leads: string[], f: string) => {
      const id = insertCells(db, r.id, [{ host: "l.example.test", feature: f, cls: "idor" }])[0];
      done(id, verdict, { severity, leads });
      return id;
    };
    const low = mk("not_confirmed", "None", ["a sign"], "one");
    const big = mk("partial", "High", ["next"], "two");
    const first = openLeads(db, r.id);
    const a = digDeeper(db, big, first[0].texts[0]);
    const b = digDeeper(db, big, first[0].texts[0]);
    const then = openLeads(db, r.id);
    return (first.map((l) => l.cell.id).join() === `${big},${low}` && a === b && getCell(db, a!)?.state === "queued" && then[0].texts.join() === "next" && leadsOf(getCell(db, low)!).join() === "a sign") || JSON.stringify({ first: first.map((l) => [l.cell.id, l.texts]), a, b, then: then[0]?.texts });
  });

  await check("counts tokens and cost", () => {
    const r = newRun("usage");
    addUsage(db, { run_id: r.id, role: "worker", model: "m", tokens_in: 100, tokens_cached: 900, tokens_out: 50, cost: 0.25 });
    addUsage(db, { run_id: r.id, role: "planner", model: "m", tokens_in: 1, tokens_cached: 0, tokens_out: 1, cost: 0.5 });
    const u = usageOf(db, r.id);
    return (u.cost === 0.75 && u.tokens_in === 101 && usageOf(db, r.id, "2999").cost === 0) || JSON.stringify(u);
  });

  await check("a removed hunt comes back whole from the trash, and stopped", () => {
    const r = newRun("trash");
    const id = insertCells(db, r.id, [{ host: "t.example.test", feature: "f", cls: "idor" }])[0];
    addFinding(db, { run_id: r.id, cell_id: id, title: "x" });
    fs.mkdirSync(path.join(runDirFor(r.id), "answers"), { recursive: true });
    fs.writeFileSync(path.join(runDirFor(r.id), "answers", "a.md"), "A");
    fs.mkdirSync(evidenceRootFor(r.id), { recursive: true });
    fs.writeFileSync(path.join(evidenceRootFor(r.id), "e.json"), "E");
    const t = trashRun(db, getRun(db, r.id)!);
    const gone = !getRun(db, r.id) && !fs.existsSync(runDirFor(r.id)) && !fs.existsSync(evidenceRootFor(r.id)) && listTrash().length === 1;
    restoreRun(db, t);
    const back = getRun(db, r.id)!;
    return (gone && back.status === "stopped" && listFindings(db, r.id).length === 1 && getCell(db, id)?.host === "t.example.test" && fs.readFileSync(path.join(runDirFor(r.id), "answers", "a.md"), "utf8") === "A" && fs.existsSync(path.join(evidenceRootFor(r.id), "e.json")) && !listTrash().length) || `gone=${gone} ${JSON.stringify(back)}`;
  });

  await check("an exported hunt opens as a hunt of its own, without our sessions", () => {
    const r = newRun("export me");
    const id = insertCells(db, r.id, [{ host: "t.example.test", feature: "f", cls: "idor" }])[0];
    fs.mkdirSync(path.join(evidenceRootFor(r.id), `cell-${id}`), { recursive: true });
    fs.writeFileSync(path.join(evidenceRootFor(r.id), `cell-${id}`, "e.json"), "E");
    finishCell(db, id, { state: "done", verdict: "partial", evidence_path: path.join(evidenceRootFor(r.id), `cell-${id}`) });
    saveSession(db, r, "A", readSession("sid=topsecretvalue"), ["t.example.test"]);
    const file = exportRun(db, getRun(db, r.id)!, path.join(tmp, "x.tgz"));
    const got = importRun(file);
    const h = allHunts([got.config]);
    const state = (JSON.parse(fs.readFileSync(got.config, "utf8")) as { state_dir: string }).state_dir;
    const db2 = openDb(path.join(state, "swarm.db"));
    const c = getCell(db2, id);
    db2.close();
    const secret = fs.readdirSync(state, { recursive: true, encoding: "utf8" }).some((f) => /accounts\.json$/.test(f));
    const ok = h.length === 1 && h[0].run.target === "export me" && h[0].state === "stopped" && Boolean(c?.evidence_path?.startsWith(state)) && fs.existsSync(path.join(c!.evidence_path!, "e.json")) && !secret;
    fs.rmSync(got.config, { force: true });
    fs.rmSync(state, { recursive: true, force: true });
    return ok || JSON.stringify({ h, c, secret });
  });

  await check("the watchdog starts only hunts that were lost or used up their rounds", async () => {
    const mk = (target: string, status: string, why: string | null, lock: boolean) => {
      const r = newRun(target);
      db.prepare("UPDATE runs SET status = ?, why = ? WHERE id = ?").run(status, why, r.id);
      fs.mkdirSync(runDirFor(r.id), { recursive: true });
      if (lock) fs.writeFileSync(path.join(runDirFor(r.id), "loop.pid"), "999999");
      return r;
    };
    mk("w-never", "active", null, false);
    mk("w-stopped", "stopped", "stopped by the operator", true);
    const lost = mk("w-lost", "active", null, true);
    mk("w-rounds", "active", ROUNDS_USED, false);
    mk("w-done", "active", "the named checks are done", false);
    const broke = mk("w-broke", "active", `${BROKE}the planner did not answer`, false);
    const go: string[] = [];
    for (let i = 0; i < 4; i++) await checkHunts((h) => (go.push(h.run.target), 1));
    if (go.filter((x) => x === "w-broke").length !== 3 || getRun(db, broke.id)!.status !== "stopped") return `broke ${go.join()}`;
    const counts = ["w-never", "w-stopped", "w-lost", "w-rounds", "w-done"].map((t) => go.filter((x) => x === t).length).join();
    const after = getRun(db, lost.id)!;
    const p = launchAgent();
    const u = systemdUnits();
    return (counts === "0,0,3,4,0" && after.status === "stopped" && /died 4 times/.test(after.why ?? "") && needsStart({ state: "hunting", run: lost }, "x") === undefined && p.includes("<string>check</string>") && p.includes("AbandonProcessGroup") && u.service.includes("KillMode=process")) || `${counts} ${JSON.stringify(after)}`;
  });

  await check("a draft report holds the real requests, without our sessions, and is never overwritten", async () => {
    const r = newRun("report");
    const id = insertCells(db, r.id, [{ host: "api.example.test", feature: "/orders", cls: "idor" }])[0];
    saveSession(db, r, "A", readSession("Authorization: Bearer token-of-account-a\nCookie: sid=cookievalue1234"), ["api.example.test"]);
    const ev = path.join(evidenceRootFor(r.id), `cell-${id}`, "validator");
    fs.mkdirSync(ev, { recursive: true });
    const save = (n: string, url: string, status: number, body: string) => fs.writeFileSync(path.join(ev, n), JSON.stringify({ request: { method: "GET", url, account: "A", headers: { Authorization: "Bearer token-of-account-a", "X-T": "t" }, body: null }, response: { status, headers: {}, body } }));
    save("http-01-GET-x.json", "https://api.example.test/orders/1", 403, "no");
    save("http-02-GET-x.json", "https://api.example.test/orders/2?q=it's", 200, '{"email":"b@x.test","echo":"token-of-account-a"}');
    fs.mkdirSync(path.join(runDirFor(r.id), "answers"), { recursive: true });
    fs.writeFileSync(path.join(runDirFor(r.id), "answers", `validate-cell-${id}.md`), "VERDICT: PASS\nPROOF: victim_data\nATTACK: http-02-GET-x.json\nCONTROL: http-01-GET-x.json\nMARKER: b@x.test");
    const fid = addFinding(db, { run_id: r.id, cell_id: id, host: "api.example.test", title: "t", severity: "High", validator_state: "passed" });
    const f = listFindings(db, r.id).find((x) => x.id === fid)!;
    let asked = "";
    const ask = (async (o: { text: string }) => ((asked = o.text), { model: "m", answer: { title: "IDOR in /orders/{id} allows a user to read orders", summary: "s", steps: ["Sign in as A.", "Send {{ATTACK}}"], impact: "It could lead to more.", fix: "f", cvss: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" } })) as never;
    const d = await draftReport(db, getRun(db, r.id)!, f, ask);
    const text = fs.readFileSync(d.file, "utf8");
    fs.writeFileSync(d.file, "MY EDIT");
    await draftReport(db, getRun(db, r.id)!, f, ask);
    const kept = fs.readdirSync(d.dir).some((x) => x !== "report.md" && x.endsWith(".md") && fs.readFileSync(path.join(d.dir, x), "utf8") === "MY EDIT");
    const poc = fs.readFileSync(path.join(d.dir, "poc.sh"), "utf8");
    execFileSync("sh", ["-n", path.join(d.dir, "poc.sh")]);
    const args = execFileSync("sh", ["-c", `curl() { printf '%s\\n' "$@"; }; sleep() { :; }; TOKEN_A=tok; ${poc.replace(/^#!.*\n/, "")}`], { encoding: "utf8" });
    let refused = "";
    await draftReport(db, r, { ...f, validator_state: "killed" }, ask).catch((e: Error) => (refused = e.message));
    const ok = !/token-of-account-a|cookievalue1234/.test(text + poc + asked) && text.includes("GET /orders/2?q=it%27s HTTP/1.1") && text.includes("$TOKEN_A") && text.includes("/orders/1") && d.warnings.some((w) => w.includes("could lead to")) && kept && args.includes("Authorization: Bearer tok") && args.includes("orders/2?q=it's") && refused.includes("killed") && redact(`x ${jwt(1)}`, []) === "x $JWT";
    return ok || JSON.stringify({ text, poc, args, warnings: d.warnings, kept, refused });
  });

  await check("an answer rules out the addresses it plainly names, and nothing else", () => {
    const read = (t: string) => {
      const r = readRulings(t, { inScope: (h) => h.endsWith("example.test") });
      return `${r.bans.map((b) => `${b.method}${b.host}${b.path}`).join(" ")}${r.unclear.length ? "?" : ""}`;
    };
    const cases: Array<[string, string]> = [
      ["Allowed: test /api/google. Do NOT call /api/google/request; stop at proof.", "*/api/google/request"],
      ["do NOT call /api/google/request, do not request access, stop at proof.", "*/api/google/request"],
      ["Don't touch https://shop.example.test/checkout or /api/pay.", "shop.example.test/checkout */api/pay"],
      ["Do not POST to /api/orders.", "POST*/api/orders"],
      ["Do not call /a, /b and /c. Go on with /d", "*/a */b */c"],
      ["Do not call /a and test /b", "*/a"],
      ["No requests to admin.example.test please. Keep away from `/internal`.", "admin.example.test/ */internal"],
      ["do not call api.example.test /v1/refund", "api.example.test/v1/refund"],
      ["Do not test XSS on /search", "?"],
      ["If the block is still there, do not call /login", "?"],
      ["Do not call /x without our session", "?"],
      ["Do not call /x, unless B is signed in", "?"],
      ["Do not open /Users/me/token.txt or report.txt, never print it", ""],
      ["yes, go on with /api/x", ""],
      ["never call evil.test/x", ""],
    ];
    return cases.map(([t, want]) => (read(t) === want ? "" : `${t} => ${read(t)}, not ${want}`)).filter(Boolean).join("; ") || true;
  });

  await check("what the operator ruled out is never requested, also by checks that already run", async () => {
    const r = newRun("ruled");
    const hits: string[] = [];
    const s = http.createServer((q, a) => (hits.push(`${q.method} ${q.url}`), a.end("ok")));
    const port = await listen(s);
    const id = insertCells(db, r.id, [{ host: "127.0.0.1", feature: "root", cls: "idor" }])[0];
    const ev = path.join(evidenceRootFor(r.id), `cell-${id}`);
    const file = path.join(tmp, "ruled.json");
    fs.writeFileSync(file, JSON.stringify(cellScope(db, r, scopeFromRun(r), getCell(db, id)!, id, ev, path.join(tmp, "state", "swarm.db"))));
    const go = async (p: string, o: { method?: string; headers?: Record<string, string>; body?: string } = {}) => {
      resetCounters();
      const x = await runWithCellContext({ scopeFile: file, evidenceDir: ev, cellId: id }, () => sendRequest({ url: `http://127.0.0.1:${port}${p}`, ...o }, tmp));
      return x.blocked ? (/ruled out/.test(x.error ?? "") ? "no" : `other:${x.error}`) : "sent";
    };
    try {
      const first = await go("/g/request");
      const q = addBlocker(db, { run_id: r.id, question: "A Google token for the sign-in?" });
      answerBlocker(db, q, "Yes. Do NOT call /g/request; stop at proof. Do not DELETE /item.");
      const got = [
        await go("/g/request"), await go("/g/request/"), await go("/G//x/../%72equest?a=1"), await go("/g%252frequest;v=1"), await go("/g/request", { method: "POST", body: "{}" }),
        await go("/", { headers: { "X-Original-URL": "/g/request" } }), await go("/item", { method: "DELETE" }), await go("/item", { headers: { "X-HTTP-Method-Override": "DELETE" } }),
        await go("/g"), await go("/g/requests"), await go("/item"),
      ].join();
      const list = listForbidden(db, r.id);
      addForbidden(db, r.id, { host: "*", path: "/only$", method: "" }, "you");
      const exact = [await go("/only"), await go("/only/"), await go("/only/below")].join();
      removeForbidden(db, r.id, listForbidden(db, r.id).find((b) => b.path === "/only$")!.id);
      hits.splice(hits.indexOf("GET /only/below"), 1);
      removeForbidden(db, r.id, list[0].id);
      const back = await go("/g/request");
      const skips = crawlSkips(scopeFromRun(getRun(db, r.id)!));
      answerBlocker(db, q, "Do not send anything to api.example.test.");
      const now = scopeFromRun(getRun(db, r.id)!);
      const hosts = [checkHost("api.example.test", now).allowed, checkHost("b.example.test", now).allowed].join();
      const ok = exact === "no,no,sent" && first === "sent" && got === "no,no,no,no,no,no,no,no,sent,sent,sent" && back === "sent" && hits.join() === "GET /g/request,GET /g,GET /g/requests,GET /item,GET /g/request" && list.length === 2 && hosts === "false,true" && skips === "";
      return ok || JSON.stringify({ first, got, back, hits, list, hosts, skips });
    } finally {
      await close(s);
    }
  });

  await check("workers see the answers that concern them, and an older ledger gets its blocks from its answers", () => {
    const r = newRun("told");
    const [one, two] = insertCells(db, r.id, [{ host: "a.example.test", feature: "root", cls: "idor" }, { host: "b.example.test", feature: "root", cls: "idor" }]);
    const say = (question: string, answer: string, cell_id?: number) => answerBlocker(db, addBlocker(db, { run_id: r.id, cell_id, question }), answer);
    say("May we test the admin sign-in of a.example.test?", "ANSWER-A. Do not call /admin/request.");
    say("Anything else?", "ANSWER-ALL");
    say("The phone code?", "ANSWER-B", two);
    // The domain of a mail address is not the host the address is on.
    say("A token of a free account that is not @mail.example.test?", "Do not call /token/request.");
    say("Two own accounts?", "ANSWER-AT: T1@b.example.test, and c.example.test for the rest");
    addBlocker(db, { run_id: r.id, question: "OPEN-QUESTION" });
    const text = (id: number) => buildWorkerPrompt(db, r, scope, getCell(db, id)!, "brief");
    const seen = (t: string) => ["ANSWER-A.", "ANSWER-ALL", "ANSWER-B", "ANSWER-AT", "OPEN-QUESTION", "refused in code: a.example.test/admin/request"].map((w) => (t.includes(w) ? 1 : 0)).join("");
    const board = boardText(db, r, scope, "").includes("- a.example.test/admin/request");
    const old = path.join(tmp, "old.db");
    db.exec(`VACUUM INTO '${old}'`);
    const before = openDb(old);
    before.exec("DROP TABLE forbidden");
    before.close();
    const up = openDb(old);
    const moved = listForbidden(up, r.id).map((b) => `${b.host}${b.path}`).join();
    up.close();
    return (seen(text(one)) === "110001" && seen(text(two)) === "011100" && board && moved === "a.example.test/admin/request,*/token/request") || JSON.stringify({ one: seen(text(one)), two: seen(text(two)), board, moved });
  });

  await check("signed-in routes come from the scripts and go first; static files get no checks", async () => {
    const r = newRun("routes");
    upsertHost(db, r.id, { host: "app.example.test", status: "live" });
    upsertHost(db, r.id, { host: "api.example.test", status: "live" });
    for (const p of ["/assets/index-1.js", "/assets/vendor-2.js", "/manifest.json"]) db.prepare("INSERT INTO features (run_id, host, name, endpoint, method, about) VALUES (?, 'app.example.test', ?, ?, 'GET', '')").run(r.id, `url ${p}`, p);
    const [junk, idea] = insertCells(db, r.id, [{ host: "app.example.test", feature: "url /assets/index-1.js", cls: "sqli", hint: "GET /assets/index-1.js" }, { host: "app.example.test", feature: "url /assets/index-1.js", cls: "xss", hint: "[dreamer:direction] a sink in it" }]);
    saveSession(db, r, "A", readSession("Authorization: Bearer token-of-account-a"), ["api.example.test"]);
    const now = getRun(db, r.id)!;
    const sc = scopeFromRun(now);
    const asked: string[] = [];
    const js = 'const b="https://api.example.test";get(`/api/orders/v3/${e}`);post("/api/orders/cancel");get("/api/v2/ordered_before");get("/api/cart_items/v2");get("/api/users/me");get("/api/banners");post("/api/acceptance/payments/pay");pay("https://pay.other.test/api/acceptance/payments/pay");img("/api/pic.png")';
    const first = await addSignedInRoutes(db, now, sc, async (u) => (asked.push(u), js));
    const second = await addSignedInRoutes(db, now, sc, async (u) => (asked.push(u), js));
    const made = buildMatrix([{ host: "app.example.test", status: "live" }, { host: "api.example.test", status: "live" }] as never, listFeatures(db, r.id));
    insertCells(db, r.id, made.map((c) => ({ host: c.host, feature: c.feature, cls: c.cls, hint: c.hint })));
    parkHopeless(db, now, sc);
    const left = signedInLeft(db, now, sc);
    const work = path.join(tmp, "work");
    const given = [giveScripts(r.id, { host: "api.example.test", feature: "signed-in orders" }, work), giveScripts(r.id, { host: "api.example.test", feature: "root" }, work)].map((x) => x.length).join();
    const whole = fs.readFileSync(path.join(work, "bodies", "app.example.test__index-1.js"), "utf8") === js;
    const states = [junk, idea].map((id) => getCell(db, id)!.state).join();
    const ok = first.join() === "api.example.test cart,api.example.test orders,api.example.test users" && second.length === 0 && asked.length === 2 && made.every((c) => c.host === "api.example.test") && made.some((c) => c.feature === "signed-in orders" && c.cls === "business-logic" && c.hint.includes("/api/orders/cancel")) && states === "parked,queued" && left[0].cls === "idor" && /cart|orders/.test(left[0].feature) && left.length === made.length && given === "2,0" && whole;
    return ok || JSON.stringify({ given, whole, first, second, asked, made: made.map((c) => `${c.host} ${c.feature} ${c.cls}`), states, left: left.map((c) => `${c.feature} ${c.cls}`) });
  });

  await check("our own basket takes products of the shop, and nothing else of others", () => {
    const say = (method: string, p: string, body: unknown, account: string | undefined = "A") => checkSafety({ method, url: `https://api.example.test${p}`, headers: {}, body: body ? JSON.stringify(body) : null, account }, scope, [], `basket-${p}-${method}`).ok;
    const got = [
      say("PUT", "/api/cart/products/33775/action", { storeId: 3, action: "increment" }),
      say("POST", "/api/orders/v2/review", { storeId: 3, productIds: [33775] }),
      say("PUT", "/api/cart/products/33775/action", { storeId: 3 }, ""),
      say("DELETE", "/api/cart_items/v2/combination/991", null),
      say("PUT", "/api/products/33775", { price: 1 }),
      say("PUT", "/api/cart/products/33775/action", { storeId: 3, userId: 77 }),
      say("GET", "/assets/create-4f2a.js", null, ""),
      say("GET", "/api/create", null, ""),
    ].join();
    return got === "true,true,false,false,false,false,true,false" || got;
  });

  await check("our own phone number counts in every form, and a list under SUMMARY is read whole", () => {
    const mine = [{ name: "A", host: "api.example.test", hosts: ["api.example.test"], login: "+201012345678", password: "p", fields: { phone: "+201012345678" } }] as never;
    const go = (phone: string) => checkSafety({ method: "POST", url: "https://api.example.test/api/receivers", headers: {}, body: JSON.stringify({ mobile: phone }), account: "A" }, scope, mine, `phone-${phone}`).ok;
    const got = [go("01012345678"), go("1012345678"), go("+201012345678"), go("01099999999"), go("2345678")].join();
    const s = [parseVerdict("VERDICT: PARTIAL\nSUMMARY:\n- first thing\n- second thing\nNEED: none").summary, parseVerdict("VERDICT: PARTIAL\nSUMMARY: one line\nNEED: none").summary].join(" | ");
    return (got === "true,true,true,false,false" && s === "first thing second thing | one line") || `${got} ${s}`;
  });

  await check("a search in scripts stays small, and a worker hears of the checks near its own", () => {
    const dir = path.join(tmp, "big");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "app.js"), `a="/api/x";${"y".repeat(3_000_000)}`);
    const all = grepFiles(dir, ".*").join("\n").length;
    const r = newRun("near");
    const [one, two, far] = insertCells(db, r.id, [{ host: "a.example.test", feature: "signed-in app wallet", cls: "idor" }, { host: "a.example.test", feature: "signed-in app wallet", cls: "business-logic" }, { host: "b.example.test", feature: "signed-in app wallet", cls: "idor" }]);
    for (const [id, text] of [[one, "WALLET-SUMMARY"], [far, "FAR-SUMMARY"]] as const) done(id, "partial", { summary: text, leads: ["NEAR-SIGN"] });
    const near = nearbyLines(db, r, getCell(db, two)!).join("\n");
    return (all < 2_000 && near.includes("WALLET-SUMMARY") && near.includes("NEAR-SIGN") && !near.includes("FAR-SUMMARY")) || `${all} ${near}`;
  });

  await check("the other API servers of an app get our sessions, and only those", () => {
    const r = newRun("link");
    saveSession(db, r, "A", readSession("Authorization: Bearer token-of-account-a"), ["api.example.test"]);
    const now = getRun(db, r.id)!;
    const sc = scopeFromRun(now);
    const file = path.join(tmp, "link-routes.txt");
    fs.writeFileSync(file, "https://api.example.test https://food-api-prod.example.test https://www.example.test https://api.other.test https://no.example.test https://api-no.other-example.test\n/api/receivers\n/food-service/api/v1/favorites/{id}\n");
    const added = addAppRoutes(db, now, sc, file).sort().join();
    const hosts = loadAccounts(scopeFromRun(getRun(db, r.id)!).accounts_file).find((a) => a.name === "A")!.hosts.sort().join();
    return (hosts === "api.example.test,food-api-prod.example.test" && added === "api.example.test favorites,api.example.test receivers,food-api-prod.example.test favorites") || `${hosts} | ${added}`;
  });

  await check("a CVSS vector gives its score, and the draft names what only the attack shows", () => {
    const s = (v: string) => `${cvssScore(`CVSS:3.1/${v}`)?.score} ${cvssScore(`CVSS:3.1/${v}`)?.severity}`;
    const got = [s("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), s("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), s("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), s("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"), s("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), s("AV:N/AC:L")].join();
    const extra = extraFields('{"data":{"id":1,"fin":{"rate":12,"free":true},"list":[{"hub":"x"}]}}', '{"data":{"id":1,"fin":{"free":true}}}').join();
    return (got === "6.5 Medium,9.8 Critical,6.1 Medium,4.3 Medium,10 Critical,undefined undefined" && extra === "data.fin.rate,data.list[].hub" && !extraFields("no json", "{}").length) || `${got} | ${extra}`;
  });

  await check("the same request proves one finding, and workers hear of it", () => {
    const r = newRun("twin");
    const ids = insertCells(db, r.id, [{ host: "a.example.test", feature: "x", cls: "bfla" }, { host: "a.example.test", feature: "y", cls: "idor" }, { host: "a.example.test", feature: "z", cls: "idor" }, { host: "a.example.test", feature: "l", cls: "idor" }, { host: "a.example.test", feature: "m", cls: "idor" }]);
    const found = [["/v1/shops/1", "GET"], ["/v1/shops/77", "GET"], ["/v1/shops/77", "PUT"], ["/v1/shops/list", "GET"], ["/v1/menus/1", "GET"]].map(([p, method], i) => {
      const dir = path.join(evidenceRootFor(r.id), `cell-${ids[i]}`, "validator");
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, "http-01-X.json"), JSON.stringify({ request: { method, url: `https://a.example.test${p}?a=${i}` }, response: { status: 200 } }));
      fs.mkdirSync(path.join(runDirFor(r.id), "answers"), { recursive: true });
      fs.writeFileSync(path.join(runDirFor(r.id), "answers", `validate-cell-${ids[i]}.md`), "VERDICT: PASS\nPROOF: fields\nATTACK: http-01-X.json\n");
      return addFinding(db, { run_id: r.id, cell_id: ids[i], host: "a.example.test", title: "t", severity: "High", summary: `SUMMARY-${i}`, validator_state: "passed" });
    });
    const twins = found.map((f) => sameFinding(db, r, f)?.id ?? 0).join();
    const told = buildWorkerPrompt(db, r, scope, getCell(db, ids[2])!, "b");
    const alike = found.map((f) => alikeFinding(db, r, f)?.id ?? 0).join();
    return (twins === `0,${found[0]},0,0,0` && alike === `0,0,0,${found[0]},0` && told.includes("SUMMARY-0") && !told.includes("SUMMARY-2")) || `${twins} | ${alike}`;
  });

  await check("the same record leaked through another address is only a possible duplicate", () => {
    const r = newRun("record");
    const shop = { id: 1, name: "n", fin: { rate: 1, floor: 2, ceiling: 3, vat: 4, take: 5 } };
    const bodies: Array<[string, unknown]> = [["/v1/shops/1", { data: shop }], ["/v1/wall", { data: [{ shops: [shop] }] }], ["/v1/riders/1", { data: { id: 1, name: "n", phone: "1", plate: "2", bank: "3", iban: "4", zone: "5" } }]];
    const ids = insertCells(db, r.id, bodies.map(([p]) => ({ host: "a.example.test", feature: p, cls: "bfla" })));
    const found = bodies.map(([p, body], i) => {
      const dir = path.join(evidenceRootFor(r.id), `cell-${ids[i]}`, "validator");
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, "http-01-X.json"), JSON.stringify({ request: { method: "GET", url: `https://a.example.test${p}` }, response: { status: 200, body: JSON.stringify(body) } }));
      fs.writeFileSync(path.join(dir, "http-02-X.json"), JSON.stringify({ request: { method: "GET", url: `https://a.example.test${p}` }, response: { status: 403, body: "" } }));
      fs.mkdirSync(path.join(runDirFor(r.id), "answers"), { recursive: true });
      fs.writeFileSync(path.join(runDirFor(r.id), "answers", `validate-cell-${ids[i]}.md`), "VERDICT: PASS\nPROOF: fields\nATTACK: http-01-X.json\nCONTROL: http-02-X.json\n");
      return addFinding(db, { run_id: r.id, cell_id: ids[i], host: "a.example.test", title: "t", severity: "Medium", validator_state: "passed" });
    });
    const twins = found.map((f) => sameFinding(db, r, f)?.id ?? 0).join();
    const title = titleOf("IDOR in old feature on b.example.test", "PUT a.example.test/v1/lists/{id}");
    if (title !== "IDOR in PUT /v1/lists/{id} on a.example.test" || titleOf("IDOR in x", undefined) !== "IDOR in x") return String(title);
    updateFinding(db, found[1], { report_state: "duplicate" });
    if (!renderStatus(db, r).includes("FINDINGS (2, and 1 that are the same bug again)")) return "the status counts a duplicate";
    updateFinding(db, found[1], { report_state: "none" });
    const alike = found.map((f) => alikeFinding(db, r, f)?.id ?? 0).join();
    return (twins === "0,0,0" && alike === `0,${found[0]},0`) || `${twins} | ${alike}`;
  });

  await check("a host reached through the operator's Chrome: forbidden headers refused, the page program is well formed", async () => {
    const { pageCannotSend, pageRequest } = await import("./operator-browser.ts");
    const no = [pageCannotSend({ Cookie: "a" }, "https://a.example.test/"), pageCannotSend({ Host: "b" }, "https://a.example.test/"), pageCannotSend({}, "http://a.example.test/")].every(Boolean);
    const yes = pageCannotSend({ "Content-Type": "application/json", "X-Test": "1" }, "https://a.example.test/") === undefined;
    const code = pageRequest("r1", { url: 'https://a.example.test/"</script>', method: "POST", headers: { "X-Test": "1" }, body: '{"a":"`${1}"}', timeoutMs: 1000 });
    const seen: unknown[] = [];
    const run = new Function("window", "fetch", `return ${code}`) as (w: object, f: unknown) => Promise<string>;
    const out = await run({}, async (u: string, i: { body: string; redirect: string }) => (seen.push(u, i.body, i.redirect), new Response("hi", { status: 201 })));
    return (no && yes && /"status":201/.test(out) && seen.join("|") === 'https://a.example.test/"</script>|{"a":"`${1}"}|manual') || `${no} ${yes} ${out} ${seen.join("|")}`;
  });

  await check("a tool that costs money waits for the operator's yes; one that speaks for them never runs", () => {
    const r = newRun("spend");
    const kinds = [costOf("sms1001", "order_number"), costOf("sms1001", "get_pricing"), costOf("2captcha", "solve_turnstile"), costOf("tempnumber", "purchase-number"), costOf("unknown", "buy_thing"), costOf("mac-computer-use", "click"), costOf("browse", "execute"), costOf("hackerone", "submit_report"), costOf("hackerone", "search_reports"), costOf("autoar", "raw_http"), costOf("autoar", "programs", { action: "delete" }), costOf("autoar", "programs", { action: "list" }), costOf("sec-88", "sendFeedback"), costOf("google-workspace-x", "set_drive_file_permissions"), costOf("tavily", "tavily_search"), costOf("patchright", "browser_resize")].join();
    if (kinds !== "spends,free,spends,spends,spends,spends,free,speaks,free,speaks,speaks,free,speaks,speaks,metered,free") return kinds;
    const ask = () => refuseSpend(db, r.id, "sms1001", "order_number");
    const first = Boolean(ask()) && Boolean(ask());
    const questions = listBlockers(db, r.id).filter((b) => b.kind === "spend");
    if (!first || questions.length !== 1 || autoAnswer(questions[0].question)) return "asked wrongly";
    answerBlocker(db, questions[0].id, "yes, if it is cheap");
    if (!ask()) return "an unclear answer allowed it";
    answerBlocker(db, questions[0].id, "yes 2");
    const used = [ask(), ask(), ask()].map((x) => (x ? "no" : "ok")).join();
    for (let i = 0; i < METERED_CAP; i++) if (refuseSpend(db, r.id, "tavily", "tavily_search")) return `the allowance ended after ${i}`;
    return (used === "ok,ok,no" && Boolean(refuseSpend(db, r.id, "tavily", "tavily_search")) && Boolean(refuseSpend(db, r.id, "hackerone", "submit_report"))) || used;
  });

  await check("apps are found in a scope list, get their own specialist, and nobody reads outside them", () => {
    const csv = path.join(tmp, "apps.csv");
    fs.writeFileSync(csv, "identifier,asset_type,instruction,eligible_for_submission\napp.example.test,URL,,true\ncom.example.shop,GOOGLE_PLAY_APP_ID,Order ahead,true\n123456789,APPLE_STORE_APP_ID,,true\ncom.example.old,GOOGLE_PLAY_APP_ID,,false\nExample Desktop,DOWNLOADABLE_EXECUTABLES,,true\n");
    const sc = scopeFromCsv(csv);
    const found = (sc.scope.apps ?? []).map(appHost).join();
    if (found !== "android:com.example.shop,ios:123456789,desktop:Example Desktop" || sc.scope.in_scope.join() !== "app.example.test") return found;
    const old = appsInScope({ in_scope: [] }, "## Assets\n- OUT OF SCOPE: com.example.old (GOOGLE_PLAY_APP_ID)\n- com.example.shop (GOOGLE_PLAY_APP_ID): note\n").map(appHost).join();
    const who = [["android:com.example.shop", "auth-bypass", "authorization"], ["a.test", "idor", ""], ["a.test", "idor", "business-logic"], ["a.test", "xss", "ios"], ["a.test", "oauth", "nobody"]].map(([host, cls, role]) => roleOf({ host, cls, role })?.id).join();
    const all = KNOWN_CLASSES.filter((c) => !roleOf({ host: "a.test", cls: c }));
    if (!roleSkills(ROLE_BY_ID.get("ai")!).includes("hunt-mcp") || !searchSkills("Mcp-Session-Id initialize", "hunt-mcp").length) return "the AI agent has no MCP skill";
    const r = newRun("apps");
    const a = { platform: "android" as const, id: "com.example.shop" };
    const root = path.join(appDir(r.id, a), "files");
    fs.mkdirSync(path.join(root, "resources"), { recursive: true });
    fs.writeFileSync(path.join(root, "resources", "AndroidManifest.xml"), '<manifest><application android:name="A"><activity android:name=".Open" android:exported="true"><intent-filter><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="https" android:host=""/></intent-filter></activity><activity android:name=".In" android:exported="false"/></application></manifest>');
    fs.writeFileSync(path.join(root, "a.json"), JSON.stringify({ ["api" + "_key"]: "x".repeat(20) }));
    fs.symlinkSync("/etc/hosts", path.join(root, "out.txt"));
    fs.writeFileSync(path.join(appDir(r.id, a), "info.json"), JSON.stringify({ platform: "android", id: a.id, file: "", from: "test", notes: [], at: "" }));
    const no = ["../info.json", "out.txt", "/etc/hosts"].map((f) => { try { appFile(r.id, a, f); return "READ"; } catch { return "no"; } }).join();
    const seen = appOverview(r.id, a);
    const cell = getCell(db, insertCells(db, r.id, [{ host: appHost(a), feature: "deep links", cls: "mobile-app" }])[0])!;
    const told = buildWorkerPrompt(db, r, { ...scope, in_scope: ["a.test"] }, cell, "b");
    const start = ["android:com.example.shop", "android:com.other", "a.test", "b.test"].map((h) => Number(targetAllowed(r.id, h, { in_scope: ["a.test"] }).allowed)).join("");
    if (start !== "1010") return `may start: ${start}`;
    const good = /\.Open exported=true BROWSABLE \| scheme=https host=\(EMPTY\)/.test(seen) && !seen.includes(".In ") && appSecrets(r.id, a).length === 1 && told.includes("You are the Android Hunter");
    return (old === "android:com.example.shop" && who === "android,authorization,business-logic,client-injection,authentication" && !all.length && no === "no,no,no" && good) || `${old} | ${who} | ${all} | ${no} | ${good} | ${seen.slice(0, 300)}`;
  });

  await check("the Google Play sign-in keeps its token to itself", async () => {
    const home = process.env.HOME;
    process.env.HOME = path.join(tmp, "home");
    try {
      const cookie = `oauth2_4/${"a".repeat(30)}`;
      const bad = [await playSignIn("me@box.test", "ya29.x"), await playSignIn("me", cookie), await playSignIn("me@box.test", cookie, async () => ({ ok: false, text: `error for ${cookie}` }))];
      if (!appToolThere("apkeep")) return true;
      if (bad.some((b) => !b || b.includes(cookie)) || fs.existsSync(playFile())) return bad.join(" | ");
      const good = await playSignIn("me@box.test", cookie, async () => ({ ok: true, text: `AAS Token: aas_et/${"b".repeat(30)}` }));
      return (!good && (fs.statSync(playFile()).mode & 0o077) === 0 && fs.readFileSync(playFile(), "utf8").includes("aas_et/")) || String(good);
    } finally {
      process.env.HOME = home;
    }
  });

  await check("free agents get every tool the run permits; the scope and the red lines do not move", () => {
    const may = { script: true, blind_xss: false, race: true, callback: true };
    const held = clampAllowance({ requests: 5 }, may);
    const cfgFree = path.join(tmp, "free.json");
    fs.writeFileSync(cfgFree, '{"autonomy":"full"}');
    const was = process.env.PI_BUGHUNT_CONFIG;
    process.env.PI_BUGHUNT_CONFIG = cfgFree;
    const free = clampAllowance({ requests: 5 }, may);
    process.env.PI_BUGHUNT_CONFIG = was;
    const near = siblingHosts(["api.example.test", "dev.example.test", "x.vendor.test", "app.example.test", "cdn.evil.test"], { in_scope: ["app.example.test"], out_of_scope: ["dev.example.test"], third_party: ["*.vendor.test"] }).join();
    return (!held.script && held.requests === 5 && free.script === true && free.race === true && free.blind_xss === false && free.requests === 40 && near === "api.example.test") || `${JSON.stringify([held, free])} ${near}`;
  });

  await check("two accounts that both have nothing did not get each other's data", () => {
    const nothing = ['{"status":200,"message":"ok","data":null}', "[]", '{"success":true,"data":[],"total":0,"pageable":{"pageSize":20,"sorted":false}}', '{"data":{"items":[],"count":0}}', '{"data":[],"pageSize":10,"pageNumber":1,"hasMore":false}', '{"data":[],"meta":{"pageSize":10,"total":0,"pageNumber":1,"totalPages":0},"message":"Retrieved successfully"}', ""];
    const data = ['{"data":{"orderId":4711}}', '[{"id":1}]', '{"data":["a word"]}', "<p>a page</p>", '{"status":200,"data":{"status":"PAID"}}', '{"data":{"message":"private words"}}', '{"data":[{"status":"PAID"}]}', '{"data":{"enabled":true}}'];
    const wrong = [...nothing.filter((b) => !saysNothing(b)), ...data.filter((b) => saysNothing(b))];
    return !wrong.length || wrong.join(" | ");
  });

  await check("raw requests go to the server hunter only, only when the planner says so, and hidden ones only with your yes", async () => {
    const may = { script: true, blind_xss: false, race: false, callback: false, raw: true as const };
    const cfgFree = path.join(tmp, "free-raw.json");
    fs.writeFileSync(cfgFree, '{"autonomy":"full"}');
    const was = process.env.PI_BUGHUNT_CONFIG;
    process.env.PI_BUGHUNT_CONFIG = cfgFree;
    const free = [clampAllowance({ raw: true }, may, "", "server-cloud").raw, clampAllowance({}, may, "", "server-cloud").raw, clampAllowance({ raw: true }, may, "", "escalator").raw, clampAllowance({ raw: true }, may).raw].join();
    process.env.PI_BUGHUNT_CONFIG = was;
    // The planner says yes or no; how far a yes goes is the operator's choice for the run.
    const held = [clampAllowance({ raw: "full" }, may, "", "server-cloud").raw, clampAllowance({ raw: true }, { ...may, raw: "full" }, "", "server-cloud").raw, clampAllowance({ raw: true }, { ...may, raw: false }, "", "server-cloud").raw].join();
    const run_ = async (raw?: boolean | "full") => (await permitted({ in_scope: [], ...(raw === undefined ? {} : { may: { raw } }) })).raw;
    const runs = [await run_(), await run_(false), await run_("full")].join();
    const tools = [allowedTools({ allow: '{"raw":true}' } as never).join(), allowedTools({ allow: "{}" } as never).join()].join("|");
    const r = newRun("raw-gate");
    insertCells(db, r.id, [{ host: "a.example.test", feature: "x", cls: "http-smuggling", hint: "[team] From #1: y" }, { host: "a.example.test", feature: "y", cls: "ssrf", hint: "[team] From #1: y" }]);
    const unplanned = reconLeads(db, r, scope, 9).map((c) => c.cls).join();
    return (free === "true,,," && held === "true,full," && runs === "true,false,full" && tools === "rawhttp|" && unplanned === "ssrf") || `${free} | ${held} | ${runs} | ${tools} | ${unplanned}`;
  });

  await check("the authorization scan finds another account's data, and leaves public pages and own pages alone", async () => {
    const r = newRun("authz");
    const file = path.join(tmp, "authz-accounts.json");
    const session = (chrome?: string) => ({ hosts: ["a.test"], headers: chrome ? {} : { Authorization: "Bearer SECRET-A" }, cookies: "", tokens: {}, ...(chrome ? { chrome } : {}) });
    fs.writeFileSync(file, JSON.stringify({ accounts: { A: { portal: "https://a.test", login: "anna@box.test", password: "x" }, B: { portal: "https://a.test", login: "bob@box.test", password: "x" } }, sessions: { A: session(), B: session("ctx-12345") } }));
    const sc = { ...scope, in_scope: ["a.test"], accounts_file: file };
    if (loadAccounts(file).find((a) => a.name === "B")?.session?.chrome !== "ctx-12345") return "a Chrome session was lost";
    const dir = path.join(evidenceRootFor(r.id), "cell-7");
    fs.mkdirSync(dir, { recursive: true });
    const answer: Record<string, (as: string) => [number, string]> = {
      "/api/orders/1001": () => [200, '{"order":1001,"mail":"anna@box.test"}'],
      "/api/bills/1002": (as) => (as === "guest" ? [401, ""] : [200, '{"bill":1002,"total":4711,"lines":[1,2,3]}']),
      "/api/me": (as) => (as === "guest" ? [401, ""] : [200, `{"mail":"${as === "A" ? "anna" : "bob"}@box.test","points":1}`]),
      "/api/products/5": () => [200, '{"product":5,"name":"a cup of something"}'],
      "/api/notes/9": (as) => (as === "A" ? [200, '{"note":9,"text":"private words of ours"}'] : [404, "{}"]),
    };
    Object.keys(answer).forEach((p, i) => {
      const body = answer[p]("A")[1];
      fs.writeFileSync(path.join(dir, `http-0${i + 1}-GET-x.json`), JSON.stringify({ at: `2027-01-01T00:00:0${i}Z`, request: { method: "GET", url: `https://a.test${p}`, account: "A", headers: { Authorization: "Bearer SECRET-A", "X-Test": "1" }, body: null }, response: { status: 200, bytes: body.length, headers: { "content-type": "application/json" }, sha256: "", body } }));
    });
    const sent: string[] = [];
    const send = (async (s: { url: string; method: string; request: { headers: Record<string, string> } }, as: string, accounts: never) => {
      const q = bare(s as never, accounts);
      if (JSON.stringify(q).includes("SECRET")) sent.push("LEAK");
      sent.push(as);
      const [status, body] = answer[new URL(s.url).pathname](as);
      return { ok: true, status, headers: {}, body, text: "" };
    }) as never;
    const first = await authzScan(db, r, sc, "", { send });
    const again = await authzScan(db, r, sc, "", { send });
    const got = first.found.map((f) => f.what.split(":")[0]).sort().join();
    const cells = listCells(db, r.id).map((c) => roleOf(c)?.id).join();
    const hit = searchTraffic(r.id, { path: "bills", text: "4711" });
    return (got === "/api/bills/1002,/api/orders/1001" && first.looked === 5 && again.looked === 0 && cells === "authorization,authorization" && !sent.includes("LEAK") && hit.length === 1 && hit[0].startsWith("7/02")) || `${got} | ${first.looked} ${again.looked} | ${cells} | ${sent.join()} | ${hit}`;
  });

  await check("every tool a worker gets is let through by the guard", () => {
    const guard = fs.readFileSync(path.join(path.dirname(new URL(import.meta.url).pathname), "..", "extensions", "scope-guard.ts"), "utf8");
    const line = (name: string) => new RegExp(`const ${name} = new Set\\(\\[([^\\]]*)`).exec(guard)?.[1] ?? "";
    const missing = [...POWER_TOOLS, "app", "device", "traffic", "team", ...allowedTools({ allow: '{"script":true,"blind_xss":true,"race":true,"callback":true,"raw":true}' } as never)].filter((t) => !line("WORKER_ALLOWED").includes(`"${t}"`));
    return !missing.length || `refused: ${missing.join()}`;
  });

  await check("a test device: the right emulator is copied, a link stays one word, nothing leaves the app's folder", async () => {
    const home = path.join(tmp, "avdhome");
    for (const [name, image] of [["Old", "android-29/google_apis"], ["Store", "android-35/google_apis_playstore"], ["Good", "android-34/google_apis"]]) {
      fs.mkdirSync(path.join(home, ".android", "avd", `${name}.avd`), { recursive: true });
      fs.writeFileSync(path.join(home, ".android", "avd", `${name}.avd`, "config.ini"), `image.sysdir.1=system-images/${image}/arm64-v8a/\n`);
    }
    const link = "https://a.test/?x='; reboot; '$(id)`id`\\";
    const same = execFileSync("sh", ["-c", `printf %s ${quote(link)}`], { encoding: "utf8" }) === link;
    const s = { check: "1", app: { platform: "android", id: "com.example.app" }, serial: "none", kind: "copy", stop: [], note: "" } as never;
    const bad = (await Promise.all(["../other", "/etc/hosts", "files/../../x"].map((r) => appData(s, 1, r).then(() => "READ", () => "no")))).join();
    const other = await startDevice({ platform: "desktop", id: "X" }, { ...scope, run_id: 1 }, "2", tmp).then(() => "STARTED", () => "no");
    const good = pickAvd(listAvds(home))?.name;
    return (good === "Good" && same && bad === "no,no,no" && other === "no") || `${good} ${same} ${bad} ${other}`;
  });

  await check("XSS in the operator's Chrome: a run counts, repeated text does not", () => {
    const u = "https://a.test/p?key=ours";
    const page = (inner: string, title = "Shop") => `<html><head><title>${title}</title></head><body>${inner}</body></html>`;
    const live = (title: string, global: unknown = null) => ({ title, global, origin: "https://a.test" });
    const code = '<script>document.title="pibh48213"</script>';
    const got = [
      ranInPage("pibh48213", u, page(code), live("pibh48213")),
      ranInPage("pibh48213", u, page("x"), live("Shop", "https://a.test")),
      ranInPage("pibh48213", u, page(code), live("Shop")),
      ranInPage("pibh48213", u, page("pibh48213", "pibh48213"), live("pibh48213")),
      ranInPage("pibh48213", "https://a.test/?q=pibh48213", page(code), live("pibh48213")),
      ranInPage("pibh48213", u, page("x"), live("Shop", "https://evil.test")),
    ].join();
    const dir = path.join(tmp, "xss-link");
    fs.mkdirSync(dir, { recursive: true });
    const visit = (n: string, url: string, ran: boolean) => fs.writeFileSync(path.join(dir, `browser-0${n}-x.json`), JSON.stringify({ at: "2027-01-01", visit: { url, account: null, attacker_html: null, script_used_before: false }, marker: "pibh48213", fired: ran ? [{ type: "title", url, in_scope: true }] : [], requests: ["GET"] }));
    visit("1", u, true);
    visit("2", "https://a.test/p", false);
    visit("3", "https://a.test/other", false);
    const claim = (control: string) => checkProof(dir, "xss", { kind: "browser", attack: "browser-01-x.json", control, marker: "pibh48213" } as never, []).ok;
    return (got === "title,global,,,," && claim("browser-02-x.json") && !claim("browser-03-x.json")) || `${got} ${claim("browser-02-x.json")} ${claim("browser-03-x.json")}`;
  });

  await check("a draft of a browser bug gives the link, what ran, all hosts, and only files that exist", async () => {
    const r = newRun("browserdraft");
    const id = insertCells(db, r.id, [{ host: "a.test", feature: "loader", cls: "xss" }])[0];
    const dir = path.join(evidenceRootFor(r.id), `cell-${id}`, "validator");
    fs.mkdirSync(dir, { recursive: true });
    fs.mkdirSync(path.join(runDirFor(r.id), "answers"), { recursive: true });
    const visit = (n: number, url: string, ran: boolean) => {
      fs.writeFileSync(path.join(dir, `http-0${n}-GET-x.json`), JSON.stringify({ at: "", request: { method: "GET", url, account: null, through: "the operator's own Chrome", headers: { "User-Agent": "(that of the operator's Chrome)", "X-Test": "1" }, body: null }, response: { status: ran ? 200 : 404, headers: {}, body: `${"x".repeat(3000)}${ran ? '<script>document.title="pibh48213"</script>' : ""}${"y".repeat(3000)}` } }));
      fs.writeFileSync(path.join(dir, `browser-0${n}-x.json`), JSON.stringify({ at: "", visit: { url, account: null, attacker_html: null, script_used_before: false }, marker: "pibh48213", fired: ran ? [{ type: "title", url, in_scope: true }] : [], screenshot: `browser-0${n}-x.png`, requests: [`GET ${url} -> 200 (1 bytes) http-0${n}-GET-x.json`] }));
      fs.writeFileSync(path.join(dir, `browser-0${n}-x.png`), "png");
    };
    visit(1, "https://a.test/p?key=ours", true);
    visit(2, "https://a.test/p", false);
    visit(3, "https://b.test/p?key=ours", true);
    fs.writeFileSync(path.join(runDirFor(r.id), "answers", `validate-cell-${id}.md`), "VERDICT: PASS\nPROOF: browser\nATTACK: browser-01-x.json\nCONTROL: browser-02-x.json\nMARKER: pibh48213\n");
    const f = { ...listFindings(db, r.id)[0], id: addFinding(db, { run_id: r.id, cell_id: id, host: "a.test", title: "t", severity: "Medium", validator_state: "passed" }) };
    const ask = (async () => ({ answer: { title: "XSS", summary: "S.", steps: ["Open the link without the part: {{CONTROL}}", "Open the link: {{ATTACK}}"], impact: "I.", fix: "F.", cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" } })) as never;
    const d = await draftReport(db, r, listFindings(db, r.id).find((x) => x.id === f.id)!, ask);
    const one = await draftReport(db, r, listFindings(db, r.id).find((x) => x.id === f.id)!, ask, undefined, "b.test").then((x) => fs.readFileSync(x.file, "utf8"), (e: Error) => e.message);
    if (!/did not show this bug on b.test with a control/.test(one)) return `b.test has no control: ${one.slice(0, 200)}`;
    visit(4, "https://b.test/p", false);
    const own = await draftReport(db, r, listFindings(db, r.id).find((x) => x.id === f.id)!, ask, undefined, "b.test");
    const second = fs.readFileSync(own.file, "utf8");
    if (own.dir === d.dir || second.includes("a.test") || !second.includes("Link: `https://b.test/p?key=ours`")) return `second report: ${second.slice(0, 300)}`;
    const text = fs.readFileSync(d.file, "utf8");
    const named = [...text.split("## Proof files")[1].matchAll(/`([^`]+)`/g)].map((m) => m[1]);
    const want = ["Link: `https://a.test/p?key=ours`", "the title of the page became `pibh48213`", "In the browser no script of ours ran", "a.test, b.test", "`https://b.test/p?key=ours`"].filter((w) => !text.includes(w));
    return (!want.length && !/missing|that of the operator|poc\.sh/.test(text) && text.length < 4500 && named.length === 3 && named.every((n) => fs.existsSync(path.join(d.dir, n)))) || `${want} | ${named} | ${text.length} | ${/missing/.test(text)}`;
  });

  await check("no real order, payment, message to a person or end of the shared session", () => {
    const withSession = [{ name: "A", host: "api.example.test", hosts: ["api.example.test"], login: "", password: "", fields: { user_id: "5911286" }, session: { hosts: ["api.example.test"], headers: { Authorization: "Bearer x" }, cookies: "", tokens: {} } }] as never;
    const go = (method: string, p: string, sc: ScopeConfig = scope) => (checkSafety({ method, url: `https://api.example.test${p}`, headers: {}, body: method === "GET" ? null : "{}", account: "A" }, sc, withSession, `real-${method}${p}`).ok ? 1 : 0);
    const no = [go("POST", "/api/orders/"), go("POST", "/api/v2/orders"), go("POST", "/api/payment/pay-with-saved-card"), go("POST", "/x-service/api/subscriptions/subscribe"), go("POST", "/crm/api/v2/fresh-desk/ticket"), go("POST", "/crm/api/v3/tickets/batch"), go("POST", "/api/customer-suggestion"), go("POST", "/api/users/logout"), go("GET", "/api/users/logout"), go("POST", "/api/users/5911286/refresh_token"), go("DELETE", "/api/users/me")].join("");
    const yes = [go("GET", "/api/orders/"), go("POST", "/api/orders/v2/review"), go("POST", "/api/orders/cancel"), go("POST", "/api/coupons/validate"), go("POST", "/api/addresses"), go("PUT", "/api/users/me"), go("POST", "/api/orders/", { ...scope, may: { real: true } }), go("POST", "/api/orders/", { ...scope, test_hosts: ["api.example.test"] })].join("");
    return (no === "00000000000" && yes === "11111111") || `${no} ${yes}`;
  });

  await check("routes of an app file become signed-in spots, without those the scripts showed", async () => {
    const r = newRun("app");
    const dir = path.join(tmp, "target", "programs", "app");
    fs.mkdirSync(path.join(dir, "accounts"), { recursive: true });
    fs.mkdirSync(path.join(dir, "apk", "lib", "arm64-v8a"), { recursive: true });
    fs.writeFileSync(path.join(dir, "accounts", "a.json"), JSON.stringify({ accounts: { A: { portal: "https://api.example.test/", login: "l", password: "p" } } }));
    fs.writeFileSync(path.join(dir, "apk", "lib", "arm64-v8a", "libapp.so"), Buffer.from("\0\x01/api/receivers\0\x02/rider-service/api/v1/wallet/transactions\0/api/favorites/cancel/\0/assets/x.png\0/api/orders/v2\0https://api.example.test\0/api/terms\0", "latin1"));
    execFileSync("zip", ["-q", "-r", "inner.apk", "lib"], { cwd: path.join(dir, "apk") });
    execFileSync("zip", ["-q", "shop.xapk", "inner.apk"], { cwd: path.join(dir, "apk") });
    fs.rmSync(path.join(dir, "apk", "inner.apk"));
    const sc = { ...scope, accounts_file: path.join(dir, "accounts", "a.json") };
    db.prepare("INSERT INTO features (run_id, host, name, endpoint, method, about) VALUES (?, 'api.example.test', 'signed-in orders', '/api/orders/v2', 'GET', 'Routes: /api/orders/v2.')").run(r.id);
    const first = await addSignedInRoutes(db, r, sc, async () => "");
    const second = await addSignedInRoutes(db, r, sc, async () => "");
    const favorites = listFeatures(db, r.id).find((f) => f.name === "signed-in app favorites");
    upsertHost(db, r.id, { host: "api.example.test", status: "live" });
    const lanes = ["signed-in cart", "signed-in app orders", "signed-in app wallet", "signed-in app wallet", "root"].map((feature) => laneOf({ host: "h", feature }));
    if (lanes[0] !== lanes[1] || lanes[2] !== lanes[3] || lanes[0] === lanes[2] || lanes[4] !== "h") return lanes.join();
    const made = [applySignedIn(db, r.id), applySignedIn(db, r.id)].join();
    const first_ = signedInLeft(db, r, sc)[0];
    return (first.sort().join() === "api.example.test favorites,api.example.test receivers,api.example.test wallet" && second.length === 0 && favorites?.endpoint === "/api/favorites/cancel/{id}" && made === "4,0" && first_?.cls === "idor") || JSON.stringify({ first, second, favorites, made, first_ });
  });

  await check("an address ruled out next to one that is needed below it is blocked alone", () => {
    const paths = (t: string) => readRulings(t).bans.map((b) => b.path).join();
    const got = [paths("Use POST /api/orders/v2/review. Never send POST /api/orders: that places an order."), paths("Do not call /api/orders. Go on with /api/cart"), paths("Do not call /a and /a/b")].join(" | ");
    return got === "/api/orders$ | /api/orders | /a,/a/b" || got;
  });

  await check("a worker that ended without an answer is worth another try, and the first pause is short", () => {
    const r = newRun("silent");
    const [mute, said] = insertCells(db, r.id, [{ host: "a.example.test", feature: "x", cls: "idor" }, { host: "a.example.test", feature: "y", cls: "idor" }]);
    finishCell(db, mute, { state: "failed", verdict: null as never });
    finishCell(db, said, { state: "done", verdict: "not_confirmed" });
    const again = retryable(db, r, scope).map((c) => c.id).join();
    resetCounters();
    const minutes = (): number => Math.round((pausedUntil("slow.example.test") - Date.now()) / 60_000);
    const fail = (n: number): void => void Array.from({ length: n }, () => noteHostResult("slow.example.test", false));
    fail(2);
    const short = minutes();
    fail(2);
    const long = minutes();
    noteHostResult("slow.example.test", true);
    fail(2);
    const fresh = minutes();
    resetCounters();
    return (again === String(mute) && short === FIRST_PAUSE_MS / 60_000 && long === HOST_PAUSE_MS / 60_000 && fresh === short) || JSON.stringify({ again, short, long, fresh });
  });

  db.close();
  for (const [k, v] of keep) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  clearJars();
  resetCounters();
  fs.rmSync(tmp, { recursive: true, force: true });
  return out;
}

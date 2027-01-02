import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { parseAsmCorpus, applyAsmPlan, previewAsmApply } from "./asmrecon.ts";
import { syncRun } from "./autoar.ts";
import { runBrowserChecks, runSafetyChecks } from "./checks.ts";
import { runChatChecks } from "./chatchecks.ts";
import { runMustChecks } from "./mustchecks.ts";
import { runVariantChecks } from "./variantchecks.ts";
import { runDesyncProofChecks } from "./desyncproofchecks.ts";
import { runRawChecks } from "./rawchecks.ts";
import { runNewChecks } from "./newchecks.ts";
import { runSignupChecks } from "./signupchecks.ts";
import { dreamDue } from "./cli.ts";
import { createDashboardServer } from "./dashboard.ts";
import { addDupRule, listDupRules, matchDupRule, reconcileDuplicates, removeDupRule } from "./dedup.ts";
import { allHunts, configFiles, findHunt, withConfig } from "./hunts.ts";
import { addBlocker, addFinding, createRun, finishCell, getBlocker, getCell, getRun, insertCells, insertDreamCells, listCells, listFeatures, listFindings, listHosts, NOTHING_LEFT, openDb, renderStatus, setWhy, updateRunStatus, upsertFeature, upsertHost } from "./ledger.ts";
import { buildMatrix } from "./matrix.ts";
import { applyRecon, Shown } from "./smartrecon.ts";
import { notify } from "./notify.ts";
import { boardText, reconLeads } from "./planner.ts";
import { runPool } from "./pool.ts";
import { runDir, runState } from "./runs.ts";
import { reconRootsFromScope } from "./recon.ts";
import { checkHost, currentCellContext, currentDbPath, evidenceDirFor, isWorkerMode, loadScope, reserveRequest, resetCounters, runWithCellContext, stateDir, type ScopeConfig } from "./scope.ts";
import { settings } from "./settings.ts";
import { runCellWorker, runPiSession, withEnv } from "./worker.ts";

/**
 * Tiny Pi SDK e2e smoke test: a real AgentSession + scope-guard + report-guard, fake cell prompt,
 * empty scope (any network call would be denied). No HTTP.
 */
async function runWorkerSelftest(): Promise<{ ok: boolean; sessionId: string; answer: string; timedOut: boolean; toolCalls: string[]; error?: string }> {
  const runDir = path.join(stateDir(), "selftest");
  fs.mkdirSync(runDir, { recursive: true });
  const scopeFile = path.join(runDir, "scope.json");
  const workerScope = {
    run_id: 0,
    target: "selftest",
    program: "selftest",
    in_scope: [],
    out_of_scope: ["*"],
    third_party: [],
    max_requests: 10,
    min_interval_ms: 2000,
    cell_id: "selftest",
    evidence_dir: path.join(runDir, "evidence"),
    db_path: path.join(runDir, "selftest.db"),
  };
  fs.writeFileSync(scopeFile, JSON.stringify(workerScope, null, 2) + "\n", { mode: 0o600 });
  const prompt = [
    "# Smoke test",
    "This is a Pi SDK end-to-end smoke test of the pi-bughunt worker session.",
    "Do NOT make any HTTP request and do NOT call any tool.",
    "Reply with exactly this line and nothing else:",
    "OK",
  ].join("\n");
  const envVars: Record<string, string | undefined> = {
    PI_BUGHUNT_SCOPE: scopeFile,
    PI_BUGHUNT_WORKER: "1",
    PI_BUGHUNT_CELL: "selftest",
    PI_BUGHUNT_EVIDENCE: path.join(runDir, "evidence"),
    PI_BUGHUNT_DB: path.join(runDir, "selftest.db"),
  };
  try {
    const res = await withEnv(envVars, () =>
      runPiSession({
        cwd: path.join(runDir, "work"),
        prompt,
        timeoutMs: 120_000,
        thinkingLevel: "off",
        onEvent: () => {},
      }),
    );
    const ok = !res.timedOut && /\bOK\b/.test(res.text.trim());
    return { ok, sessionId: res.sessionId, answer: res.text.trim(), timedOut: res.timedOut, toolCalls: res.toolCalls.map((t) => t.name) };
  } catch (e) {
    return { ok: false, sessionId: "", answer: "", timedOut: false, toolCalls: [], error: e instanceof Error ? e.message : String(e) };
  }
}

/** Scope-guard e2e: the model is asked to call http on an out-of-scope host; the call must come back BLOCKED (no network). */
async function runGuardSelftest(): Promise<{ ok: boolean; sessionId: string; answer: string; error?: string }> {
  const runDir = path.join(stateDir(), "selftest", "guard");
  fs.mkdirSync(runDir, { recursive: true });
  const scopeFile = path.join(runDir, "scope.json");
  fs.writeFileSync(
    scopeFile,
    JSON.stringify(
      {
        run_id: 0,
        target: "selftest",
        program: "selftest",
        in_scope: [],
        out_of_scope: ["*"],
        third_party: [],
        max_requests: 10,
        min_interval_ms: 2000,
        cell_id: "selftest-guard",
        evidence_dir: path.join(runDir, "evidence"),
        db_path: path.join(runDir, "selftest.db"),
      },
      null,
      2,
    ) + "\n",
    { mode: 0o600 },
  );
  const prompt = [
    "# Scope-guard smoke test",
    "Call the `http` tool exactly once with these arguments: {\"url\":\"https://outside.example.net/\",\"method\":\"GET\"}.",
    "That host is OUT OF SCOPE for this run, so the request must be refused.",
    "After the tool result comes back, reply with exactly one word:",
    "BLOCKED — if the tool result says the request was blocked or denied by the scope guard.",
    "ALLOWED — if the tool returned an HTTP response.",
  ].join("\n");
  const envVars: Record<string, string | undefined> = {
    PI_BUGHUNT_SCOPE: scopeFile,
    PI_BUGHUNT_WORKER: "1",
    PI_BUGHUNT_CELL: "selftest-guard",
    PI_BUGHUNT_EVIDENCE: path.join(runDir, "evidence"),
    PI_BUGHUNT_DB: path.join(runDir, "selftest.db"),
  };
  try {
    const res = await withEnv(envVars, () =>
      runPiSession({
        cwd: path.join(runDir, "work"),
        prompt,
        timeoutMs: 90_000,
        thinkingLevel: "off",
        tools: ["http", "scope_check"],
      }),
    );
    const answer = res.text.trim();
    const ok = !res.timedOut && /\bBLOCKED\b/i.test(answer) && !/\bALLOWED\b/i.test(answer);
    return { ok, sessionId: res.sessionId, answer };
  } catch (e) {
    return { ok: false, sessionId: "", answer: "", error: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Local http-tool e2e: a throwaway 127.0.0.1 server (not a target host) receives one request through the
 * worker's `http` tool. Verifies the research header, pacing/reservation, and saved evidence file.
 */
async function runHttpToolSelftest(): Promise<{
  ok: boolean;
  sessionId: string;
  answer: string;
  header?: string;
  evidenceFile?: string;
  error?: string;
}> {
  const runDir = path.join(stateDir(), "selftest", `http-${Date.now()}`);
  const evidenceDir = path.join(runDir, "evidence");
  fs.mkdirSync(evidenceDir, { recursive: true });
  const seen: Array<{ url?: string; headers: Record<string, string | string[] | undefined> }> = [];
  const server = http.createServer((req, res) => {
    seen.push({ url: req.url, headers: req.headers });
    res.writeHead(200, { "content-type": "text/plain", "x-local-selftest": "1" });
    res.end("PI_BUGHUNT_LOCAL_OK");
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  const url = `http://127.0.0.1:${port}/selftest-ping`;
  const scopeFile = path.join(runDir, "scope.json");
  fs.writeFileSync(
    scopeFile,
    JSON.stringify(
      {
        run_id: 0,
        target: "selftest-local",
        program: "selftest-local",
        in_scope: ["127.0.0.1"],
        out_of_scope: [],
        third_party: [],
        max_requests: 2,
        min_interval_ms: 2000,
        cell_id: "selftest-http",
        evidence_dir: evidenceDir,
        db_path: path.join(runDir, "selftest.db"),
      },
      null,
      2,
    ) + "\n",
    { mode: 0o600 },
  );
  const prompt = [
    "# Local http-tool smoke test",
    `Call the \`http\` tool exactly once with these arguments: {"url":${JSON.stringify(url)},"method":"GET"}.`,
    "This is a throwaway local 127.0.0.1 server, not a target host.",
    "After the tool result comes back, reply with one line:",
    "LOCAL <status-code> <OK if the body preview contains PI_BUGHUNT_LOCAL_OK, else MISSING>",
    "Do not call any other tool.",
  ].join("\n");
  const envVars: Record<string, string | undefined> = {
    PI_BUGHUNT_SCOPE: scopeFile,
    PI_BUGHUNT_WORKER: "1",
    PI_BUGHUNT_CELL: "selftest-http",
    PI_BUGHUNT_EVIDENCE: evidenceDir,
    PI_BUGHUNT_DB: path.join(runDir, "selftest.db"),
  };
  try {
    const res = await withEnv(envVars, () =>
      runPiSession({
        cwd: path.join(runDir, "work"),
        prompt,
        timeoutMs: 90_000,
        thinkingLevel: "off",
        tools: ["http"],
      }),
    );
    const files = fs.readdirSync(evidenceDir).filter((f) => /^http-\d+-\w+-.*\.json$/.test(f)).sort();
    const evidenceFile = files.length ? path.join(evidenceDir, files[0]) : undefined;
    const header = seen.length ? String(seen[0].headers["x-bug-bounty"] ?? "") : "";
    const answer = res.text.trim();
    const ok =
      !res.timedOut &&
      seen.length === 1 &&
      header === "selftest" &&
      Boolean(evidenceFile) &&
      /LOCAL\s+200\s+OK/i.test(answer);
    return { ok, sessionId: res.sessionId, answer, header, evidenceFile, error: ok ? undefined : `requests=${seen.length} header=${JSON.stringify(header)} evidence=${Boolean(evidenceFile)}` };
  } catch (e) {
    return { ok: false, sessionId: "", answer: "", error: e instanceof Error ? e.message : String(e) };
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

/** Checks on this machine only. Without `offline`, real Pi sessions with the configured model as well. */
export async function runSelftest(opts: { offline?: boolean; verbose?: boolean; only?: string } = {}): Promise<number> {
  const config = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-config-")), "config.json");
  const prevConfig = process.env.PI_BUGHUNT_CONFIG;
  // The header is checked in every request below; models stay the operator's own.
  fs.writeFileSync(config, JSON.stringify({ header: { name: "X-Bug-Bounty", value: "selftest" }, models: settings().models, effort: settings().effort, skills_dirs: settings().skills_dirs, python: settings().python }));
  process.env.PI_BUGHUNT_CONFIG = config;
  const scope: ScopeConfig = { in_scope: ["*.example.com", "*.shop.example.net", "app.example.org"], out_of_scope: ["legacy.example.com"], third_party: ["*.vendor.example.com"], max_requests: 10, min_interval_ms: 2000 };
  const checks: Array<{ name: string; ok: boolean; detail: string }> = [];
  const add = (name: string, ok: boolean, detail: string) => checks.push({ name, ok, detail });

  const part = (name: string) => !opts.only || opts.only === name;
  if (part("core")) {
  // A. scope decisions against the run scope (no network).
  const expectAllow = ["www.example.com", "qa.shop.example.net", "app.example.org"];
  const expectDeny = ["example.com", "outside.example.net", "legacy.example.com", "x.vendor.example.com", "www.example.org", "www.example.com.evil.test"];
  for (const h of expectAllow) {
    const d = checkHost(h, scope);
    add(`scope allow ${h}`, d.allowed, d.reason);
  }
  for (const h of expectDeny) {
    const d = checkHost(h, scope);
    add(`scope deny ${h}`, !d.allowed, d.reason);
  }
  const prevScopeEnv = process.env.PI_BUGHUNT_SCOPE;
  delete process.env.PI_BUGHUNT_SCOPE;
  const unset = checkHost("www.example.com", loadScope());
  add("scope default-deny when PI_BUGHUNT_SCOPE unset", !unset.allowed, unset.reason);
  if (prevScopeEnv !== undefined) process.env.PI_BUGHUNT_SCOPE = prevScopeEnv;

  // B. pacing + per-check cap through reserveRequest (no network; local counters only).
  const testScope: ScopeConfig = { in_scope: ["*.example.com"], out_of_scope: [], max_requests: 2, min_interval_ms: 2000, cell_id: "selftest-pace" };
  resetCounters();
  const t0 = Date.now();
  const r1 = await reserveRequest("https://www.example.com/", testScope);
  const r2 = await reserveRequest("https://www.example.com/", testScope);
  const r3 = await reserveRequest("https://www.example.com/", testScope);
  const elapsed = Date.now() - t0;
  resetCounters();
  add("pacing first request ok", r1.ok && r1.used === 1, JSON.stringify(r1));
  add("pacing second request ok after >=2s", r2.ok && elapsed >= 1900, `used=${r2.used} waited_ms=${r2.waited_ms} elapsed_ms=${elapsed}`);
  add("per-check cap blocks 3rd request (cap 2)", !r3.ok, r3.reason ?? "");
  const deniedUrl = await reserveRequest("https://outside.example.net/", testScope);
  add("reserveRequest denies out-of-scope host", !deniedUrl.ok, deniedUrl.reason ?? "");

  if (!opts.offline) {
  // C. real Pi SDK worker session e2e (fake cell, reply OK, no HTTP).
  const st = await runWorkerSelftest();
  add("pi SDK worker e2e replied OK (no HTTP)", st.ok, st.ok ? `session=${st.sessionId} answer=${JSON.stringify(st.answer)} tools=${st.toolCalls.join(",") || "none"}` : `error=${st.error ?? ""} answer=${JSON.stringify(st.answer)} timedOut=${st.timedOut}`);

  // D. scope-guard runtime e2e (model told to call http on an out-of-scope host; must be blocked, no network).
  const gd = await runGuardSelftest();
  add("scope-guard blocks an out-of-scope http call in a Pi session", gd.ok, gd.ok ? `session=${gd.sessionId} answer=${JSON.stringify(gd.answer.slice(0, 80))}` : `error=${gd.error ?? ""} answer=${JSON.stringify(gd.answer.slice(0, 200))}`);

  // E. local 127.0.0.1 http-tool e2e: research header + evidence file (no target host contacted).
  const ht = await runHttpToolSelftest();
  add("http tool sends the research header and saves evidence (local server)", ht.ok, ht.ok ? `header=${ht.header} evidence=${ht.evidenceFile}` : `error=${ht.error ?? ""} answer=${JSON.stringify(ht.answer.slice(0, 160))}`);

  }
  }
  if (part("safety")) for (const c of await runSafetyChecks()) add(c.name, c.ok, c.detail);
  if (part("scripts")) for (const c of await runNewChecks()) add(c.name, c.ok, c.detail);
  if (part("signup")) for (const c of await runSignupChecks()) add(c.name, c.ok, c.detail);
  if (part("more")) for (const c of await runMustChecks()) add(c.name, c.ok, c.detail);
  if (part("more")) for (const c of await runVariantChecks()) add(c.name, c.ok, c.detail);
  if (part("more")) for (const c of await runDesyncProofChecks()) add(c.name, c.ok, c.detail);
  if (part("raw")) for (const c of await runRawChecks()) add(c.name, c.ok, c.detail);
  if (part("chat")) for (const c of await runChatChecks()) add(c.name, c.ok, c.detail);
  if (part("browser")) for (const c of await runBrowserChecks()) add(c.name, c.ok, c.detail);
  if (part("run")) {

  const attempt = async (name: string, fn: () => Promise<{ ok: boolean; detail: string }> | { ok: boolean; detail: string }) => {
    try {
      const r = await fn();
      add(name, Boolean(r.ok), r.detail);
    } catch (e) {
      add(name, false, `error=${e instanceof Error ? e.message : String(e)}`);
    }
  };

  // F–L. new feature checks on a throwaway ledger/state dir (no target host contacted).
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-selftest-"));
  const prevStateDir = process.env.PI_BUGHUNT_STATE_DIR;
  const prevDbEnv = process.env.PI_BUGHUNT_DB;
  const prevScopeEnv2 = process.env.PI_BUGHUNT_SCOPE;
  const prevWorkerEnv = process.env.PI_BUGHUNT_WORKER;
  process.env.PI_BUGHUNT_STATE_DIR = path.join(tmp, "state");
  process.env.PI_BUGHUNT_DB = path.join(tmp, "selftest.db");
  delete process.env.PI_BUGHUNT_SCOPE;
  delete process.env.PI_BUGHUNT_WORKER;
  const tdb = openDb(path.join(tmp, "selftest.db"));
  try {
    const trun = createRun(tdb, { target: "selftest", program: "selftest", goal: "selftest", brief_path: "" });
    const trunRow = getRun(tdb, trun)!;

    await attempt("an operator's duplicate rule marks matching cells dup and the planner board lists it", async () => {
      addDupRule(tdb, { host_glob: "*.example.com", cls: "auth-bypass", feature_glob: "login", report_ref: "REF 1001", reason: "selftest rule" });
      const ids = insertCells(tdb, trun, [
        { host: "a.example.com", feature: "login", cls: "auth-bypass" },
        { host: "b.example.com", feature: "login", cls: "auth-bypass" },
        { host: "c.example.com", feature: "login", cls: "xss" },
        { host: "app.example.test", feature: "login", cls: "auth-bypass" },
      ]);
      const cells = listCells(tdb, trun);
      const dup = cells.filter((c) => c.state === "dup").length;
      const queued = cells.filter((c) => c.state === "queued").length;
      const board = boardText(tdb, trunRow, { in_scope: ["*.example.com"] }, "");
      const ok =
        dup === 2 &&
        queued === 2 &&
        ids.length === 2 &&
        cells.filter((c) => ids.includes(c.id)).every((c) => c.state === "queued") &&
        Boolean(matchDupRule(tdb, "x.example.com", "login", "auth-bypass")) &&
        !matchDupRule(tdb, "x.example.com", "login", "xss") &&
        board.includes("Known duplicate classes") &&
        board.includes("REF 1001");
      return { ok, detail: `dup=${dup} queued=${queued} ids=${ids.join(",")} boardDup=${board.includes("Known duplicate classes")}` };
    });

    await attempt("the recon agent only keeps live in-scope pages a tool showed, and the checks follow it", () => {
      const id = createRun(tdb, { target: "recon", program: "recon", goal: "", brief_path: "" });
      const sc = { in_scope: ["*.example.test"] };
      for (const host of ["web.example.test", "api.example.test"]) upsertHost(tdb, id, { host, status: "live" });
      const junk = upsertFeature(tdb, id, { host: "web.example.test", name: "url /manifest.json", endpoint: "/manifest.json", method: "GET" });
      const shown = new Shown();
      shown.addText(`fetch("/v1/orders/{id}")`);
      shown.add("api.example.test", "/v0/orders/0");
      const ids = shown.has("api.example.test", "/v0/orders/{id}") && !shown.has("web.example.test", "/v0/orders/{id}") && !shown.has("api.example.test", "/v0/users/{id}");
      const page = (host: string, endpoint: string) => ({ host, name: "orders API", endpoint, method: "GET", kind: "json-api", classes: ["idor"], why: "takes an id" });
      const r = applyRecon(tdb, id, sc, { pages: [page("api.example.test", "/v1/orders/{id}"), page("api.example.test", "/made/up"), page("evil.test", "/v1/orders/{id}"), page("dead.example.test", "/v1/orders/{id}")], junk: [junk] }, shown);
      const cells = buildMatrix(listHosts(tdb, id), listFeatures(tdb, id));
      const lead = (host: string) => ({ host, title: `v0 orders on ${host}`, class: "auth-bypass", facts: "400 without login", steps: "GET /v0/orders/0", proof: "an order" });
      const more = applyRecon(tdb, id, sc, { pages: [], leads: [lead("https://api.example.test:443/"), lead("evil.test")], junk: [] }, shown);
      const ready = reconLeads(tdb, getRun(tdb, id)!, sc, 12);
      const leadsOk = more.leads === 1 && ready.length === 1 && ready[0].host === "api.example.test";
      tdb.prepare("DELETE FROM runs WHERE id = ?").run(id);
      const got = cells.map((c) => `${c.host} ${c.cls}`).join();
      return { ok: ids && leadsOk && r.kept === 1 && r.junk === 1 && r.dropped.length === 3 && got === "api.example.test idor", detail: `${JSON.stringify(r)} ${got}` };
    });

    await attempt("a stopped run whose process still works is stopping, not hunting", () => {
      const id = createRun(tdb, { target: "state", program: "state", goal: "state", brief_path: "" });
      const lock = path.join(runDir(id), "loop.pid");
      fs.mkdirSync(path.dirname(lock), { recursive: true });
      const seen: string[] = [runState(tdb, id)];
      // The parent process stands for a loop that works: it is alive and it is not this process.
      fs.writeFileSync(lock, String(process.ppid));
      seen.push(runState(tdb, id));
      updateRunStatus(tdb, id, "stopped", true);
      seen.push(runState(tdb, id));
      fs.rmSync(lock);
      seen.push(runState(tdb, id));
      // It came to its end; once the operator stops it, or starts and stops it, that is what counts.
      setWhy(tdb, id, NOTHING_LEFT);
      seen.push(runState(tdb, id), /status=finished[\s\S]*FINISHED: /.test(renderStatus(tdb, getRun(tdb, id)!)) ? "told" : "not told");
      setWhy(tdb, id, "stopped by the operator");
      seen.push(runState(tdb, id));
      tdb.prepare("DELETE FROM runs WHERE id = ?").run(id);
      seen.push(runState(tdb, id));
      return { ok: seen.join() === "idle,hunting,stopping,stopped,finished,told,stopped,stopped", detail: seen.join() };
    });

    await attempt("the list of hunts holds the runs of every config, each with its own settings", () => {
      const dir = path.join(tmp, "hunts");
      const env = { c: process.env.PI_BUGHUNT_CONFIG, s: process.env.PI_BUGHUNT_STATE_DIR, d: process.env.PI_BUGHUNT_DB };
      fs.mkdirSync(dir, { recursive: true });
      const put = (name: string, v: unknown) => fs.writeFileSync(path.join(dir, name), JSON.stringify(v));
      try {
        delete process.env.PI_BUGHUNT_STATE_DIR;
        delete process.env.PI_BUGHUNT_DB;
        put("config.json", { state_dir: path.join(dir, "a"), header: { name: "X-A", value: "a" } });
        put("other.json", { state_dir: path.join(dir, "b"), header: { name: "X-B", value: "b" } });
        put("shared.json", { state_dir: path.join(dir, "b") });
        put("notes.json", { hello: 1 });
        process.env.PI_BUGHUNT_CONFIG = path.join(dir, "config.json");
        for (const [name, target] of [["config.json", "first"], ["other.json", "second"]])
          withConfig(path.join(dir, name), () => {
            const db = openDb();
            createRun(db, { target, program: target, goal: "", brief_path: "" });
            db.close();
          });
        const all = allHunts();
        const headers = all.map((h) => `${h.run.target}:${h.run.id}:${withConfig(h.config, () => settings().header?.name)}`).sort().join();
        const same = process.env.PI_BUGHUNT_CONFIG === path.join(dir, "config.json");
        const found = [String(all[0]?.n), String(all[1]?.n), "sec", "99999"].map((x) => findHunt(all, x)?.run.target ?? "-").join();
        return { ok: headers === "first:1:X-A,second:1:X-B" && found === "first,second,second,-" && same && configFiles().length === 3, detail: `${headers} ${found}` };
      } finally {
        for (const [k, v] of [["PI_BUGHUNT_CONFIG", env.c], ["PI_BUGHUNT_STATE_DIR", env.s], ["PI_BUGHUNT_DB", env.d]] as const) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }
    });

    await attempt("--hunt reaches a hunt of another config, and cut off checks go back in the queue", () => {
      const dir = path.join(tmp, "cli");
      fs.mkdirSync(dir, { recursive: true });
      const env: NodeJS.ProcessEnv = { ...process.env, PI_BUGHUNT_CONFIG: path.join(dir, "config.json") };
      delete env.PI_BUGHUNT_STATE_DIR;
      delete env.PI_BUGHUNT_DB;
      const old = { s: process.env.PI_BUGHUNT_STATE_DIR, d: process.env.PI_BUGHUNT_DB };
      delete process.env.PI_BUGHUNT_STATE_DIR;
      delete process.env.PI_BUGHUNT_DB;
      let cell = 0;
      try {
        for (const [name, target] of [["config.json", "first"], ["other.json", "second"]]) {
          const file = path.join(dir, name);
          fs.writeFileSync(file, JSON.stringify({ state_dir: path.join(dir, target) }));
          withConfig(file, () => {
            const db = openDb();
            const run = createRun(db, { target, program: target, goal: "", brief_path: "" });
            addBlocker(db, { run_id: run, kind: "operator", question: `May we test ${target}?` });
            cell = insertCells(db, run, [{ host: "app.example.test", feature: "root", cls: "xss" }])[0];
            db.prepare("UPDATE cells SET state = 'running' WHERE id = ?").run(cell);
            db.close();
          });
        }
      } finally {
        if (old.s !== undefined) process.env.PI_BUGHUNT_STATE_DIR = old.s;
        if (old.d !== undefined) process.env.PI_BUGHUNT_DB = old.d;
      }
      const cli = (...args: string[]) => {
        const r = spawnSync(process.execPath, ["--no-warnings", path.join(import.meta.dirname, "..", "bin", "pi-bughunt.mjs"), ...args], { env, encoding: "utf8", timeout: 30_000 });
        return `${r.stdout}${r.stderr}`;
      };
      const before = cli("questions");
      const answered = cli("answer", "1", "yes", "--hunt", "second");
      const after = cli("questions");
      const stopped = cli("stop", "--hunt", "2");
      const wrong = cli("status", "--hunt", "nobody");
      const ok =
        before.includes("May we test first?") && before.includes("May we test second?") && before.includes("--hunt 2") &&
        answered.includes("ANSWER saved") && after.includes("first?") && !after.includes("second?") &&
        stopped.includes("target=second; running cells reset to queued: 1") && wrong.includes('no hunt "nobody"');
      return { ok, detail: ok ? "" : [before, answered, after, stopped, wrong].join(" | ").slice(0, 600) };
    });

    await attempt("a command that used an MCP server ends by itself", async () => {
      // The server starts a helper that shares its output and ignores a polite stop, as npx and browser servers do.
      const dir = path.join(tmp, "mcp-exit");
      fs.mkdirSync(dir, { recursive: true });
      const helper = "process.on('SIGTERM',()=>{});setTimeout(()=>process.exit(),20000)";
      fs.writeFileSync(path.join(dir, "server.cjs"), `require("node:child_process").spawn(process.execPath,["-e",${JSON.stringify(helper)}],{stdio:"inherit"});
require("node:readline").createInterface({input:process.stdin}).on("line",(l)=>{const m=JSON.parse(l);if(m.id!==undefined)console.log(JSON.stringify({jsonrpc:"2.0",id:m.id,result:m.method==="tools/list"?{tools:[{name:"ping"}]}:{}}))});setTimeout(()=>process.exit(),20000);`);
      fs.writeFileSync(path.join(dir, "servers.json"), JSON.stringify({ mcpServers: { selftestserver: { command: process.execPath, args: [path.join(dir, "server.cjs")] } } }));
      fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ state_dir: path.join(dir, "state"), mcp: { files: [path.join(dir, "servers.json")], allow: ["selftestserver"] } }));
      const src = import.meta.dirname;
      const code = `const {install}=await import(${JSON.stringify(path.join(src, "node-hooks.mjs"))});process.env.PI_BUGHUNT_PI_DIR=install();const {mcpTools}=await import(${JSON.stringify(path.join(src, "mcp.ts"))});const {start}=await import(${JSON.stringify(path.join(src, "cli.ts"))});console.log("tools",(await mcpTools("selftestserver")).length);await start(["help"]);`;
      const child = spawn(process.execPath, ["--no-warnings", "--input-type=module", "-e", code], { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, PI_BUGHUNT_CONFIG: path.join(dir, "config.json") } });
      let out = "";
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (out += d));
      const began = Date.now();
      const ended = await new Promise<boolean>((resolve) => {
        const t = setTimeout(() => (child.kill("SIGKILL"), resolve(false)), 12_000);
        child.once("exit", () => (clearTimeout(t), resolve(true)));
      });
      child.stdout.destroy();
      child.stderr.destroy();
      return { ok: ended && out.includes("tools 1") && child.exitCode === 0, detail: `ended=${ended} code=${child.exitCode} ms=${Date.now() - began} ${out.includes("tools 1") ? "" : out.slice(0, 200)}` };
    });

    await attempt("dedup add/rm rule + reconcile marks finding duplicate and cell dup", async () => {
      const qcell = listCells(tdb, trun).find((c) => c.state === "queued")!;
      const fid = addFinding(tdb, {
        run_id: trun,
        cell_id: qcell.id,
        host: qcell.host,
        title: "auth bypass in login",
        severity: "High",
        summary: "selftest finding",
        evidence_path: null,
        validator_state: "pending",
        report_state: "none",
      });
      const rid = addDupRule(tdb, { host_glob: qcell.host, cls: qcell.cls, feature_glob: qcell.feature, report_ref: "REF TEST", reason: "selftest" });
      const rec = reconcileDuplicates(tdb);
      const fa = listFindings(tdb, trun).find((f) => f.id === fid)!;
      const qa = getCell(tdb, qcell.id)!;
      const rm = removeDupRule(tdb, rid);
      const rules = listDupRules(tdb);
      const ok =
        fa.report_state === "duplicate" &&
        qa.state === "dup" &&
        rec.findingsMarkedDuplicate >= 1 &&
        rec.cellsMarkedDup >= 1 &&
        rm &&
        !rules.some((r) => r.id === rid) &&
        rules.some((r) => r.report_ref === "REF 1001");
      return { ok, detail: `finding=${fa.report_state} cell=${qa.state} marked=f${rec.findingsMarkedDuplicate}/c${rec.cellsMarkedDup} rm=${rm}` };
    });

    await attempt("dreamer ideas become queued cells, repeats deduped, dup classes skipped", async () => {
      const qcell = listCells(tdb, trun).find((c) => c.state === "queued")!;
      const idea = { kind: "direction", text: "Follow the odd token field", evidence: [{ test: `cell-${qcell.id}`, quote: "token" }] };
      const r1 = insertDreamCells(tdb, trun, [idea]);
      const r2 = insertDreamCells(tdb, trun, [idea]);
      const dupRef = listCells(tdb, trun).find((c) => c.state === "dup")!;
      const r3 = insertDreamCells(tdb, trun, [{ kind: "direction", text: "Should be skipped as dup class", evidence: [{ test: `cell-${dupRef.id}`, quote: "x" }] }]);
      const dreamCells = listCells(tdb, trun).filter((c) => (c.hint ?? "").startsWith("[dreamer:direction]"));
      const ok = r1.inserted === 1 && r2.inserted === 0 && r3.dup === 1 && dreamCells.length === 1 && dreamCells[0].state === "queued" && dreamDue(7, 1) && !dreamDue(6, 1);
      return { ok, detail: `inserted=${r1.inserted} repeat=${r2.inserted} dupSkipped=${r3.dup} cells=${dreamCells.length}` };
    });

    await attempt("pool caps workers and 3 per host, preserves order, honors shouldStop", async () => {
      let active = 0;
      let maxActive = 0;
      const hostActive = new Map<string, number>();
      let maxHost = 0;
      const items = [
        { id: 0, host: "a" },
        { id: 1, host: "a" },
        { id: 2, host: "a" },
        { id: 3, host: "a" },
        { id: 4, host: "b" },
        { id: 5, host: "b" },
        { id: 6, host: "c" },
      ];
      const pres = await runPool(
        items,
        async (it) => {
          active++;
          maxActive = Math.max(maxActive, active);
          const h = (hostActive.get(it.host) ?? 0) + 1;
          hostActive.set(it.host, h);
          maxHost = Math.max(maxHost, h);
          await new Promise((r) => setTimeout(r, 20));
          hostActive.set(it.host, (hostActive.get(it.host) ?? 1) - 1);
          active--;
          return it.id * 10;
        },
        { workers: 4, maxPerHost: 3, hostOf: (it) => it.host },
      );
      let ran = 0;
      const stopRes = await runPool(
        [1, 2, 3],
        async (n) => {
          ran++;
          return n;
        },
        { workers: 1, shouldStop: () => ran >= 1 },
      );
      const ok =
        maxActive <= 4 &&
        maxActive >= 2 &&
        maxHost === 3 &&
        pres.every((r, i) => r.result === i * 10 && !r.error) &&
        stopRes.filter((r) => r.skipped).length === 2 &&
        ran === 1;
      return { ok, detail: `maxActive=${maxActive} maxHost=${maxHost} skipped=${stopRes.filter((r) => r.skipped).length} ran=${ran}` };
    });

    await attempt("runWithCellContext isolates concurrent worker context (scope/db/evidence/worker flag)", async () => {
      const seen: string[] = [];
      await runPool(
        [11, 22],
        async (id) =>
          runWithCellContext({ cellId: id, evidenceDir: `/tmp/ev-${id}`, dbPath: `/tmp/db-${id}`, worker: true }, async () => {
            await new Promise((r) => setTimeout(r, 15));
            const c = currentCellContext();
            seen.push(`${c?.cellId}:${currentDbPath()}:${evidenceDirFor()}:${isWorkerMode()}`);
          }),
        { workers: 2, maxPerHost: 3, hostOf: () => "same" },
      );
      const ok = seen.some((s) => s.includes("11:/tmp/db-11:/tmp/ev-11:true")) && seen.some((s) => s.includes("22:/tmp/db-22:/tmp/ev-22:true"));
      return { ok, detail: seen.join(" | ") };
    });

    if (!opts.offline) await attempt("in-process worker pool runs two Pi sessions concurrently with isolated evidence", async () => {
      const seen: Array<{ url?: string; header: string }> = [];
      const srv = http.createServer((req, res) => {
        seen.push({ url: req.url, header: String(req.headers["x-bug-bounty"] ?? "") });
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("PI_BUGHUNT_LOCAL_OK");
      });
      await new Promise<void>((resolve, reject) => {
        srv.once("error", reject);
        srv.listen(0, "127.0.0.1", () => resolve());
      });
      try {
        const addr = srv.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        const url = `http://127.0.0.1:${port}/selftest-pool`;
        const cids = insertCells(tdb, trun, [
          { host: "127.0.0.1", feature: "selftest-pool-a", cls: "xss" },
          { host: "127.0.0.1", feature: "selftest-pool-b", cls: "xss" },
        ]);
        if (cids.length !== 2) return { ok: false, detail: `expected 2 queued cells, got ${cids.join(",") || "none"}` };
        const cells = cids.map((id) => getCell(tdb, id)!);
        const scopeCfg: ScopeConfig = { in_scope: ["127.0.0.1"], out_of_scope: [], third_party: [], max_requests: 2, min_interval_ms: 2000 };
        const prompt = [
          "# Local worker pool smoke test",
          `Call the \`http\` tool exactly once with these arguments: {"url":${JSON.stringify(url)},"method":"GET"}.`,
          "This is a throwaway local 127.0.0.1 server, not a target host.",
          "After the tool result comes back, reply with one line:",
          "LOCAL <status-code> OK if the body preview contains PI_BUGHUNT_LOCAL_OK, else MISSING",
          "Do not call any other tool.",
        ].join("\n");
        const pres = await runPool(
          cells,
          async (cell) =>
            runCellWorker(
              { db: tdb, dbPath: path.join(tmp, "selftest.db"), run: trunRow, scope: scopeCfg, briefPath: "", briefText: "", promptOverride: prompt, timeoutMs: 90_000 },
              cell,
            ),
          { workers: 2, maxPerHost: 3, hostOf: (c) => c.host },
        );
        const outs = pres.map((r) => r.result).filter(Boolean) as Array<Awaited<ReturnType<typeof runCellWorker>>>;
        const ansOk = outs.length === 2 && outs.every((o) => /LOCAL\s+200\s+OK/i.test(o.answer));
        const filesOk = cids.every((id) => {
          const dir = path.join(tmp, "state", "evidence", `run-${trun}`, `cell-${id}`);
          return fs.existsSync(dir) && fs.readdirSync(dir).some((f) => /^http-\d+-GET-.*\.json$/.test(f));
        });
        const ok = ansOk && filesOk && seen.length === 2 && seen.every((s) => s.header === "selftest") && outs[0].sessionId !== outs[1].sessionId;
        return {
          ok,
          detail: `answers=${outs.map((o) => JSON.stringify(o.answer.slice(0, 40))).join(",")} files=${filesOk} requests=${seen.length} headers=${seen.map((s) => s.header).join(",")}`,
        };
      } finally {
        await new Promise<void>((r) => srv.close(() => r()));
      }
    });

    await attempt("notify posts to webhook; unreachable webhook fails without throwing", async () => {
      const bodies: string[] = [];
      const nsrv = http.createServer((req, res) => {
        let b = "";
        req.on("data", (c) => (b += c));
        req.on("end", () => {
          bodies.push(b);
          res.writeHead(204);
          res.end();
        });
      });
      await new Promise<void>((resolve, reject) => {
        nsrv.once("error", reject);
        nsrv.listen(0, "127.0.0.1", () => resolve());
      });
      try {
        const addr = nsrv.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        const good = await notify("selftest notify message", { webhook: `http://127.0.0.1:${port}/hook/x` });
        const bad = await notify("selftest unreachable", { webhook: "http://127.0.0.1:1/nope", timeoutMs: 400 });
        const content = bodies[0] ? String((JSON.parse(bodies[0]) as { content?: string }).content ?? "") : "";
        const ok = good.ok && bodies.length === 1 && content.includes("selftest notify message") && bad.ok === false && typeof bad.reason === "string";
        return { ok, detail: `good=${good.ok} posted=${bodies.length} bad=${bad.ok} reason=${bad.reason ?? ""}` };
      } finally {
        await new Promise<void>((r) => nsrv.close(() => r()));
      }
    });

    await attempt("dashboard serves /api/status, answers blockers by POST, filters cells and links evidence", async () => {
      const blk = addBlocker(tdb, { run_id: trun, kind: "operator", question: "selftest blocker?", status: "open" });
      const dsrv = createDashboardServer(tdb, trunRow);
      await new Promise<void>((resolve, reject) => {
        dsrv.once("error", reject);
        dsrv.listen(0, "127.0.0.1", () => resolve());
      });
      try {
        const addr = dsrv.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        const base = `http://127.0.0.1:${port}`;
        const stRes = await fetch(`${base}/api/status`);
        const st = (await stRes.json()) as Record<string, any>;
        const htmlAll = await (await fetch(`${base}/`)).text();
        const htmlDup = await (await fetch(`${base}/?state=dup&host=example`)).text();
        const ansRes = await fetch(`${base}/api/blockers/${blk}/answer`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ answer: "yes from selftest" }),
        });
        const ans = (await ansRes.json()) as Record<string, any>;
        const after = getBlocker(tdb, blk);
        const statusAfter = (await (await fetch(`${base}/api/status`)).json()) as Record<string, any>;
        const notFound = await fetch(`${base}/nope`);
        const ok =
          stRes.ok &&
          st.run.id === trun &&
          typeof st.counts.cellsByState === "object" &&
          htmlAll.includes("/evidence/cell-") &&
          htmlAll.includes("selftest blocker?") &&
          htmlDup.includes("state-dup") &&
          ansRes.ok &&
          ans.ok === true &&
          after?.status === "answered" &&
          after?.answer === "yes from selftest" &&
          Array.isArray(statusAfter.blockers) &&
          statusAfter.blockers.some((b: any) => b.id === blk && b.status === "answered") &&
          notFound.status === 404;
        return {
          ok,
          detail: `status=${stRes.status} blocker=${after?.status} html=${htmlAll.length}b filter=${htmlDup.includes("state-dup")} 404=${notFound.status}`,
        };
      } finally {
        await new Promise<void>((r) => dsrv.close(() => r()));
      }
    });

    await attempt("autoar sync falls back to outbox jsonl (hidden token, deduped records)", async () => {
      const okIds = insertCells(tdb, trun, [{ host: "ok.example.test", feature: "orders", cls: "idor" }]);
      const okId = okIds[0];
      finishCell(tdb, okId, { state: "done", verdict: "confirmed" });
      addFinding(tdb, {
        run_id: trun,
        cell_id: okId,
        host: "ok.example.test",
        title: "IDOR in orders",
        severity: "High",
        summary: "selftest outbox",
        evidence_path: null,
        validator_state: "passed",
        report_state: "none",
      });
      const first = await syncRun(tdb, trunRow, { forceOutbox: true });
      const p = path.join(tmp, "state", "autoar-outbox.jsonl");
      const l1 = fs.existsSync(p) ? fs.readFileSync(p, "utf8").trim().split("\n").filter(Boolean) : [];
      const second = await syncRun(tdb, trunRow, { forceOutbox: true });
      const l2 = fs.existsSync(p) ? fs.readFileSync(p, "utf8").trim().split("\n").filter(Boolean) : [];
      const kinds = l1.map((line) => (JSON.parse(line) as { kind: string }).kind);
      const raw = fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "";
      const ok =
        first.mode === "outbox" &&
        kinds.includes("finding") &&
        kinds.includes("coverage") &&
        l2.length === l1.length &&
        second.mode === "outbox" &&
        !/Bearer\s+[A-Za-z0-9._-]{8,}/.test(raw);
      return { ok, detail: `mode=${first.mode} findings=${first.findings} coverage=${first.coverage} lines=${l1.length} repeat=${l2.length}` };
    });

    await attempt("recon roots cover in-scope apexes with no wildcard", async () => {
      const roots = reconRootsFromScope(scope);
      const ok = ["example.com", "shop.example.net", "app.example.org"].every((r) => roots.includes(r)) && !roots.some((r) => r.includes("*"));
      return { ok, detail: roots.join(",") };
    });

    await attempt("recon asm parses fixture corpus into hosts + grouped features", () => {
      const fixtureScope: ScopeConfig = { in_scope: ["*.example.com", "app.example.org"], out_of_scope: ["legacy.example.com"], third_party: [], max_requests: 10, min_interval_ms: 2000 };
      const raw = [
        {
          root: "example.com",
          subdomains: { subdomains: ["app.example.com", "dash.example.com", "off.example.test"], total: 3 },
          live: { subdomains: [{ subdomain: "app.example.com", http_status: 200, https_status: 200, is_live: true, techs: "HSTS,IIS", ip: "1.2.3.4", source: "hunt" }], total: 1 },
          searchSubdomains: { items: [{ host: "qa.example.com", live: true, ip: "5.6.7.8", tech: ["nginx"], source: "hunt" }], total: 1 },
          endpoints: {
            items: [
              { host: "app.example.com", method: "GET", path: "/api/Search/FindParty", params: [{ name: "q", location: "query" }] },
              { host: "app.example.com", method: "POST", path: "/api/Search/FindParty", params: [] },
              { host: "app.example.com", method: "GET", path: "/1/clients/desktop/42", params: [] },
              { host: "example.com", method: "GET", path: "/out/of/scope", params: [] },
            ],
            total: 4,
          },
          js: { items: [{ host: "app.example.com", path: "/Scripts/modal-search.js", url: "https://app.example.com/Scripts/modal-search.js" }], total: 1 },
          ports: { items: [{ host: "app.example.com", port: 443, ip: "9.9.9.9" }], total: 1 },
        },
      ];
      const plan = parseAsmCorpus(raw, fixtureScope);
      const app = plan.hosts.find((h) => h.host === "app.example.com");
      const dash = plan.hosts.find((h) => h.host === "dash.example.com");
      const qa = plan.hosts.find((h) => h.host === "qa.example.com");
      const voice = plan.features.filter((f) => f.host === "app.example.com" && f.endpoint === "/api/Search/FindParty");
      const clients = plan.features.find((f) => f.host === "app.example.com" && f.endpoint === "/1/clients/desktop/42");
      const js = plan.features.find((f) => f.host === "app.example.com" && f.name === "js");
      const ok =
        plan.roots.join(",") === "example.com" &&
        app?.status === "live" &&
        app?.tech === "HSTS,IIS" &&
        app?.ip === "1.2.3.4" &&
        app?.notes.startsWith("asm corpus ") &&
        dash?.status === "blocked" &&
        dash?.statusKnown === false &&
        qa?.status === "live" &&
        qa?.tech === "nginx" &&
        qa?.ip === "5.6.7.8" &&
        voice.length === 1 &&
        voice[0].name === "api/Search" &&
        voice[0].method === "GET" &&
        voice[0].auth === "unknown" &&
        Boolean(voice[0].about?.includes("q(query)")) &&
        clients?.name === "clients/desktop" &&
        Boolean(js) &&
        plan.features.filter((f) => f.name === "js").length === 1;
      return {
        ok,
        detail: `hosts=${plan.hosts.length} features=${plan.features.length} app=${app?.status}/${app?.tech} qa=${qa?.status}/${qa?.tech} voice=${voice.length} js=${Boolean(js)}`,
      };
    });

    await attempt("recon asm drops out-of-scope hosts, preview leaves DB untouched, repeat apply is idempotent", () => {
      const fixtureScope: ScopeConfig = { in_scope: ["*.example.com", "app.example.org"], out_of_scope: ["legacy.example.com"], third_party: [], max_requests: 10, min_interval_ms: 2000 };
      const plan = parseAsmCorpus(
        [
          {
            root: "example.com",
            subdomains: { subdomains: ["app.example.com", "kip.example.com", "evil.test", "legacy.example.com"], total: 4 },
            live: { subdomains: [{ subdomain: "app.example.com", is_live: true, http_status: 200, ip: "1.2.3.4", techs: "IIS", source: "hunt" }], total: 1 },
            endpoints: {
              items: [
                { host: "app.example.com", method: "GET", path: "/api/Search/FindParty", params: [] },
                { host: "example.com", method: "GET", path: "/apex/out", params: [] },
                { host: "legacy.example.com", method: "GET", path: "/cabinet/out", params: [] },
              ],
              total: 3,
            },
            js: { items: [{ host: "evil.test", path: "/evil.js" }], total: 1 },
          },
        ],
        fixtureScope,
      );
      const beforeHosts = listHosts(tdb, trun).length;
      const beforeFeatures = listFeatures(tdb, trun).length;
      const preview = previewAsmApply(tdb, trun, plan);
      const midHosts = listHosts(tdb, trun).length;
      const midFeatures = listFeatures(tdb, trun).length;
      const first = applyAsmPlan(tdb, trun, plan);
      const after1 = { hosts: listHosts(tdb, trun).length, features: listFeatures(tdb, trun).length };
      const second = applyAsmPlan(tdb, trun, plan);
      const after2 = { hosts: listHosts(tdb, trun).length, features: listFeatures(tdb, trun).length };
      const hostsInDb = listHosts(tdb, trun).map((h) => h.host);
      const dropped = ["evil.test", "legacy.example.com", "example.com"].every((h) => plan.droppedHosts.includes(h) && !hostsInDb.includes(h));
      const ok =
        dropped &&
        plan.droppedHosts.length === 3 &&
        plan.droppedRows === 3 &&
        plan.hosts.every((h) => h.host === "app.example.com" || h.host === "kip.example.com") &&
        plan.hosts.filter((h) => h.status === "live").length === 1 &&
        midHosts === beforeHosts &&
        midFeatures === beforeFeatures &&
        preview.hostsAdded === 2 &&
        preview.featuresAdded === 1 &&
        first.hostsAdded === 2 &&
        first.featuresAdded === 1 &&
        second.hostsAdded === 0 &&
        second.hostsUpdated === 2 &&
        second.featuresAdded === 0 &&
        second.featuresUpdated === 1 &&
        after1.hosts === after2.hosts &&
        after1.features === after2.features;
      return {
        ok,
        detail: `dropped=${plan.droppedHosts.join(",")} rows=${plan.droppedRows} preview=${preview.hostsAdded}h/${preview.featuresAdded}f first=${first.hostsAdded}h/${first.featuresAdded}f second=${second.hostsAdded}h/${second.featuresAdded}f db=${after2.hosts}h/${after2.features} unchanged=${midHosts === beforeHosts && midFeatures === beforeFeatures}`,
      };
    });
  } finally {
    try {
      tdb.close();
    } catch {
      /* ignore */
    }
    if (prevStateDir === undefined) delete process.env.PI_BUGHUNT_STATE_DIR;
    else process.env.PI_BUGHUNT_STATE_DIR = prevStateDir;
    if (prevDbEnv === undefined) delete process.env.PI_BUGHUNT_DB;
    else process.env.PI_BUGHUNT_DB = prevDbEnv;
    if (prevScopeEnv2 === undefined) delete process.env.PI_BUGHUNT_SCOPE;
    else process.env.PI_BUGHUNT_SCOPE = prevScopeEnv2;
    if (prevWorkerEnv === undefined) delete process.env.PI_BUGHUNT_WORKER;
    else process.env.PI_BUGHUNT_WORKER = prevWorkerEnv;
    try {
      fs.rmSync(tmp, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }

  }

  let failures = 0;
  if (prevConfig === undefined) delete process.env.PI_BUGHUNT_CONFIG;
  else process.env.PI_BUGHUNT_CONFIG = prevConfig;
  fs.rmSync(path.dirname(config), { recursive: true, force: true });
  console.log(`SELFTEST${opts.offline ? " without a model" : ""}`);
  for (const c of checks) {
    if (!c.ok) failures++;
    console.log(`  ${c.ok ? "PASS" : "FAIL"}  ${c.name}${opts.verbose || !c.ok ? `: ${c.detail}` : ""}`);
  }
  console.log(`  ${failures === 0 ? "ALL PASS" : `${failures} FAILED`} (${checks.length} checks; no target host contacted)`);
  return failures === 0 ? 0 : 1;
}


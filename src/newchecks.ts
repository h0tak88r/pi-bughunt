import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import powerTools from "../extensions/power-tools.ts";
import { blindPayload, pollBlind, type BlindCall } from "./blind.ts";
import { scopeFromBrief } from "./brief.ts";
import type { Check } from "./checks.ts";
import { addBlind, createRun, finishCell, getCell, getRun, insertCells, listBlind, listFindings, listRetryable, openDb, reopenCell, setAllowance, setNeed, updateBlind } from "./ledger.ts";
import { clampAllowance } from "./planner.ts";
import { answers } from "./preflight.ts";
import { featuresFromUrls, inferTech, probeHosts } from "./recon.ts";
import { featureKind } from "./matrix.ts";
import { effortFor, saveSetting } from "./settings.ts";
import { resetSafety } from "./safety.ts";
import { registerCwdContext, resetCounters, unregisterCwdContext, type ScopeConfig } from "./scope.ts";
import { runScript, scriptsMissing } from "./script.ts";
import { allowedTools, buildWorkerPrompt, cellScope } from "./worker.ts";

/** Scripts, allowances, blind XSS, scope from a brief, first look at a host. No model, only 127.0.0.1. */
export async function runNewChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const add = (name: string, ok: boolean, detail = "") => out.push({ name, ok, detail: detail.slice(0, 600) });
  // Not in the system's temporary folder: the sandbox closes that one, and the test wants to see its own.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-new-"));
  const db = openDb(path.join(tmp, "new.db"));
  const secret = path.join(tmp, "secret.txt");
  fs.writeFileSync(secret, "do not read");
  const seen: string[] = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push(`${req.method} ${req.url} ${body}`);
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ path: req.url, got: body }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const port = (server.address() as { port: number }).port;
  resetCounters();
  resetSafety();
  try {
    // ---- allowance
    const c = clampAllowance({ script: true, blind_xss: true, requests: 900 }, { script: true, blind_xss: false }, "why");
    add("the planner's allowance stays within what the operator permits", c.script === true && c.blind_xss === false && c.requests === 50, JSON.stringify(c));
    const run = getRun(db, createRun(db, { target: "t", program: "p" }))!;
    const [id, id2] = insertCells(db, run.id, [
      { host: "127.0.0.1", feature: "x", cls: "sqli" },
      { host: "127.0.0.1", feature: "y", cls: "xss" },
    ]);
    const scope: ScopeConfig = { in_scope: ["127.0.0.1"], max_requests: 10, min_interval_ms: 2000 };
    const plain = getCell(db, id)!;
    const noTools = allowedTools(plain).length === 0 && cellScope(db, run, scope, plain, id, tmp, "").max_requests === 10;
    setAllowance(db, id, { script: true, requests: 40 });
    const allowed = getCell(db, id)!;
    const s = cellScope(db, run, scope, allowed, id, tmp, path.join(tmp, "new.db"));
    const prompt = buildWorkerPrompt(db, run, scope, allowed, "brief");
    add("a check gets scripts and requests only when the planner allowed them", noTools && allowedTools(allowed).join() === "script" && s.max_requests === 40 && s.allow?.script === true && prompt.includes("- script: yes") && prompt.includes("- blind_xss: no"), `max=${s.max_requests}`);
    finishCell(db, id2, { state: "done", verdict: "blocked" });
    setNeed(db, id2, "allowance: script, to compare 20 answers");
    const once = listRetryable(db, run.id).map((x) => x.id).join() === String(id2);
    reopenCell(db, id2);
    finishCell(db, id2, { state: "done", verdict: "blocked" });
    setNeed(db, id2, "allowance: script again");
    add("a check that asked for an allowance can be tried again once", once && listRetryable(db, run.id).length === 0);

    const cfg = process.env.PI_BUGHUNT_CONFIG;
    process.env.PI_BUGHUNT_CONFIG = path.join(tmp, "effort.json");
    try {
      const plainOnes = [effortFor("planner"), effortFor("validator"), effortFor("script_worker"), effortFor("worker"), effortFor("chat")].join();
      saveSetting("effort.validator", "xhigh");
      const refusedOnes = [["effort.validator", "huge"], ["effort.boss", "high"]].every(([k, v]) => {
        try {
          saveSetting(k, v);
          return false;
        } catch {
          return true;
        }
      });
      add("effort has a default per agent, can be set, and refuses unknown values", plainOnes === "high,medium,medium,low," && effortFor("validator") === "xhigh" && refusedOnes, plainOnes);
    } finally {
      if (cfg === undefined) delete process.env.PI_BUGHUNT_CONFIG;
      else process.env.PI_BUGHUNT_CONFIG = cfg;
    }

    // ---- the script tool
    const tools = new Map<string, any>();
    powerTools({ registerTool: (t: any) => tools.set(t.name, t) } as any);
    const cwd = path.join(tmp, "work");
    const evidenceDir = path.join(tmp, "evidence");
    fs.mkdirSync(cwd, { recursive: true });
    const scopeFile = path.join(tmp, "scope.json");
    const use = async (allow: ScopeConfig["allow"], name: string, params: unknown) => {
      fs.writeFileSync(scopeFile, JSON.stringify({ ...s, allow, max_requests: 3, evidence_dir: evidenceDir }));
      registerCwdContext(cwd, { scopeFile, evidenceDir, cellId: id, dbPath: path.join(tmp, "new.db"), worker: true });
      try {
        const r = await tools.get(name).execute("t", params, undefined, undefined, { cwd });
        return String(r.content[0].text);
      } finally {
        unregisterCwdContext(cwd);
      }
    };
    const refused = await use({}, "script", { code: "print(1)", purpose: "x" });
    const refusedBlind = await use({}, "blind_xss", { action: "payload", place: "x" });
    add("script and blind_xss refuse without an allowance", refused.includes("not allowed") && refusedBlind.includes("not allowed"), refused);
    const missing = await scriptsMissing();
    if (missing) add(`scripts are off on this machine (${missing})`, true);
    else {
      const text = await use({ script: true }, "script", {
        purpose: "test",
        code: `import hunt
r = hunt.http("http://127.0.0.1:${port}/one", json={"a": 1})
print("first", r.status, r.json()["path"], r.used, r.cap)
try:
    hunt.http("https://outside.example.net/")
except hunt.Refused as e:
    print("refused", e)
for i in range(5):
    try:
        hunt.http("http://127.0.0.1:${port}/again")
    except hunt.Refused as e:
        print("stopped", i, e)
        break
`,
      });
      const files = fs.readdirSync(evidenceDir);
      add("a script's requests pass scope, cap and evidence", text.includes("first 200 /one 1 3") && text.includes("refused") && /stopped 2 .*cap/.test(text) && seen.length === 3 && files.includes("script-01.py") && files.includes("script-01.txt") && files.filter((f) => f.startsWith("http-")).length === 3, text);
      // Linux shows the empty folders on the way to the script and to our helpers, and nothing else.
      const way = [fs.realpathSync(cwd), import.meta.dirname].map((p) => path.relative(fs.realpathSync(os.homedir()), p).split(path.sep)[0]).filter((p) => p !== "..");
      const r = await runScript(
        `import os, socket, subprocess, signal
def t(name, f):
    try:
        f(); print("OPEN", name)
    except BaseException as e:
        print("closed", name)
t("internet", lambda: socket.create_connection(("1.1.1.1", 443), 3))
t("this machine", lambda: socket.create_connection(("127.0.0.1", ${port}), 3))
t("program", lambda: subprocess.run(["/bin/ls"], check=True, capture_output=True))
t("fork", lambda: os.fork() or os._exit(0))
t("home", lambda: [n for n in os.listdir(${JSON.stringify(os.homedir())}) if n not in ${JSON.stringify(way)}][0])
t("file", lambda: open(${JSON.stringify(secret)}).read())
t("write outside", lambda: open("../outside.txt", "w").write("x"))
t("hunt's own code", lambda: open(__import__("hunt").__file__, "a").write("x"))
t("parent", lambda: os.kill(${process.pid}, signal.SIGCONT))
print("done")`,
        { cwd },
      );
      // A new process inside the Linux sandbox is harmless: it has the same closed view.
      const open = [...r.output.matchAll(/^OPEN (.+)$/gm)].map((m) => m[1]).filter((x) => process.platform !== "linux" || (x !== "fork" && x !== "program"));
      add("the sandbox has no network, no programs and no files of the operator", open.length === 0 && !fs.existsSync(path.join(cwd, "scripts", "outside.txt")) && r.output.includes("done"), `${r.ended} ${r.output}`);
      const slow = await runScript("while True: pass", { cwd, minutes: 0.03 });
      const loud = await runScript("while True: print('x' * 1000)", { cwd });
      add("a script that never ends or floods is stopped", slow.ended.startsWith("stopped after") && loud.ended.includes("output") && fs.readdirSync(path.join(cwd, "scripts")).length === 0, `${slow.ended}; ${loud.ended}`);
    }

    // ---- blind XSS against a stand-in for AutoAR
    const calls: Array<Record<string, unknown>> = [];
    let ran = false;
    const call: BlindCall = async (args) => {
      calls.push(args);
      const p = { id: "abc", script_url: "https://x.test/p/abc", snippets: ["<script src=https://x.test/p/abc></script>"] };
      if (args.action === "create_payload") return { json: { created: p } };
      if (args.action === "list_payloads") return { json: { payloads: [p] } };
      return { json: { reports: ran ? [{ id: "r1", uri: "https://admin.example.com/tickets", created_at: 1700000000 }] : [] } };
    };
    const at = { runId: run.id, cellId: id, host: "127.0.0.1" };
    const p1 = await blindPayload(db, at, call);
    const p2 = await blindPayload(db, at, call);
    updateBlind(db, p1.id, { places: ["support form, message"] });
    const made = calls.filter((x) => x.action === "create_payload");
    add("one blind payload per check, and it collects nothing but the address", p1.id === p2.id && made.length === 1 && ["cookies", "dom", "storage", "screenshot"].every((k) => made[0][`collect_${k}`] === false));
    addBlind(db, { payload_id: p1.id, run_id: run.id, cell_id: id, host: "127.0.0.1" });
    const none = await pollBlind(db, run, call);
    ran = true;
    const hit = await pollBlind(db, run, call);
    const again = await pollBlind(db, run, call);
    const f = listFindings(db, run.id)[0];
    add("a payload that ran becomes one finding for the operator", none.length === 0 && hit.length === 1 && again.length === 0 && listBlind(db, run.id)[0].hits === 1 && f.title!.includes("admin.example.com") && f.summary!.includes("support form"), f?.summary ?? "");

    // ---- scope from a brief, first look at a host
    const brief = path.join(tmp, "BRIEF.md");
    fs.writeFileSync(
      brief,
      "# Example\nMail security@example.com\n## In scope\n- `*.example.com` main site, see docs.vendor.test\n| api.example.net | API |\n### Mobile\n- app.example.org (SCOPE.md)\n## Out of scope\n- blog.example.com\n## Rules\n- one request at a time\nstatus.example.com is off limits.\n",
    );
    const b = scopeFromBrief(brief);
    add("reads the scope from the headings of a brief", b.in_scope.join() === "*.example.com,api.example.net,app.example.org" && b.out_of_scope?.join() === "blog.example.com,status.example.com", JSON.stringify([b.in_scope, b.out_of_scope]));
    resetCounters();
    const probe = await probeHosts(["127.0.0.1", "outside.example.net"], { in_scope: ["127.0.0.1"] }, { runDir: tmp });
    add("the first look sends nothing outside the scope", probe.hosts.length === 1 && probe.hosts[0].host === "127.0.0.1", JSON.stringify(probe.hosts));
    const urls = featuresFromUrls([`http://127.0.0.1:${port}/stock?item=1&page=2`, "https://outside.example.net/x"], { in_scope: ["127.0.0.1"] }, "test");
    add("keeps the parameters of a listed address, and finds a host on its own port", urls.length === 1 && urls[0].about.includes("item, page") && (await answers("127.0.0.1", [port])), JSON.stringify(urls));
    add("knows a login page, an API and a cluster", inferTech('<input type="password">') === "login" && featureKind({ name: "root", about: "login; GET / = 200" }) === "login" && featureKind({ name: "root", about: "", tech: "json-api" }) === "json-api" && featureKind({ name: "root", about: "", tech: "kubernetes-api" }) === "kube-api");
  } finally {
    db.close();
    server.close();
    resetSafety();
    resetCounters();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return out;
}

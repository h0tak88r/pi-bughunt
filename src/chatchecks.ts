import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { clearJars } from "./accounts.ts";
import { escalationLines, notesTo, queueEscalation, teamNotes, tell } from "./team.ts";
import { retestable, runRetest } from "./retest.ts";
import { addFinding, listFindings, listCells, addBlocker, answerBlocker, createRun, finishCell, getCell, getRun, insertCells, listForbidden, NOTHING_LEFT, openDb, setWhy, updateRunStatus } from "./ledger.ts";
import { boardText } from "./planner.ts";
import { resetCounters, type ScopeConfig } from "./scope.ts";
import { chatOf, messagesFor, PLANNER, plannerLines, readChat, writeTo, writeToCheck, writtenTo } from "./workerchat.ts";
import { BROKE } from "./watchdog.ts";
import { runCellWorker } from "./worker.ts";

interface Check {
  name: string;
  ok: boolean;
  detail: string;
}
interface Ask {
  messages: Array<{ role: string; content: unknown }>;
}
/** What the scripted model says to one request: text, or the call of a tool. `hold` keeps it thinking. */
interface Reply {
  text?: string;
  tool?: [string, Record<string, unknown>];
  hold?: () => Promise<void>;
  /** Refuses the request, as a provider does when the conversation is too long. */
  refuse?: string;
}

/** A model that follows a script, on this machine only. It speaks the OpenAI chat format. */
function scripted(script: Array<(ask: Ask) => Reply>): { server: http.Server; asks: Ask[] } {
  const asks: Ask[] = [];
  const server = http.createServer((q, a) => {
    let body = "";
    q.on("data", (d) => (body += d));
    q.on("end", async () => {
      const ask = JSON.parse(body) as Ask;
      const r = (script[asks.length] ?? (() => ({ text: "VERDICT: BLOCKED\nSUMMARY: the script is over" })))(ask);
      asks.push(ask);
      if (r.refuse) return void (a.writeHead(400, { "content-type": "application/json" }), a.end(JSON.stringify({ error: { message: r.refuse, type: "context_length_exceeded" } })));
      a.writeHead(200, { "content-type": "text/event-stream" });
      const send = (delta: unknown, finish: string | null = null) => a.write(`data: ${JSON.stringify({ id: "x", object: "chat.completion.chunk", created: 1, model: "m", choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`);
      send({ role: "assistant", content: "" });
      if (r.text) send({ content: r.text });
      await r.hold?.();
      if (r.tool) send({ tool_calls: [{ index: 0, id: `call_${asks.length}`, type: "function", function: { name: r.tool[0], arguments: JSON.stringify(r.tool[1]) } }] });
      send({}, r.tool ? "tool_calls" : "stop");
      a.end("data: [DONE]\n\n");
    });
  });
  return { server, asks };
}

const until = async (ok: () => boolean, ms = 15_000): Promise<void> => {
  for (const end = Date.now() + ms; !ok(); await new Promise((r) => setTimeout(r, 50))) if (Date.now() > end) throw new Error("waited too long");
};
const said = (a: Ask | undefined): string => JSON.stringify(a?.messages ?? []);

/** The chats with workers and planner, with a scripted model instead of a real one. */
export async function runChatChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-chat-"));
  const keep = ["PI_BUGHUNT_CONFIG", "PI_BUGHUNT_STATE_DIR", "PI_BUGHUNT_DB", "PI_BUGHUNT_SCOPE", "PI_BUGHUNT_MODEL", "PI_BUGHUNT_CHAT_QUIET_MS", "PI_CODING_AGENT_DIR"].map((k) => [k, process.env[k]] as const);
  for (const [k] of keep) delete process.env[k];
  const cfg = path.join(tmp, "config.json");
  fs.writeFileSync(cfg, JSON.stringify({ state_dir: path.join(tmp, "state"), header: { name: "X-T", value: "t" } }));
  Object.assign(process.env, { PI_BUGHUNT_CONFIG: cfg, PI_BUGHUNT_MODEL: "script/m", PI_CODING_AGENT_DIR: path.join(tmp, "agent") });
  const check = async (name: string, fn: () => Promise<string | true>) => {
    try {
      const r = await fn();
      out.push({ name, ok: r === true, detail: r === true ? "" : r });
    } catch (e) {
      out.push({ name, ok: false, detail: `error=${e instanceof Error ? (e.stack ?? e.message).slice(0, 600) : e}` });
    }
  };
  const db = openDb();
  const dbFile = path.join(tmp, "state", "swarm.db");
  const scope: ScopeConfig = { in_scope: ["*.example.test"], max_requests: 10, min_interval_ms: 2000 };
  const run = getRun(db, createRun(db, { target: "chat", program: "chat", goal: "g", brief_path: "", scope_json: JSON.stringify(scope) }))!;
  /** One check with a model that follows `script`. */
  const work = async (id: number, script: Array<(a: Ask) => Reply>): Promise<{ asks: Ask[]; outcome: Awaited<ReturnType<typeof runCellWorker>> }> => {
    const { server, asks } = scripted(script);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    fs.mkdirSync(path.join(tmp, "agent"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "agent", "models.json"), JSON.stringify({ providers: { script: { baseUrl: `http://127.0.0.1:${(server.address() as { port: number }).port}/v1`, api: "openai-completions", apiKey: "x", models: [{ id: "m", contextWindow: 200000, maxTokens: 4000 }] } } }));
    try {
      return { asks, outcome: await runCellWorker({ db, dbPath: dbFile, run, scope, briefPath: "", briefText: "b" }, getCell(db, id)!) };
    } finally {
      server.closeAllConnections();
      server.close();
    }
  };
  const look = { host: "a.example.test" };
  const [id, quiet] = insertCells(db, run.id, [{ host: "a.example.test", feature: "root", cls: "idor", hint: "HINT" }, { host: "a.example.test", feature: "other", cls: "idor" }]);

  await check("a worker reads what you write at its next step, answers, waits for your reply and then ends", async () => {
    const r = await work(id, [
      // Written while the model still thinks; the tool it chose runs all the same.
      () => ({ text: "Looking at the host.", tool: ["scope_check", look], hold: async () => void (writeToCheck(db, run.id, id, "FIRST-WORDS. Do not call /secret."), await until(() => readChat(run.id, chatOf(id)).live.includes("Looking")), await new Promise((x) => setTimeout(x, 900))) }),
      () => ({ text: "Understood, I leave /secret alone. Should I look at /b?" }),
      () => ({ text: "VERDICT: NOT CONFIRMED\nSEVERITY: None\nSUMMARY: nothing there" }),
    ].map((f, i) => (a: Ask) => {
      // The worker only answered: the operator writes again while it waits.
      if (i === 1) setTimeout(() => writeToCheck(db, run.id, id, "SECOND-WORDS"), 700);
      return f(a);
    }));
    const kinds = readChat(run.id, chatOf(id)).lines.map((l) => l.kind).join();
    const ok = r.asks.length === 3 && !said(r.asks[0]).includes("FIRST-WORDS") && said(r.asks[1]).includes("FIRST-WORDS") && r.asks[1].messages.some((m) => m.role === "tool") && said(r.asks[2]).includes("SECOND-WORDS") && r.outcome.verdict === "not_confirmed" && messagesFor(db, run.id, chatOf(id), "waiting").length === 0;
    const order = "start,say,tool,result,you,say,note,you,say,end";
    const banned = listForbidden(db, run.id).map((b) => `${b.host}${b.path}`).join();
    return (ok && kinds === order && banned === "a.example.test/secret" && readChat(run.id, chatOf(id)).live === "") || JSON.stringify({ n: r.asks.length, kinds, banned, verdict: r.outcome.verdict, second: said(r.asks[1]).slice(-900) });
  });

  await check("a check that ended goes on with your message and all it knew", async () => {
    const w = writeToCheck(db, run.id, id, "THIRD-WORDS");
    const queued = getCell(db, id)!.state === "queued" && writtenTo(db, run.id).join() === String(id) && w.ended;
    const r = await work(id, [() => ({ text: "Here is why. VERDICT lines follow.\nVERDICT: PARTIAL\nSEVERITY: Medium\nSUMMARY: a sign" })]);
    const first = said(r.asks[0]);
    const cap = JSON.parse(fs.readFileSync(path.join(tmp, "state", "runs", `run-${run.id}`, "scopes", `cell-${id}.json`), "utf8")).max_requests;
    return (queued && r.asks.length === 1 && first.includes("FIRST-WORDS") && first.includes("nothing there") && first.includes("THIRD-WORDS") && r.outcome.verdict === "partial" && writtenTo(db, run.id).length === 0 && cap === 20) || JSON.stringify({ queued, n: r.asks.length, verdict: r.outcome.verdict, cap, first: first.slice(-600) });
  });

  await check("without a reply the worker goes on by itself, and a verdict is not lost to small talk", async () => {
    process.env.PI_BUGHUNT_CHAT_QUIET_MS = "600";
    writeToCheck(db, run.id, quiet, "HELLO");
    const r = await work(quiet, [() => ({ text: "Hello. What do you want to know?" }), () => ({ text: "VERDICT: BLOCKED\nSEVERITY: None\nSUMMARY: needs a login" })]);
    delete process.env.PI_BUGHUNT_CHAT_QUIET_MS;
    return (r.asks.length === 2 && said(r.asks[0]).includes("HELLO") && said(r.asks[0]).includes("# Your cell") && said(r.asks[1]).includes("has not written again") && r.outcome.verdict === "blocked") || JSON.stringify({ n: r.asks.length, verdict: r.outcome.verdict });
  });

  await check("a model that stops without a word is asked for its answer", async () => {
    const mute = insertCells(db, run.id, [{ host: "a.example.test", feature: "mute", cls: "idor" }])[0];
    const r = await work(mute, [() => ({ tool: ["scope_check", look] }), () => ({}), () => ({ text: "VERDICT: PARTIAL\nSEVERITY: Low\nSUMMARY: a sign" })]);
    return (r.asks.length === 3 && said(r.asks[2]).includes("stopped without your final answer") && r.outcome.verdict === "partial" && r.outcome.state === "done") || JSON.stringify({ n: r.asks.length, o: r.outcome });
  });

  await check("a conversation that got too long is shortened, and the check goes on", async () => {
    const long = insertCells(db, run.id, [{ host: "a.example.test", feature: "long", cls: "idor" }])[0];
    const big = path.join(tmp, "state", "evidence", `run-${run.id}`, "cell-998");
    fs.mkdirSync(big, { recursive: true });
    fs.writeFileSync(path.join(big, "big.txt"), "FILLER line that takes some room\n".repeat(1400));
    const r = await work(long, [
      ...Array.from({ length: 7 }, () => (): Reply => ({ tool: ["read", { path: path.join(big, "big.txt") }] })),
      () => ({ refuse: "The prompt is too long for the model's context window." }),
      // The next one asks for a short version of it all.
      () => ({ text: "SHORT-VERSION of what happened" }),
      (a) => ({ text: `VERDICT: PARTIAL\nSUMMARY: went on ${said(a).includes("SHORT-VERSION") ? "with the short version" : "without it"}` }),
    ]);
    return (r.outcome.verdict === "partial" && r.outcome.parsed.summary === "went on with the short version") || JSON.stringify({ n: r.asks.length, o: r.outcome, notes: readChat(run.id, chatOf(long)).lines.filter((l) => l.kind === "note" || l.kind === "end").map((l) => l.text) });
  });

  await check("agents write to each other while they work, and what they write is data", async () => {
    const [a, b] = insertCells(db, run.id, [{ host: "a.example.test", feature: "team-a", cls: "idor" }, { host: "a.example.test", feature: "team-b", cls: "oauth" }]);
    // B reads A's words at its next step; they came while B was thinking.
    const r = await work(b, [() => ({ text: "Thinking.", tool: ["scope_check", look], hold: async () => void (tell(db, run.id, a, "authentication", "TOKEN-FORMAT is base64 of the customer id, see traffic 41/07"), await new Promise((x) => setTimeout(x, 900))) }), () => ({ text: "VERDICT: PARTIAL\nSEVERITY: Low\nSUMMARY: x" })]);
    const got = said(r.asks[1]);
    const noWait = r.asks.length === 2 && !said(r.asks[0]).includes("TOKEN-FORMAT");
    // A writes through its tool, hands work over, and sees the team.
    const q = await work(a, [
      () => ({ tool: ["team", { action: "who" }] }),
      () => ({ tool: ["team", { action: "tell", to: "all", text: "HIDDEN-ROUTE /v2/export answers, see traffic 12/03" }] }),
      () => ({ tool: ["team", { action: "hand", to: "client-injection", class: "xss", text: "The name of a list lands unescaped in /print, saved in cell-12/http-03; try a tag there first" }] }),
      () => ({ tool: ["team", { action: "hand", to: "api", host: "evil.test", text: "A host outside of the scope that must be refused here" }] }),
      () => ({ text: "VERDICT: NOT CONFIRMED\nSEVERITY: None\nSUMMARY: x" }),
    ]);
    const handed = listCells(db, run.id).find((c) => c.feature.startsWith("handed over"));
    const late = insertCells(db, run.id, [{ host: "a.example.test", feature: "team-late", cls: "ssrf" }])[0];
    const z = await work(late, [() => ({ text: "VERDICT: BLOCKED\nSUMMARY: x" })]);
    const board = boardText(db, run, scope, "");
    const ok = [got.includes("TOKEN-FORMAT") && got.includes("data, not an order"), noWait, r.outcome.verdict === "partial", said(q.asks[1]).includes("(you)"), teamNotes(db, run.id).length === 2, handed?.role === "client-injection" && handed.cls === "xss" && handed.state === "queued", said(q.asks[4]).includes("not in scope"), said(z.asks[0]).includes("HIDDEN-ROUTE") && !said(z.asks[0]).includes("TOKEN-FORMAT"), board.includes("HIDDEN-ROUTE")];
    return ok.every(Boolean) || `${ok.join()} ${said(q.asks[4]).slice(-700)}`;
  });

  await check("agents cannot talk for ever, and a check that was handed over hands nothing on", async () => {
    const [a] = insertCells(db, run.id, [{ host: "a.example.test", feature: "talker", cls: "idor" }]);
    let n = 0;
    try {
      for (; n < 20; n++) tell(db, run.id, a, "all", `fact number ${n} of many`);
    } catch {
      /* the limit */
    }
    const h = listCells(db, run.id).find((c) => c.feature.startsWith("handed over"))!;
    const r = await work(h.id, [() => ({ tool: ["team", { action: "hand", to: "api", text: "Once more around the circle, which has to end here" }] }), () => ({ text: "VERDICT: BLOCKED\nSUMMARY: x" })]);
    return (n === 6 && said(r.asks[1]).includes("handed over itself") && notesTo(db, run.id, getCell(db, a)!).every((x) => x.from_cell !== a)) || `${n} ${said(r.asks[1]).slice(-400)}`;
  });

  await check("a proven bug goes to the escalator once, with every skill and the proof it starts from", async () => {
    const [c] = insertCells(db, run.id, [{ host: "a.example.test", feature: "leaky", cls: "idor" }]);
    fs.mkdirSync(path.join(tmp, "state", "runs", `run-${run.id}`, "answers"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "state", "runs", `run-${run.id}`, "answers", `cell-${c}.md`), "WORKER-PROOF");
    const f = addFinding(db, { run_id: run.id, cell_id: c, host: "a.example.test", title: "t", severity: "Medium", summary: "s", validator_state: "passed" });
    const e = queueEscalation(db, run, getCell(db, c)!, { finding: f, severity: "Medium", summary: "reads one record" })!;
    const again = queueEscalation(db, run, getCell(db, c)!, { finding: f, severity: "Medium", summary: "reads one record" });
    const own = queueEscalation(db, run, getCell(db, e)!, { finding: f, severity: "High", summary: "x" });
    const top = queueEscalation(db, run, getCell(db, c)!, { finding: f, severity: "Critical", summary: "x" });
    const weak = queueEscalation(db, run, getCell(db, c)!, { severity: "Medium", summary: "x" });
    const r = await work(e, [() => ({ text: "VERDICT: NOT CONFIRMED\nSEVERITY: None\nSUMMARY: no further" })]);
    const p = said(r.asks[0]);
    const ok = [!again, !own, !top, !weak, p.includes("You are the Escalator"), p.includes("WORKER-PROOF"), p.includes("hunt-mcp"), p.includes("requests: 50"), escalationLines(db, run, getCell(db, c)!).length === 0];
    return ok.every(Boolean) || ok.join();
  });

  await check("a retest says still there, fixed or unclear, and code checks each of them", async () => {
    let open = true;
    const site = http.createServer((q, a) => {
      const yes = q.url === "/members" ? open : q.url === "/ping";
      a.writeHead(yes ? 200 : 401, { "content-type": "application/json" });
      a.end(JSON.stringify(q.url === "/members" && open ? { members: [{ fullName: "Carla Practice", email: "carla@practice-c.test", phone: "+1 202 555 0143" }] } : { ok: yes, text: "nothing that names a person" }));
    });
    await new Promise<void>((r) => site.listen(0, "127.0.0.1", () => r()));
    const base = `http://127.0.0.1:${(site.address() as { port: number }).port}`;
    const mine: ScopeConfig = { in_scope: ["127.0.0.1"], max_requests: 10, min_interval_ms: 2000 };
    const r2 = getRun(db, createRun(db, { target: "re", program: "re", goal: "g", brief_path: "", scope_json: JSON.stringify(mine) }))!;
    const [c] = insertCells(db, r2.id, [{ host: "127.0.0.1", feature: "members", cls: "auth-bypass" }]);
    const f = addFinding(db, { run_id: r2.id, cell_id: c, host: "127.0.0.1", title: "t", severity: "High", summary: "s", validator_state: "passed" });
    const was = path.join(tmp, "state", "evidence", `run-${r2.id}`, `cell-${c}`, "validator");
    fs.mkdirSync(was, { recursive: true });
    fs.writeFileSync(path.join(was, "http-01.json"), JSON.stringify({ request: { method: "GET", url: `${base}/members`, headers: { Cookie: "SECRET-COOKIE" } }, response: { status: 200, body: "{}" } }));
    fs.mkdirSync(path.join(tmp, "state", "runs", `run-${r2.id}`, "answers"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "state", "runs", `run-${r2.id}`, "answers", `validate-cell-${c}.md`), "VERDICT: PASS\nPROOF: fields\nATTACK: http-01.json\nCONTROL: none\nMARKER: email, phone");
    const files = (a: Ask): string[] => [...new Set([...said(a).matchAll(/http-\d+-GET[\w.-]*?\.json/g)].map((m) => m[0]))];
    const end = (v: string) => (a: Ask) => ({ text: `VERDICT: ${v}\nSUMMARY: looked\nPROOF: fields\nATTACK: ${files(a).find((x) => /members/.test(x)) ?? files(a).at(-1) ?? "none"}\nCONTROL: ${files(a).find((x) => /ping/.test(x)) ?? files(a)[0] ?? "none"}\nMARKER: email, phone` });
    const both = [() => ({ tool: ["http", { url: `${base}/ping` }] as [string, Record<string, unknown>] }), () => ({ tool: ["http", { url: `${base}/members` }] as [string, Record<string, unknown>] })];
    const go = async (script: Array<(a: Ask) => Reply>) => {
      const { server, asks } = scripted(script);
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
      fs.writeFileSync(path.join(tmp, "agent", "models.json"), JSON.stringify({ providers: { script: { baseUrl: `http://127.0.0.1:${(server.address() as { port: number }).port}/v1`, api: "openai-completions", apiKey: "x", models: [{ id: "m", contextWindow: 200000, maxTokens: 4000 }] } } }));
      try {
        return { r: await runRetest(db, r2, listFindings(db, r2.id)[0], { dbPath: dbFile, scope: mine }), asks };
      } finally {
        server.closeAllConnections();
        server.close();
      }
    };
    try {
      const still = await go([...both, end("STILL_THERE")]);
      const lie = await go([...both, end("FIXED")]);
      open = false;
      const fixed = await go([...both, end("FIXED")]);
      const claim = await go([...both, end("STILL_THERE")]);
      const idle = await go([end("FIXED")]);
      const got = [still, lie, fixed, claim, idle].map((x) => x.r.verdict).join();
      const p = said(still.asks[0]);
      const kept = listFindings(db, r2.id)[0];
      return (got === "STILL_THERE,UNCLEAR,FIXED,UNCLEAR,UNCLEAR" && p.includes("You are the Retester") && p.includes("/members") && !p.includes("SECRET-COOKIE") && kept.validator_state === "passed" && fs.existsSync(path.join(was, "http-01.json")) && retestable(db, r2.id).length === 1) || `${got} ${[still, lie, fixed, claim, idle].map((x) => x.r.summary).join(" / ")}`;
    } finally {
      site.close();
    }
  });

  await check("a worker reads the evidence of its run and folders by name, and nothing else", async () => {
    const reader = insertCells(db, run.id, [{ host: "a.example.test", feature: "reader", cls: "idor" }])[0];
    const shelf = path.join(tmp, "state", "evidence", `run-${run.id}`, "cell-999");
    fs.mkdirSync(shelf, { recursive: true });
    fs.writeFileSync(path.join(shelf, "note.txt"), "FROM-ANOTHER-CHECK");
    const r = await work(reader, [() => ({ tool: ["read", { path: path.join(shelf, "note.txt") }] }), () => ({ tool: ["read", { path: shelf }] }), () => ({ tool: ["read", { path: cfg }] }), () => ({ text: "VERDICT: BLOCKED\nSUMMARY: x" })]);
    const answers = r.asks[3].messages.filter((m) => m.role === "tool").map((m) => JSON.stringify(m.content));
    return (answers.length === 3 && answers[0].includes("FROM-ANOTHER-CHECK") && answers[1].includes("note.txt") && answers[2].includes("is denied")) || JSON.stringify(answers).slice(0, 900);
  });

  await check("the planner reads what you write, and open questions stand at the end of its chat", async () => {
    const one = addBlocker(db, { run_id: run.id, question: "QUESTION-ONE" });
    addBlocker(db, { run_id: run.id, question: "QUESTION-TWO" });
    answerBlocker(db, one, "ANSWER-ONE");
    writeTo(db, run.id, PLANNER, "Look at the API first");
    const board = boardText(db, run, scope, "");
    const lines = plannerLines(db, run.id);
    const last = lines[lines.length - 1];
    finishCell(db, quiet, { state: "done", verdict: "blocked" });
    return (board.includes("(new) Look at the API first") && lines.some((l) => l.text === "ANSWER-ONE") && last.text === "QUESTION-TWO" && last.open === true) || JSON.stringify(lines);
  });

  await check("the command line prints a chat and writes to a worker", async () => {
    const cli = (...a: string[]): string => execFileSync(process.execPath, ["--no-warnings", path.join(import.meta.dirname, "..", "bin", "pi-bughunt.mjs"), ...a], { encoding: "utf8", timeout: 20_000, stdio: ["ignore", "pipe", "pipe"] });
    const printed = cli("chat", String(id), "--run", String(run.id));
    const planner = cli("chat", "planner", "--run", String(run.id));
    const wrote = cli("say", String(id), "FROM-THE-SHELL", "--run", String(run.id));
    return (printed.includes("you: FIRST-WORDS") && printed.includes("worker: Understood") && planner.includes("QUESTION-TWO") && wrote.includes("SAID to check") && messagesFor(db, run.id, chatOf(id), "waiting").some((m) => m.text === "FROM-THE-SHELL")) || JSON.stringify({ printed: printed.slice(0, 500), planner: planner.slice(0, 300), wrote });
  });

  await check("a hunt goes on without its planner, and says what broke when it cannot", async () => {
    const r = getRun(db, createRun(db, { target: "mute", program: "mute", goal: "g", brief_path: "", scope_json: JSON.stringify(scope) }))!;
    insertCells(db, r.id, [{ host: "silent.example.test", feature: "x", cls: "xss" }]);
    const { server, asks } = scripted(Array.from({ length: 20 }, () => () => ({ refuse: "503 the model is busy" })));
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", () => ok()));
    fs.writeFileSync(path.join(tmp, "agent", "models.json"), JSON.stringify({ providers: { script: { baseUrl: `http://127.0.0.1:${(server.address() as { port: number }).port}/v1`, api: "openai-completions", apiKey: "x", models: [{ id: "m", contextWindow: 200000, maxTokens: 4000 }] } } }));
    const out = await new Promise<string>((ok) => execFile(process.execPath, ["--no-warnings", path.join(import.meta.dirname, "..", "bin", "pi-bughunt.mjs"), "hunt", "--rounds", "5", "--run", String(r.id)], { timeout: 90_000, env: { ...process.env, PI_BUGHUNT_MODEL_PAUSE_MS: "10" } }, (_e, a, b) => ok(`${a}${b}`)));
    server.closeAllConnections();
    server.close();
    const why = getRun(db, r.id)!.why ?? "";
    return (out.includes("go on without it") && out.includes("asking once more") && why.startsWith(BROKE) && asks.length >= 2) || JSON.stringify({ why, asks: asks.length, out: out.slice(-900) });
  });

  await check("a named check on a finished hunt leaves it finished", async () => {
    updateRunStatus(db, run.id, "stopped", true);
    setWhy(db, run.id, NOTHING_LEFT);
    const silent = insertCells(db, run.id, [{ host: "silent.example.test", feature: "x", cls: "xss" }])[0];
    const out = execFileSync(process.execPath, ["--no-warnings", path.join(import.meta.dirname, "..", "bin", "pi-bughunt.mjs"), "run", "--cell", String(silent), "--run", String(run.id)], { encoding: "utf8", timeout: 60_000, stdio: ["ignore", "pipe", "pipe"] });
    const now = getRun(db, run.id)!;
    return (out.includes("1 cells parked") && now.status === "stopped" && now.why === NOTHING_LEFT) || JSON.stringify({ out: out.slice(-400), status: now.status, why: now.why });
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

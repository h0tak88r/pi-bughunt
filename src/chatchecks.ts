import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { clearJars } from "./accounts.ts";
import { addBlocker, answerBlocker, createRun, finishCell, getCell, getRun, insertCells, listForbidden, NOTHING_LEFT, openDb, setWhy, updateRunStatus } from "./ledger.ts";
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

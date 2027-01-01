import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI, ExtensionContext, Theme } from "@earendil-works/pi-coding-agent";
import { matchesKey, truncateToWidth, wrapTextWithAnsi, type Component, type TUI } from "@earendil-works/pi-tui";
import { Type } from "typebox";
import { allowanceOf, answerBlocker, getRun, latestRun, listBlockers, listCells, listFindings, openDb, type RunRow } from "../src/ledger.ts";
import { loadAccounts } from "../src/accounts.ts";
import { accountsFromText, cleanPath, looksLikePath, readPolicy, readScope } from "../src/program.ts";
import { allHunts, findHunt, type Hunt } from "../src/hunts.ts";
import { runDir, runState } from "../src/runs.ts";
import { dbPath, stateDir, signinHosts } from "../src/scope.ts";
import { closeAllBrowsers } from "../src/browser.ts";
import { settingsFile } from "../src/settings.ts";

/**
 * The terminal side of pi-bughunt: commands, a live line above the editor, a full-screen board, and
 * one tool with which the chat model starts and reads hunts. It starts the pi-bughunt command for
 * everything that changes something, so the rules are the same here and on the command line.
 */
const LAUNCHER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "pi-bughunt.mjs");
const IN_CHAT = process.env.PI_BUGHUNT_CHAT === "1";
/** These take minutes and run on their own; the rest answers at once. */
const LONG = new Set(["hunt", "run", "recon", "plan", "practice", "dream"]);
const READS = new Set(["status", "dup", "blind", "help", "stop"]);
const ASKS = new Set(["hunt", "run", "recon", "init", "scope", "allow", "answer", "park", "practice", "plan", "dream", "sync"]);

interface View {
  run: RunRow;
  /** A process works on the run; while it is "stopping" that process only finishes its last checks. */
  live: boolean;
  state: ReturnType<typeof runState>;
  cells: ReturnType<typeof listCells>;
  findings: ReturnType<typeof listFindings>;
  questions: ReturnType<typeof listBlockers>;
}

let chosen: number | undefined;
/** The config this terminal was started with; a new run is made there. */
const HOME_CONFIG = path.resolve(settingsFile());

/**
 * Work on another hunt. Its config comes with it: ledger, header, user agent and limits of that program
 * then hold for every tool and every command of this terminal.
 */
function switchTo(config: string, run: number | undefined): void {
  if (path.resolve(settingsFile()) !== config) {
    // An open browser still sends the header of the other program.
    void closeAllBrowsers().catch(() => {});
    process.env.PI_BUGHUNT_CONFIG = config;
  }
  chosen = run;
}

const isOnScreen = (h: Hunt, v = look()): boolean => Boolean(v) && h.config === path.resolve(settingsFile()) && h.run.id === v!.run.id;

function withDb<T>(fn: (db: ReturnType<typeof openDb>) => T): T | undefined {
  if (!fs.existsSync(dbPath())) return undefined;
  const db = openDb(dbPath());
  try {
    return fn(db);
  } finally {
    db.close();
  }
}

function look(): View | undefined {
  return withDb((db) => {
    const run = (chosen ? getRun(db, chosen) : undefined) ?? latestRun(db);
    if (!run) return undefined;
    const state = runState(db, run.id);
    return { run, state, live: state === "hunting" || state === "stopping", cells: listCells(db, run.id), findings: listFindings(db, run.id), questions: listBlockers(db, run.id).filter((b) => b.status === "open") };
  });
}

function command(args: string[], config = process.env.PI_BUGHUNT_CONFIG): Promise<{ ok: boolean; text: string }> {
  return new Promise((resolve) => {
    execFile(process.execPath, ["--no-warnings", LAUNCHER, ...args], { timeout: 120_000, maxBuffer: 8 * 1024 * 1024, env: { ...process.env, ...(config ? { PI_BUGHUNT_CONFIG: config } : {}) } }, (err, stdout, stderr) => resolve({ ok: !err, text: `${stdout}${stderr}`.trim() }));
  });
}

/** Start a long command on its own; it goes on when this terminal closes. */
function background(args: string[], done: (code: number | null, log: string) => void): string {
  const dir = path.join(stateDir(), "logs");
  fs.mkdirSync(dir, { recursive: true });
  const log = path.join(dir, `${args[0]}-${new Date().toISOString().replace(/[:.]/g, "-")}.log`);
  const fd = fs.openSync(log, "w", 0o600);
  const child = spawn(process.execPath, ["--no-warnings", LAUNCHER, ...args], { detached: true, stdio: ["ignore", fd, fd] });
  fs.closeSync(fd);
  child.on("error", () => done(null, log));
  child.on("exit", (code) => done(code, log));
  child.unref();
  return log;
}

const tail = (file: string, n: number): string => {
  try {
    return fs.readFileSync(file, "utf8").trimEnd().split("\n").slice(-n).join("\n");
  } catch {
    return "";
  }
};

const words = (line: string): string[] => [...line.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3]);
const count = (v: View, state: string): number => v.cells.filter((c) => c.state === state).length;
const proven = (v: View) => v.findings.filter((f) => f.report_state !== "duplicate" && (f.validator_state === "passed" || f.validator_state === "downgraded" || f.validator_state === "look"));
const minutes = (from: string | null | undefined): string => (from ? `${Math.max(0, Math.round((Date.now() - Date.parse(from)) / 60_000))} min` : "");
/** Text from the ledger can hold bytes of a target; none of them may steer the terminal. */
const clean = (s: unknown): string => String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ");

function summary(v: View, theme: Theme, n = allHunts().find((h) => isOnScreen(h, v))?.n): string {
  const parts = [`${count(v, "running")} running`, `${count(v, "done")} done`, `${count(v, "queued")} waiting`];
  const found = proven(v).length;
  return [
    theme.fg("accent", theme.bold(`${n ? `${n}. ` : ""}${clean(v.run.target)}`)),
    v.state === "hunting" ? theme.fg("success", "hunting") : v.state === "stopping" ? theme.fg("warning", "stopping, last checks finish") : theme.fg("muted", v.state),
    theme.fg("muted", parts.join(", ")),
    found ? theme.fg("warning", theme.bold(`${found} finding${found > 1 ? "s" : ""}`)) : theme.fg("muted", "no finding"),
    v.questions.length ? theme.fg("warning", `${v.questions.length} question${v.questions.length > 1 ? "s" : ""} for you`) : "",
  ]
    .filter(Boolean)
    .join(theme.fg("dim", "  |  "));
}

/** The open questions as the chat shows them: number, then the whole question, so it can be answered here. */
function questionList(v: View): string {
  return v.questions.map((q, i) => `${i + 1}. #${q.id}${q.cell_id ? ` (cell ${q.cell_id})` : ""}  ${clean(q.question)}`).join("\n\n");
}

function questionsText(v: View): string {
  return `Run #${v.run.id} ${clean(v.run.target)} waits for your answers (${v.questions.length}):\n\n${questionList(v)}\n\nAnswer with /hunt-answer NUMBER your answer, for example /hunt-answer ${v.questions[0].id} no. /hunt-questions shows this list again; /hunt-board has it in the questions tab.`;
}

type Tab = "checks" | "findings" | "questions";
type BoardResult = { do: "answer"; id: number } | { do: "stop" } | { do: "start" } | undefined;
const STATE_COLOR = { hunting: "success", stopping: "warning", idle: "muted", stopped: "muted" } as const;

/** One hunt as a line of the list: state, program, what it did, what it needs from you. */
function huntLine(h: Hunt, t: Theme): string {
  const bits = [`${h.running} running`, `${h.done} done`, `${h.waiting} waiting`].join(", ");
  return [
    t.bold(`${String(h.n).padStart(2)}  ${clean(h.run.target)}`.slice(0, 28).padEnd(28)),
    t.fg(STATE_COLOR[h.state], h.state.padEnd(9)),
    t.fg("muted", bits.padEnd(36)),
    h.findings ? t.fg("warning", `${h.findings} finding${h.findings > 1 ? "s" : ""}`) : "",
    h.questions ? t.fg("warning", `${h.questions} question${h.questions > 1 ? "s" : ""} for you`) : "",
  ].filter(Boolean).join(" ");
}

class Board implements Component {
  private at = 0;
  private open = false;
  private scroll = 0;
  private view = look();
  private timer: ReturnType<typeof setInterval>;

  constructor(
    private tui: TUI,
    private theme: Theme,
    private done: (r: BoardResult) => void,
    private tab: Tab = "checks",
  ) {
    this.timer = setInterval(() => {
      this.view = look();
      this.tui.requestRender();
    }, 2000);
  }

  dispose(): void {
    clearInterval(this.timer);
  }

  invalidate(): void {}

  private rows(): Array<{ id: number; line: string; detail: string[] }> {
    const v = this.view;
    const t = this.theme;
    if (!v) return [];
    if (this.tab === "checks") {
      const rank: Record<string, number> = { running: 0, queued: 2, parked: 4, dup: 5 };
      return [...v.cells]
        .sort((a, b) => (rank[a.state] ?? 1) - (rank[b.state] ?? 1) || b.id - a.id)
        .map((c) => {
          const state = c.verdict ?? c.state;
          const color = c.state === "running" ? "accent" : c.verdict === "confirmed" ? "warning" : c.state === "done" ? "success" : "muted";
          const a = allowanceOf(c);
          const may = [a.script ? "script" : "", a.blind_xss ? "blind XSS" : "", a.requests ? `${a.requests} requests` : ""].filter(Boolean).join(", ");
          const file = path.join(runDir(v.run.id), "answers", `cell-${c.id}.md`);
          return {
            id: c.id,
            line: `${t.fg("dim", `#${c.id}`.padEnd(5))} ${t.fg(color, state.replace("_", " ").padEnd(14))} ${clean(c.cls).padEnd(16)} ${clean(c.host)} ${t.fg("muted", clean(c.feature))}${c.state === "running" ? t.fg("accent", `  ${minutes(c.started_at)}  ${clean(c.doing ?? "starting")}`) : ""}`,
            detail: [clean(c.hint), a.why ? `Why: ${clean(a.why)}` : "", may ? `Allowed: ${may}` : "", c.note ? `Parked: ${clean(c.note)}` : "", c.need ? `Missing: ${clean(c.need)}` : "", c.evidence_path ? `Evidence: ${c.evidence_path}` : "", "", ...tail(file, 400).split("\n").map(clean)],
          };
        });
    }
    if (this.tab === "findings")
      return [...v.findings].reverse().map((f) => ({
        id: f.id,
        line: `${t.fg("dim", `F${f.id}`.padEnd(5))} ${t.fg(f.validator_state === "passed" ? "warning" : "muted", clean(f.report_state === "duplicate" ? "duplicate" : f.validator_state).padEnd(12))} ${clean(f.severity).padEnd(9)} ${clean(f.title)}`,
        detail: [clean(f.summary), f.evidence_path ? `Evidence: ${f.evidence_path}` : "", "", ...tail(path.join(runDir(v.run.id), "answers", `validate-cell-${f.cell_id}.md`), 400).split("\n").map(clean)],
      }));
    return v.questions.map((b) => ({ id: b.id, line: `${t.fg("dim", `#${b.id}`.padEnd(5))} ${clean(b.question)}`, detail: [clean(b.question), "", "Press a to answer. The planner reads the answer in its next round."] }));
  }

  render(width: number): string[] {
    const t = this.theme;
    const height = Math.max(8, this.tui.terminal.rows - 10);
    const cut = (s: string) => truncateToWidth(s, width, "…");
    if (!this.view) return [cut(t.fg("muted", "No run yet. Close with esc and type /hunt-new."))];
    const rows = this.rows();
    this.at = Math.max(0, Math.min(this.at, rows.length - 1));
    const v = this.view;
    const names: Array<[Tab, string]> = [["checks", `Checks ${v.cells.length}`], ["findings", `Findings ${v.findings.length}`], ["questions", `Questions ${v.questions.length}`]];
    const head = [cut(summary(v, t)), cut(names.map(([k, n]) => (k === this.tab ? t.fg("accent", t.bold(`[${n}]`)) : t.fg("muted", ` ${n} `))).join(" ")), t.fg("dim", "─".repeat(width))];
    let body: string[];
    if (this.open && rows[this.at]) {
      const all = [rows[this.at].line, "", ...rows[this.at].detail].flatMap((l) => (l ? wrapTextWithAnsi(l, width) : [""]));
      this.scroll = Math.max(0, Math.min(this.scroll, all.length - height));
      body = all.slice(this.scroll, this.scroll + height).map(cut);
    } else {
      const from = Math.max(0, Math.min(this.at - Math.floor(height / 2), rows.length - height));
      body = rows.slice(from, from + height).map((r, i) => cut(`${from + i === this.at ? t.fg("accent", ">") : " "} ${r.line}`));
      if (!rows.length) body = [v.live ? t.fg("muted", "  nothing here yet") : t.fg("warning", "  Not hunting. Press s to start.")];
    }
    while (body.length < height) body.push("");
    const keys = this.open ? "up/down scroll   esc back" : `tab next list   up/down   enter open${this.tab === "questions" ? "   a answer" : ""}${v.state === "hunting" ? "   s stop the hunt" : v.state === "stopping" ? "" : "   s start the hunt"}   esc close`;
    return [...head, ...body, cut(t.fg("dim", keys))];
  }

  handleInput(data: string): void {
    const step = (n: number) => (this.open ? (this.scroll += n) : (this.at += n));
    if (matchesKey(data, "escape") || matchesKey(data, "ctrl+c") || data === "q") {
      if (!this.open) return this.done(undefined);
      this.open = false;
    } else if (matchesKey(data, "tab") || matchesKey(data, "right")) this.go(1);
    else if (matchesKey(data, "shift+tab") || matchesKey(data, "left")) this.go(-1);
    else if (matchesKey(data, "down") || data === "j") step(1);
    else if (matchesKey(data, "up") || data === "k") step(-1);
    else if (matchesKey(data, "pageDown")) step(15);
    else if (matchesKey(data, "pageUp")) step(-15);
    else if (matchesKey(data, "enter")) {
      this.open = !this.open;
      this.scroll = 0;
    } else if (data === "a" && this.tab === "questions") {
      const row = this.rows()[this.at];
      if (row) return this.done({ do: "answer", id: row.id });
    } else if (data === "s" && this.view && this.view.state !== "stopping") return this.done({ do: this.view.live ? "stop" : "start" });
    this.at = Math.max(0, this.at);
    this.scroll = Math.max(0, this.scroll);
    this.tui.requestRender();
  }

  private go(n: number): void {
    const all: Tab[] = ["checks", "findings", "questions"];
    this.tab = all[(all.indexOf(this.tab) + n + all.length) % all.length];
    this.at = 0;
    this.open = false;
  }
}

export default function bughunt(pi: ExtensionAPI) {
  let timer: ReturnType<typeof setInterval> | undefined;
  let known: Set<string> | undefined;
  const waiting = new Map<string, Hunt>();
  /**
   * The list on the home screen. It follows the hunts until you send a message; after that it has
   * scrolled away, and a change up there would make the terminal draw the whole chat again.
   */
  let home: Hunt[] = [];
  let atHome = true;
  let shown = "";
  const isShown = (h: Hunt): boolean => `${h.config}#${h.run.id}` === shown;

  /** Put another hunt on screen. Not while the model works: its next request would go under other rules. */
  const open = (ctx: ExtensionContext, config: string, run: number | undefined): boolean => {
    if (config !== path.resolve(settingsFile()) || run !== chosen) {
      if (!ctx.isIdle()) {
        say(ctx, "The model is still working on the hunt on screen. Press esc to stop it, then change.", "warning");
        return false;
      }
      switchTo(config, run);
      known = undefined;
      useScope();
    }
    refresh(ctx, true);
    return true;
  };

  const say = (ctx: ExtensionContext, text: string, type: "info" | "warning" | "error" = "info") => (ctx.hasUI ? ctx.ui.notify(text, type) : console.log(text));

  /** The chat's own tools work under the scope of the run on screen. */
  const useScope = () => {
    if (!IN_CHAT) return;
    const v = look();
    delete process.env.PI_BUGHUNT_SCOPE;
    if (!v) return;
    try {
      const scope = JSON.parse(v.run.scope_json || "{}");
      const id = `chat-${Date.now()}`;
      const evidence = path.join(stateDir(), "evidence", `run-${v.run.id}`, id);
      const file = path.join(runDir(v.run.id), "scopes", "chat.json");
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, JSON.stringify({ ...scope, run_id: v.run.id, target: v.run.target, program: v.run.program, cell_id: id, evidence_dir: evidence, max_requests: 50, allow: { script: scope.may?.script !== false, blind_xss: scope.may?.blind_xss === true } }), { mode: 0o600 });
      process.env.PI_BUGHUNT_SCOPE = file;
      process.env.PI_BUGHUNT_CELL = id;
      process.env.PI_BUGHUNT_EVIDENCE = evidence;
    } catch {
      /* no scope: every request is refused */
    }
  };

  const refresh = (ctx: ExtensionContext, force = false) => {
    let v: View | undefined;
    try {
      v = look();
    } catch {
      return;
    }
    // The other hunts: one line each while they work or wait for you, and a word when that is new.
    const all = allHunts();
    const mineInList = all.find((h) => isOnScreen(h, v));
    const number = mineInList?.n;
    if (atHome || force) {
      home = all;
      shown = mineInList ? `${mineInList.config}#${mineInList.run.id}` : "";
    }
    const others = all.filter((h) => !isOnScreen(h, v) && (h.state === "hunting" || h.state === "stopping" || (IN_CHAT && h.questions > 0)));
    for (const h of others) {
      const key = `${h.config}#${h.run.id}`;
      const before = waiting.get(key);
      waiting.set(key, h);
      if (before && h.questions > before.questions) ctx.ui.notify(`${clean(h.run.target)}: the planner has ${h.questions - before.questions} new question${h.questions - before.questions > 1 ? "s" : ""} for you. Open it with /hunt-board ${h.n}`, "info");
      if (before && h.findings > before.findings) ctx.ui.notify(`${clean(h.run.target)}: new finding. Open it with /hunt-board ${h.n}`, "warning");
    }
    if (!v && !others.length) return ctx.ui.setWidget("pi-bughunt", undefined);
    const now = !v ? new Set<string>() : new Set([...proven(v).map((f) => `F${v!.run.id}/${f.id}`), ...v.questions.map((q) => `Q${v!.run.id}/${q.id}`)]);
    if (known && v) {
      for (const f of proven(v)) if (!known.has(`F${v.run.id}/${f.id}`)) ctx.ui.notify(`Finding F${f.id} (${clean(f.severity)}): ${clean(f.title)}. Open it with /hunt-board`, "warning");
      for (const q of v.questions) if (!known.has(`Q${v.run.id}/${q.id}`)) ctx.ui.notify(`The planner asks (#${q.id}): ${clean(q.question)}  —  answer: /hunt-answer ${q.id} yes|no|<your answer>`, "info");
    }
    known = new Set([...(known ?? []), ...now]);
    if (!v?.live && !IN_CHAT && !others.length) return ctx.ui.setWidget("pi-bughunt", undefined);
    const theme = ctx.ui.theme;
    const mine = v && (v.live || IN_CHAT) ? v : undefined;
    const running = mine?.live ? mine.cells.filter((c) => c.state === "running") : [];
    ctx.ui.setWidget("pi-bughunt", (_tui, t) => ({
      render: (w: number) => [
        ...(mine ? [truncateToWidth(summary(mine, theme, number), w, "…")] : []),
        ...running.slice(0, 6).map((c) => truncateToWidth(`  ${t.fg("dim", `#${c.id}`)} ${clean(c.cls)} ${t.fg("muted", clean(c.host))} ${t.fg("accent", clean(c.doing ?? "starting"))}`, w, "…")),
        // In the chat the home screen lists them.
        ...(IN_CHAT ? [] : others.slice(0, 5)).map((h) => truncateToWidth(huntLine(h, t), w, "…")),
      ],
      invalidate() {},
    }));
  };

  pi.on("session_start", async (_event, ctx) => {
    useScope();
    if (ctx.mode !== "tui") return;
    if (IN_CHAT) {
      ctx.ui.setTitle("pi-bughunt");
      ctx.ui.setHeader((_tui, t) => ({
        render: (w: number) => [
          "",
          ` ${t.fg("accent", t.bold("pi-bughunt"))}  ${t.fg("muted", "a bug bounty hunting team")}`,
          "",
          ...(home.length ? home.map((h) => ` ${isShown(h) ? t.fg("accent", ">") : " "} ${huntLine(h, t)}`) : [` ${t.fg("muted", "No hunt yet. Make one with /hunt-new.")}`]),
          "",
          ` ${t.fg("dim", "/hunt-board 2 open hunt 2   /hunt-rm 2 remove it   /hunt-new make one")}`,
          ` ${t.fg("dim", "for the hunt on screen (>):  /hunt start   /hunt-stop   /hunt-questions   /hunt-answer 8 yes")}`,
          "",
        ].map((l) => truncateToWidth(l, w, "…")),
        invalidate() {},
      }));
    }
    refresh(ctx);
    if (IN_CHAT) {
      // Every open question is put in the chat when it starts, so it can be answered right there.
      const v = look();
      if (v && v.questions.length) {
        try {
          pi.sendMessage({ customType: "pi-bughunt", content: questionsText(v), display: true }, { triggerTurn: false });
        } catch {
          /* the chat is closing */
        }
      }
    }
    clearInterval(timer);
    timer = setInterval(() => refresh(ctx), 2000);
    timer.unref?.();
  });
  pi.on("session_shutdown", async () => clearInterval(timer));
  // Each of your messages is a check of its own, with its own request cap and evidence folder.
  pi.on("before_agent_start", async (event) => {
    atHome = false;
    if (event.messageType === "user") useScope();
  });

  const startLong = (ctx: ExtensionContext, args: string[]): string => {
    const log = background(args, (code, file) => {
      const last = tail(file, 14);
      try {
        pi.sendMessage({ customType: "pi-bughunt", content: `pi-bughunt ${args[0]} ${code === 0 ? "finished" : `ended with an error (${code ?? "not started"})`}.\n\n${last}\n\nWhole output: ${file}`, display: true }, { triggerTurn: false });
        refresh(ctx);
      } catch {
        /* the session is gone; the log stays */
      }
    });
    return log;
  };

  const which = (args: string[]): string[] => (args.includes("--run") || ["init", "practice", "help"].includes(args[0]) ? args : [...args, ...(look() ? ["--run", String(look()!.run.id)] : [])]);

  const startHunt = async (ctx: ExtensionContext, line: string): Promise<void> => {
    const v = look();
    if (!v) return say(ctx, "There is no run yet. Make one with /hunt-new.", "warning");
    if (v.state === "stopping") return say(ctx, `Run #${v.run.id} is stopping: its last checks finish first. Start it again when the line above says "stopped".`);
    if (v.live) return say(ctx, `Run #${v.run.id} is already hunting. Watch it with /hunt-board.`);
    const args = words(line).filter((a) => a !== "start");
    const scope = JSON.parse(v.run.scope_json || "{}");
    if (!(await ctx.ui.confirm(`Hunt on ${v.run.target}?`, `In scope: ${(scope.in_scope ?? []).join(", ")}\nOut of scope: ${(scope.out_of_scope ?? []).join(", ") || "nothing named"}${scope.may?.signup && signinHosts(scope).length ? `\nFor sign-up and sign-in only: ${signinHosts(scope).join(", ")}` : ""}\nWorkers send real requests to these hosts until the planner is done or you type /hunt-stop.`))) return;
    startLong(ctx, which(["hunt", ...args]));
    say(ctx, "Hunting. It goes on when you close this terminal.");
  };
  pi.registerCommand("hunt", {
    description: "Start hunting on the current run, e.g. /hunt --workers 4 --rounds 10",
    handler: async (line, ctx) => startHunt(ctx, line),
  });

  pi.registerCommand("hunt-new", {
    description: "Make a run for a program: name, scope or CSV, policy, test accounts",
    handler: async (_line, ctx) => {
      /** Ask until the answer can be used; esc leaves. */
      const ask = async <T>(title: string, read: (text: string) => T): Promise<T | undefined> => {
        let text: string | undefined = "";
        for (;;) {
          text = await ctx.ui.editor(title, text);
          if (text === undefined) return undefined;
          try {
            return read(text.trim());
          } catch (e) {
            say(ctx, e instanceof Error ? e.message : String(e), "error");
          }
        }
      };
      // A new run never takes over the header and limits that another program's config holds.
      if (path.resolve(settingsFile()) !== HOME_CONFIG && !open(ctx, HOME_CONFIG, undefined)) return;
      const target = (await ctx.ui.input("1/4  Program name"))?.trim();
      if (!target) return;
      const scope = await ask("2/4  Scope: path of the scope CSV, or hosts (*.example.com api.example.net !blog.example.com)", (t) => ({ raw: t, ...readScope(t) }));
      if (!scope) return;
      const policy = await ask("3/4  Program policy: paste the text, or the path of a file (empty: none)", readPolicy);
      if (policy === undefined) return;
      const exact = scope.scope.in_scope.find((h) => !h.includes("*"));
      const accounts = await ask("4/4  Test accounts, optional: one \"login password\" per line, or the path of a file (empty: none)", (t) => {
        if (!t) return "";
        if (looksLikePath(t)) {
          const file = cleanPath(t);
          if (!loadAccounts(file).length) throw new Error(`no accounts could be read from ${file}`);
          return file;
        }
        const json = accountsFromText(t, exact ? `https://${exact}` : "");
        const file = path.join(stateDir(), "accounts", `${target.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${Date.now()}.json`);
        fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
        fs.writeFileSync(file, json, { mode: 0o600 });
        return file;
      });
      if (accounts === undefined) return;
      const r = await command(["init", `--target=${target}`, `--scope=${scope.raw}`, ...(policy ? [`--policy=${policy}`] : []), ...(accounts ? [`--accounts=${accounts}`] : [])]);
      if (!r.ok) return say(ctx, r.text, "error");
      chosen = Number(/run #(\d+)/.exec(r.text)?.[1]) || undefined;
      useScope();
      refresh(ctx);
      say(ctx, r.text);
      if (await ctx.ui.confirm("Is this scope right? Look for hosts now?", `In scope: ${scope.scope.in_scope.join(", ")}\nOut of scope: ${(scope.scope.out_of_scope ?? []).join(", ") || "nothing named"}${scope.warnings.map((w) => `\nNote: ${w}`).join("")}\n\nThis reads recon data and sends one request to each host in scope.`)) startLong(ctx, which(["recon"]));
    },
  });

  const board = async (ctx: ExtensionContext): Promise<void> => {
    let tab: Tab = "checks";
    for (;;) {
      const r = await ctx.ui.custom<BoardResult>((tui, theme, _keys, done) => new Board(tui, theme, done, tab));
      if (!r) return;
      if (r.do === "start" || r.do === "stop") {
        if (r.do === "start") await startHunt(ctx, "");
        else if (await ctx.ui.confirm(`Stop the hunt on ${clean(look()?.run.target)}?`, "Checks that already run are finished first.")) say(ctx, (await command(which(["stop"]))).text);
        continue;
      }
      tab = "questions";
      const q = look()?.questions.find((b) => b.id === r.id);
      const text = q && (await ctx.ui.input(clean(q.question), "your answer"));
      if (text?.trim()) withDb((db) => answerBlocker(db, r.id, text.trim()));
    }
  };
  /** The hunt the operator names by number or name; without one, the numbered list to choose from. */
  const pick = async (ctx: ExtensionContext, line: string, title: string): Promise<Hunt | undefined> => {
    const all = allHunts();
    if (!all.length) {
      say(ctx, "There is no run yet. Make one with /hunt-new.", "warning");
      return undefined;
    }
    const rows = all.map((h) => `${h.n}. ${clean(h.run.target)}   ${h.state}, ${h.running} running, ${h.done} done, ${h.waiting} waiting${h.findings ? `, ${h.findings} finding${h.findings > 1 ? "s" : ""}` : ""}${h.questions ? `, ${h.questions} question${h.questions > 1 ? "s" : ""} for you` : ""}${isOnScreen(h) ? "   (on screen)" : ""}`);
    if (line.trim()) {
      const hit = findHunt(all, line);
      if (!hit) say(ctx, `There is no hunt "${clean(line.trim())}". There are:\n${rows.join("\n")}`, "warning");
      return hit;
    }
    const picked = await ctx.ui.select(title, rows);
    return picked === undefined ? undefined : all[rows.indexOf(picked)];
  };
  pi.registerCommand("hunt-board", {
    description: "Open a hunt and watch it, e.g. /hunt-board 2. Without a number: the list of your hunts",
    handler: async (line, ctx) => {
      if (ctx.mode !== "tui") return say(ctx, (await command(which(["status"]))).text);
      const hunt = await pick(ctx, line, "Open which hunt?");
      if (hunt && open(ctx, hunt.config, hunt.run.id)) await board(ctx);
    },
  });

  /** Save one answer in the ledger; the planner reads it in its next round. */
  const answerOne = async (ctx: ExtensionContext, id: number, title: string, text = ""): Promise<void> => {
    const answer = text.trim() || (await ctx.ui.input(title || `Answer for question #${id}`, "your answer"))?.trim();
    if (!answer) return;
    let ok = false;
    try {
      ok = Boolean(withDb((db) => answerBlocker(db, id, answer)));
    } catch {
      ok = false;
    }
    say(ctx, ok ? `ANSWER saved for question #${id}; the planner reads it in its next round.` : `question #${id} not found`, ok ? "info" : "error");
    refresh(ctx);
  };

  pi.registerCommand("hunt-questions", {
    description: "List the questions the planner waits for, with their numbers",
    handler: async (_line, ctx) => {
      const v = look();
      if (!v) return say(ctx, "There is no run yet. Make one with /hunt-new.", "warning");
      if (!v.questions.length) return say(ctx, `Run #${v.run.id}: no open questions for you.`);
      pi.sendMessage({ customType: "pi-bughunt", content: questionsText(v), display: true }, { triggerTurn: false });
    },
  });

  pi.registerCommand("hunt-answer", {
    description: "Answer a question the planner waits for, e.g. /hunt-answer 8 yes",
    handler: async (line, ctx) => {
      const v = look();
      if (!v) return say(ctx, "There is no run yet. Make one with /hunt-new.", "warning");
      const m = /^\s*#?(\d+)\s*([\s\S]*)$/.exec(line.trim());
      if (!m) {
        if (!v.questions.length) return say(ctx, `Run #${v.run.id}: no open questions for you.`);
        pi.sendMessage({ customType: "pi-bughunt", content: questionsText(v), display: true }, { triggerTurn: false });
        return;
      }
      const q = v.questions.find((b) => b.id === Number(m[1]));
      if (!q) return say(ctx, `Question #${m[1]} is not open. /hunt-questions lists the open ones.`, "warning");
      await answerOne(ctx, q.id, clean(q.question), m[2]);
    },
  });

  pi.registerCommand("hunt-stop", {
    description: "Stop the hunt after the checks that run now",
    handler: async (_line, ctx) => {
      say(ctx, (await command(which(["stop"]))).text);
      refresh(ctx);
    },
  });

  pi.registerCommand("hunt-run", {
    description: "Switch to another hunt: pick it from the list, or name it, e.g. /hunt-run example",
    handler: async (line, ctx) => {
      const hunt = await pick(ctx, line, "Switch to which hunt?");
      if (hunt && open(ctx, hunt.config, hunt.run.id)) say(ctx, `Now on ${hunt.n}. ${clean(hunt.run.target)}.`);
    },
  });

  pi.registerCommand("hunt-rm", {
    description: "Remove a hunt for good, e.g. /hunt-rm 2. It asks first",
    handler: async (line, ctx) => {
      const hunt = await pick(ctx, line, "Remove which hunt?");
      if (!hunt) return;
      const name = `${hunt.n}. ${clean(hunt.run.target)}`;
      if (hunt.state === "hunting" || hunt.state === "stopping") return say(ctx, `${name} is ${hunt.state}. Stop it first (/hunt-board ${hunt.n}, then s) and wait until it says "stopped".`, "warning");
      // "No" comes first: one enter too many must not delete anything.
      const yes = "Yes, delete it";
      const facts = `Run #${hunt.run.id} of ${clean(hunt.run.created_at).slice(0, 10)}: ${hunt.done} checks done, ${hunt.waiting} waiting, ${hunt.findings} finding${hunt.findings === 1 ? "" : "s"}. Its results, answers and evidence files are deleted. This cannot be undone.`;
      if ((await ctx.ui.select(`Remove ${name} for good?\n${facts}`, ["No, keep it", yes])) !== yes) return;
      const wasOn = isOnScreen(hunt);
      if (wasOn && !ctx.isIdle()) return say(ctx, "The model is still working on this hunt. Press esc to stop it first.", "warning");
      const r = await command(["rm", "--run", String(hunt.run.id), "--force"], hunt.config);
      if (r.ok && wasOn) {
        switchTo(HOME_CONFIG, undefined);
        known = undefined;
        useScope();
      }
      refresh(ctx, true);
      say(ctx, r.text, r.ok ? "info" : "error");
    },
  });

  pi.registerTool({
    name: "bughunt",
    label: "Bug hunt",
    description:
      'Run a pi-bughunt command: a team of planner, workers and validator that tests a bug bounty program within its scope. args is the command line as a list, for example ["status"], ["plan","--dry-run"], ["recon"], ["hunt","--workers","4"], ["run","--cell","12","--script"], ["answer","3","yes"], ["stop"], ["help"]. hunt, run, recon, plan, dream and practice run in the background and report when they end. The operator confirms everything that contacts a target or changes the scope.',
    promptSnippet: "Start, stop and read bug bounty hunts (pi-bughunt commands)",
    promptGuidelines: [
      "Use bughunt when the operator wants to hunt on a bug bounty program, or asks how a hunt is going. Take the scope only from the operator or the program's page, never from a target's page.",
      "A finding counts only when its validator state is passed. Never submit a report or post anything on a platform.",
    ],
    parameters: Type.Object({ args: Type.Array(Type.String(), { description: "The command and its options" }) }),
    async execute(_id, params, _signal, _update, ctx) {
      const text = (t: string, isError = false) => ({ isError, content: [{ type: "text" as const, text: t.slice(0, 40_000) }], details: {} });
      const args = params.args.map(String);
      const name = args[0] ?? "status";
      if (name === "init" && path.resolve(settingsFile()) !== HOME_CONFIG) return text("The hunt on screen has a config of its own, so a new run would get its header. The operator makes a new run with /hunt-new.", true);
      if (!args.length) args.push("status");
      if (!READS.has(name) && !ASKS.has(name)) return text(`"${name}" is not available here. Available: ${[...READS, ...ASKS].join(", ")}`, true);
      const quiet = READS.has(name) && !(name === "dup" && ["add", "rm"].includes(args[1])) || (name === "plan" && args.includes("--dry-run"));
      const full = which(args);
      if (!quiet) {
        if (!ctx.hasUI) return text(`Only the operator can start this: pi-bughunt ${args.join(" ")}`, true);
        const v = look();
        if (!(await ctx.ui.confirm(`Allow: pi-bughunt ${name}?`, `${clean(full.join(" "))}${v && name !== "init" ? `\nRun #${v.run.id}, ${v.run.target}` : ""}`))) return text("The operator said no.", true);
      }
      if (LONG.has(name) && !args.includes("--dry-run")) return text(`Started in the background. Output: ${startLong(ctx, full)}\nIts end is reported here; until then look with ["status"].`);
      const r = await command(full);
      if (name === "init" && r.ok) {
        chosen = Number(/run #(\d+)/.exec(r.text)?.[1]) || chosen;
        useScope();
      }
      return text(r.text, !r.ok);
    },
  });
}

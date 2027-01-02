import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI, ExtensionContext, Theme } from "@earendil-works/pi-coding-agent";
import { matchesKey, truncateToWidth, visibleWidth, wrapTextWithAnsi, type Component, type TUI, type TuiMouseEvent, type TuiMouseEventResult } from "@earendil-works/pi-tui";
import { Type } from "typebox";
import { allowanceOf, answerBlocker, digDeeper, getBlocker, getRun, latestRun, listBlockers, listCells, listFindings, openDb, openLeads, rulingsOf, usageOf, type RunRow } from "../src/ledger.ts";
import { rulingsText } from "../src/rulings.ts";
import { loadAccounts } from "../src/accounts.ts";
import { accountsFromText, cleanPath, looksLikePath, readPolicy, readScope } from "../src/program.ts";
import { allHunts, configFiles, findHunt, withConfig, type Hunt } from "../src/hunts.ts";
import { readSession, saveSession, sessionText } from "../src/sessions.ts";
import { listTrash } from "../src/trash.ts";
import { liveLoop, runDir, runState } from "../src/runs.ts";
import { chatOf, hasChat, messagesFor, PLANNER, plannerLines, writeTo, writeToCheck } from "../src/workerchat.ts";
import { CHAT_KEY, ChatScreen, QuestionBox, type Asked, type ChatActions } from "./screens/chat.ts";
import { checkHost, dbPath, stateDir, signinHosts } from "../src/scope.ts";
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
const READS = new Set(["chat", "status", "agents", "dup", "blind", "help", "stop", "leads", "questions", "usage"]);
const ASKS = new Set(["hunt", "run", "recon", "init", "scope", "allow", "forbid", "answer", "say", "park", "dig", "report", "traffic", "practice", "plan", "dream", "sync", "apps"]);

interface View {
  run: RunRow;
  /** A process works on the run; while it is "stopping" that process only finishes its last checks. */
  live: boolean;
  state: ReturnType<typeof runState>;
  cells: ReturnType<typeof listCells>;
  findings: ReturnType<typeof listFindings>;
  questions: ReturnType<typeof listBlockers>;
  leads: ReturnType<typeof openLeads>;
  usage: ReturnType<typeof usageOf>;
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
    return { run, state, live: state === "hunting" || state === "stopping", cells: listCells(db, run.id), findings: listFindings(db, run.id), questions: listBlockers(db, run.id).filter((b) => b.status === "open"), leads: openLeads(db, run.id), usage: usageOf(db, run.id) };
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
/** A finding that looks like an earlier one at another address: said, never decided. */
const maybeTwin = (f: { id: number; summary: string | null }): string => {
  const m = /^Possible duplicate of (F\d+), at another address/.exec(f.summary ?? "");
  return m ? `It may be ${m[1]} again: you decide (same bug: /hunt-dup F${f.id}). ` : "";
};
const proven = (v: View) => v.findings.filter((f) => f.report_state !== "duplicate" && (f.validator_state === "passed" || f.validator_state === "downgraded" || f.validator_state === "look"));
const minutes = (from: string | null | undefined): string => (from ? `${Math.max(0, Math.round((Date.now() - Date.parse(from)) / 60_000))} min` : "");
/** Text from the ledger can hold bytes of a target; none of them may steer the terminal. */
const clean = (s: unknown): string => String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ");

/** "asked 10:04, the hunt is not running": an old question must not look like a new one. */
function askedWhen(at: string, state: Hunt["state"]): string {
  const d = new Date(at);
  if (Number.isNaN(d.getTime())) return "";
  const time = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  const day = d.toDateString() === new Date().toDateString() ? "" : `${d.toISOString().slice(0, 10)} `;
  return `asked ${day}${time}${state === "hunting" || state === "stopping" ? "" : ", the hunt is not running"}`;
}

function summary(v: View, theme: Theme, n = allHunts().find((h) => isOnScreen(h, v))?.n): string {
  const parts = [`${count(v, "running")} running`, `${count(v, "done")} done`, `${count(v, "queued")} waiting`];
  const found = proven(v).length;
  return [
    theme.fg("accent", theme.bold(`${n ? `${n}. ` : ""}${clean(v.run.target)}`)),
    v.state === "hunting" ? theme.fg("success", "hunting") : v.state === "stopping" ? theme.fg("warning", "stopping, last checks finish") : theme.fg("muted", `${v.state}${v.run.why ? ` (${clean(v.run.why)})` : ""}`),
    theme.fg("muted", parts.join(", ")),
    found ? theme.fg("warning", theme.bold(`${found} finding${found > 1 ? "s" : ""}`)) : theme.fg("muted", "no finding"),
    v.usage.cost ? theme.fg("muted", `$${v.usage.cost.toFixed(2)}`) : "",
    v.questions.length ? theme.fg("warning", `${v.questions.length} question${v.questions.length > 1 ? "s" : ""} for you`) : "",
  ]
    .filter(Boolean)
    .join(theme.fg("dim", "  |  "));
}

/** Every open question of every hunt with the line that answers it. */
function allQuestions(): string[] {
  return allHunts().flatMap((h) => questionsOf(h).map((q) => `${h.n}. ${clean(h.run.target)}, question #${q.id}: ${clean(q.question)}\n   /hunt-answer ${h.n} ${q.id} your answer`));
}

/** The open questions of any hunt, also one that is not on screen. */
function questionsOf(h: Hunt): ReturnType<typeof listBlockers> {
  try {
    return withConfig(h.config, () => withDb((db) => listBlockers(db, h.run.id).filter((b) => b.status === "open"))) ?? [];
  } catch {
    return [];
  }
}

type Tab = "checks" | "leads" | "findings" | "questions";
type BoardResult = { do: "answer"; id: number } | { do: "chat"; cell: number } | { do: "dig"; cell: number; lead: number } | { do: "draft"; id: number } | { do: "stop" } | { do: "start" } | undefined;
const STATE_COLOR = { hunting: "success", stopping: "warning", idle: "muted", stopped: "muted", finished: "accent" } as const;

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
  /** The row at the top of the list, and where the names of the lists stand, for clicks. */
  private top = 0;
  private tabAt: Array<{ from: number; to: number; tab: Tab }> = [];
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

  private rows(): Array<{ id: number; lead?: number; line: string; detail: string[] }> {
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
    if (this.tab === "leads")
      return v.leads.flatMap((l) =>
        l.texts.map((text, i) => ({
          id: l.cell.id,
          lead: i + 1,
          line: `${t.fg("dim", `#${l.cell.id}`.padEnd(5))} ${t.fg(l.cell.verdict === "partial" && i === 0 ? "warning" : "muted", (l.cell.verdict === "partial" && i === 0 ? `partial ${l.cell.severity ?? ""}` : "sign").padEnd(15))} ${clean(l.cell.host)}  ${clean(text)}`,
          detail: [clean(text), "", `From check #${l.cell.id}, ${clean(l.cell.cls)} in ${clean(l.cell.feature)} on ${clean(l.cell.host)}.`, "Press d to queue a closer look at this; the planner picks it in its next round.", "", ...tail(path.join(runDir(v.run.id), "answers", `cell-${l.cell.id}.md`), 400).split("\n").map(clean)],
        })),
      );
    if (this.tab === "findings")
      return [...v.findings].reverse().map((f) => ({
        id: f.id,
        line: `${t.fg("dim", `F${f.id}`.padEnd(5))} ${t.fg(f.validator_state === "passed" ? "warning" : "muted", clean(f.report_state === "duplicate" ? "duplicate" : f.validator_state).padEnd(12))} ${clean(f.severity).padEnd(9)} ${clean(f.title)}`,
        detail: [clean(f.summary), f.evidence_path ? `Evidence: ${f.evidence_path}` : "", "", ...tail(path.join(runDir(v.run.id), "answers", `validate-cell-${f.cell_id}.md`), 400).split("\n").map(clean)],
      }));
    return v.questions.map((b) => ({ id: b.id, line: `${t.fg("dim", `#${b.id}`.padEnd(5))} ${clean(b.question)}`, detail: [clean(b.question), "", "Press enter to answer. The planner reads the answer in its next round."] }));
  }

  render(width: number): string[] {
    const t = this.theme;
    const height = Math.max(8, this.tui.terminal.rows - 10);
    const cut = (s: string) => truncateToWidth(s, width, "…");
    if (!this.view) return [cut(t.fg("muted", "No run yet. Close with esc and type /hunt-new."))];
    const rows = this.rows();
    this.at = Math.max(0, Math.min(this.at, rows.length - 1));
    const v = this.view;
    const names: Array<[Tab, string]> = [["checks", `Checks ${v.cells.length}`], ["leads", `Leads ${v.leads.reduce((n, l) => n + l.texts.length, 0)}`], ["findings", `Findings ${v.findings.length}`], ["questions", `Questions ${v.questions.length}`]];
    const head = [cut(summary(v, t)), cut(names.map(([k, n]) => (k === this.tab ? t.fg("accent", t.bold(`[${n}]`)) : t.fg("muted", ` ${n} `))).join(" ")), t.fg("dim", "─".repeat(width))];
    let col = 0;
    this.tabAt = names.map(([tab, n]) => ({ from: col, to: (col += n.length + 3) - 1, tab }));
    let body: string[];
    if (this.open && rows[this.at]) {
      const all = [rows[this.at].line, "", ...rows[this.at].detail].flatMap((l) => (l ? wrapTextWithAnsi(l, width) : [""]));
      this.scroll = Math.max(0, Math.min(this.scroll, all.length - height));
      body = all.slice(this.scroll, this.scroll + height).map(cut);
    } else {
      const from = Math.max(0, Math.min(this.at - Math.floor(height / 2), rows.length - height));
      this.top = from;
      body = rows.slice(from, from + height).map((r, i) => cut(`${from + i === this.at ? t.fg("accent", ">") : " "} ${r.line}`));
      if (!rows.length) body = [v.live ? t.fg("muted", "  nothing here yet") : t.fg("warning", "  Not hunting. Press s to start.")];
    }
    while (body.length < height) body.push("");
    const keys = this.open ? "up/down scroll   esc back" : `tab next list   up/down   ${this.tab === "questions" ? "enter answer" : this.tab === "checks" ? "enter chat   i details" : "enter open"}${this.tab === "questions" ? "" : this.tab === "leads" ? "   d dig deeper" : this.tab === "findings" ? "   r draft report" : ""}${v.state === "hunting" ? "   s stop the hunt" : v.state === "stopping" ? "" : "   s start the hunt"}   esc close`;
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
    else if (!this.open && this.tab === "questions" && (data === "a" || matchesKey(data, "enter"))) {
      const row = this.rows()[this.at];
      if (row) return this.done({ do: "answer", id: row.id });
    } else if (!this.open && this.tab === "checks" && matchesKey(data, "enter") && this.canChat()) return this.done({ do: "chat", cell: this.rows()[this.at].id });
    else if (matchesKey(data, "enter") || (data === "i" && this.tab === "checks")) {
      this.open = !this.open;
      this.scroll = 0;
    } else if (data === "d" && this.tab === "leads") {
      const row = this.rows()[this.at];
      if (row) return this.done({ do: "dig", cell: row.id, lead: row.lead ?? 1 });
    } else if (data === "r" && this.tab === "findings") {
      const row = this.rows()[this.at];
      if (row) return this.done({ do: "draft", id: row.id });
    } else if (data === "s" && this.view && this.view.state !== "stopping") return this.done({ do: this.view.live ? "stop" : "start" });
    this.at = Math.max(0, this.at);
    this.scroll = Math.max(0, this.scroll);
    this.tui.requestRender();
  }

  handleMouse(e: TuiMouseEvent): TuiMouseEventResult | undefined {
    if (e.type === "wheel") {
      if (this.open) this.scroll = Math.max(0, this.scroll + Math.round(e.wheelDelta ?? 0));
      else this.at = Math.max(0, this.at + Math.sign(e.wheelDelta ?? 0));
      this.tui.requestRender();
      return { handled: true };
    }
    if (e.type !== "click" || e.button !== "left") return undefined;
    const tab = e.y === 1 ? this.tabAt.find((t) => e.x >= t.from && e.x < t.to) : undefined;
    const row = this.top + e.y - 3;
    if (tab) {
      this.tab = tab.tab;
      this.at = 0;
      this.open = false;
      this.tui.requestRender();
    } else if (!this.open && e.y >= 3 && row < this.rows().length) {
      this.at = row;
      this.handleInput("\r");
    }
    return { handled: true };
  }

  /** Checks from before chats were kept have only their answer, which the details show. */
  private canChat(): boolean {
    const id = this.rows()[this.at]?.id;
    return Boolean(id && this.view && (hasChat(this.view.run.id, chatOf(id)) || this.view.cells.some((c) => c.id === id && c.state === "running")));
  }

  private go(n: number): void {
    const all: Tab[] = ["checks", "leads", "findings", "questions"];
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
  /** A screen or a question of ours is open, so no other may come up over it. */
  let busy = false;
  let lastKey = 0;
  /** Questions that were shown and left for later. */
  const later = new Set<string>();
  const questionKey = (h: Hunt, id: number): string => `${h.config}#${h.run.id}/${id}`;
  /** A command may ask things of its own; no question comes up over it. */
  const command_: ExtensionAPI["registerCommand"] = (name, o) =>
    pi.registerCommand(name, {
      ...o,
      handler: async (line, ctx) => {
        const was = busy;
        busy = true;
        try {
          await o.handler(line, ctx);
        } finally {
          busy = was;
        }
      },
    });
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
      fs.writeFileSync(file, JSON.stringify({ ...scope, db_path: dbPath(), run_id: v.run.id, target: v.run.target, program: v.run.program, cell_id: id, evidence_dir: evidence, max_requests: 50, allow: { script: scope.may?.script !== false, blind_xss: scope.may?.blind_xss === true } }), { mode: 0o600 });
      process.env.PI_BUGHUNT_SCOPE = file;
      process.env.PI_BUGHUNT_CELL = id;
      process.env.PI_BUGHUNT_EVIDENCE = evidence;
    } catch {
      /* no scope: every request is refused */
    }
  };

  const onClick = (e: TuiMouseEvent, go: (() => Promise<void>) | undefined): TuiMouseEventResult | undefined => {
    if (e.type !== "click" || e.button !== "left" || !go || busy) return undefined;
    // After this event is done: what it opens takes the keyboard.
    setTimeout(() => void go().catch(() => {}), 0);
    return { handled: true };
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
    for (const h of all) {
      const key = `${h.config}#${h.run.id}`;
      const before = waiting.get(key);
      waiting.set(key, h);
      if (isOnScreen(h, v)) continue;
      if (!IN_CHAT && before && h.newest_question > before.newest_question) for (const q of questionsOf(h).filter((x) => x.id > before.newest_question)) ctx.ui.notify(`${h.n}. ${clean(h.run.target)} asks (#${q.id}): ${clean(q.question)}  —  answer: /hunt-answer ${h.n} ${q.id} <your answer>`, "info");
      if (before && h.findings > before.findings) ctx.ui.notify(`${clean(h.run.target)}: new finding. Open it with /hunt-board ${h.n}`, "warning");
    }
    if (!v && !others.length) return ctx.ui.setWidget("pi-bughunt", undefined);
    const now = !v ? new Set<string>() : new Set([...proven(v).map((f) => `F${v!.run.id}/${f.id}`), ...v.questions.map((q) => `Q${v!.run.id}/${q.id}`)]);
    if (known && v) {
      for (const f of proven(v)) if (!known.has(`F${v.run.id}/${f.id}`)) ctx.ui.notify(`Finding F${f.id} (${clean(f.severity)}): ${clean(f.title)}. ${maybeTwin(f)}Open it with /hunt-board`, "warning");
      if (!IN_CHAT) for (const q of v.questions) if (!known.has(`Q${v.run.id}/${q.id}`)) ctx.ui.notify(`The planner asks (#${q.id}): ${clean(q.question)}  —  answer: /hunt-answer ${q.id} yes|no|<your answer>`, "info");
    }
    known = new Set([...(known ?? []), ...now]);
    if (!v?.live && !IN_CHAT && !others.length) return ctx.ui.setWidget("pi-bughunt", undefined);
    const theme = ctx.ui.theme;
    const mine = v && (v.live || IN_CHAT) ? v : undefined;
    const running = mine?.live ? mine.cells.filter((c) => c.state === "running") : [];
    const open = IN_CHAT ? all.reduce((n, h) => n + h.questions, 0) : 0;
    // A click on a line opens what it is about: the board, a worker's chat, the questions.
    const clicks: Array<(() => Promise<void>) | undefined> = [
      ...(mine ? [() => (open ? askOpen(ctx, true) : board(ctx))] : []),
      ...running.slice(0, 6).map((c) => () => openChat(ctx, chatOf(c.id))),
      () => (open ? askOpen(ctx, true) : openChat(ctx)),
    ];
    ctx.ui.setWidget("pi-bughunt", (_tui, t) => ({
      handleMouse: (e: TuiMouseEvent) => onClick(e, IN_CHAT ? clicks[e.y] : undefined),
      render: (w: number) => [
        ...(mine ? [truncateToWidth(summary(mine, theme, number), w, "…")] : []),
        ...running.slice(0, 6).map((c) => truncateToWidth(`  ${t.fg("dim", `#${c.id}`)} ${clean(c.cls)} ${t.fg("muted", clean(c.host))} ${t.fg("accent", clean(c.doing ?? "starting"))}`, w, "…")),
        ...(IN_CHAT && (running.length || open) ? [truncateToWidth(`  ${open ? t.fg("warning", `${open} question${open > 1 ? "s" : ""} for you  `) : ""}${t.fg("dim", `${open ? "click here to answer   " : ""}${CHAT_KEY} read and write in the chats of the workers`)}`, w, "…")] : []),
        // In the chat the home screen lists them.
        ...(IN_CHAT ? [] : others.slice(0, 5)).map((h) => truncateToWidth(huntLine(h, t), w, "…")),
      ],
      invalidate() {},
    }));
  };

  pi.on("session_start", async (_event, ctx) => {
    // The only hunt there is goes on screen, also when a config of its own holds it.
    if (IN_CHAT && !look()) {
      const all = allHunts();
      if (all.length === 1) switchTo(all[0].config, all[0].run.id);
    }
    useScope();
    if (ctx.mode !== "tui") return;
    if (IN_CHAT) {
      ctx.ui.setTitle("pi-bughunt");
      ctx.ui.setHeader((_tui, t) => ({
        // The list starts below an empty line, the title and another empty line.
        handleMouse: (e: TuiMouseEvent) => {
          const h = home[e.y - 3];
          const asks = h?.questions ? visibleWidth(` x ${huntLine(h, t)}`) - `${h.questions} question${h.questions > 1 ? "s" : ""} for you`.length : Infinity;
          return onClick(e, h && (async () => {
            if (e.x >= asks) await askOpen(ctx, true, h);
            else if (open(ctx, h.config, h.run.id)) await board(ctx);
          }));
        },
        render: (w: number) => [
          "",
          ` ${t.fg("accent", t.bold("pi-bughunt"))}  ${t.fg("muted", "a bug bounty hunting team")}`,
          "",
          ...(home.length ? home.map((h) => ` ${isShown(h) ? t.fg("accent", ">") : " "} ${huntLine(h, t)}`) : [` ${t.fg("muted", "No hunt yet. Make one with /hunt-new.")}`]),
          "",
          ` ${t.fg("dim", "/hunt-board 2 open hunt 2   /hunt-rm 2 remove it   /hunt-new make one")}`,
          ` ${t.fg("dim", `for the hunt on screen (>):  ${CHAT_KEY} chats with its workers and your questions   /hunt start   /hunt-stop   /hunt-session A`)}`,
          "",
        ].map((l) => truncateToWidth(l, w, "…")),
        invalidate() {},
      }));
    }
    refresh(ctx);
    ctx.ui.onTerminalInput(() => ((lastKey = Date.now()), undefined));
    clearInterval(timer);
    timer = setInterval(() => {
      refresh(ctx);
      void askOpen(ctx);
    }, 2000);
    timer.unref?.();
  });
  pi.on("session_shutdown", async () => clearInterval(timer));
  // Each of your messages is a check of its own, with its own request cap and evidence folder.
  pi.on("before_agent_start", async (event) => {
    atHome = false;
    if (event.messageType === "user") useScope();
  });

  /** Save an answer for a hunt of any config. Returns what to say about it. */
  const answerFor = (h: Hunt, id: number, text: string): string => {
    const note = withConfig(h.config, () => withDb((db) => {
      const q = getBlocker(db, id);
      if (q?.run_id !== h.run.id) return undefined;
      if (q.status !== "open") return `Question #${id} has an answer already: ${clean(q.answer)}`;
      answerBlocker(db, id, text);
      const said = rulingsText(rulingsOf(db, getBlocker(db, id)!));
      return `Saved. The planner reads it in its next round, and every check that starts from now on.${said ? `\n${said}` : ""}`;
    }));
    if (note === undefined) throw new Error(`question #${id} could not be answered`);
    return note;
  };

  /** Put new questions in place of the editor, where the answer can be typed at once. Never while you write or the model works. */
  const askOpen = async (ctx: ExtensionContext, clicked = false, only?: Hunt): Promise<void> => {
    if (!IN_CHAT || busy || (!clicked && (!ctx.isIdle() || ctx.ui.getEditorText().trim() || Date.now() - lastKey < 4000))) return;
    const hunts = allHunts().filter((h) => h.questions && (!only || (h.config === only.config && h.run.id === only.run.id)));
    const list: Array<Asked & { h: Hunt }> = hunts.flatMap((h) => questionsOf(h).filter((q) => clicked || !later.has(questionKey(h, q.id))).map((q) => ({ h, hunt: `${h.n}. ${clean(h.run.target)}`, id: q.id, question: clean(q.question), asked: askedWhen(q.created_at, h.state) })));
    if (!list.length) return;
    for (const q of list) later.add(questionKey(q.h, q.id));
    busy = true;
    try {
      let last = "";
      await ctx.ui.custom<void>((tui, theme, _keys, done) => new QuestionBox(tui, theme, list, (q, text) => {
        try {
          last = `#${q.id}: ${answerFor((q as Asked & { h: Hunt }).h, q.id, text)}`;
        } catch (e) {
          last = e instanceof Error ? e.message : String(e);
        }
        return last;
      }, () => done()));
      if (last) say(ctx, last);
    } finally {
      busy = false;
      refresh(ctx);
    }
  };

  /** The chats of the hunt on screen: its planner with the open questions, and every worker. */
  const openChat = async (ctx: ExtensionContext, chat?: string, question?: number): Promise<void> => {
    if (ctx.mode !== "tui") return say(ctx, "The chats need a terminal; here use: pi-bughunt chat CHECK, pi-bughunt say CHECK \"...\"");
    let h = allHunts().find((x) => isOnScreen(x));
    if (!h) {
      // This config has no hunt of its own, but another one may.
      h = await pick(ctx, "", "The chats of which hunt?");
      if (!h || !open(ctx, h.config, h.run.id)) return;
    }
    const hunt = h;
    const act: ChatActions = {
      look: () => withDb((db) => {
        const v = look();
        if (!v) return undefined;
        return { runId: v.run.id, title: `${hunt.n}. ${clean(v.run.target)}`, live: v.live, cells: v.cells, validating: v.live ? v.findings.filter((f) => f.validator_state === "pending" && f.cell_id).map((f) => Number(f.cell_id)) : [], questions: v.questions, planner: plannerLines(db, v.run.id) };
      }),
      messages: (c) => withDb((db) => messagesFor(db, hunt.run.id, c)) ?? [],
      answer: (id, text) => answerFor(hunt, id, text),
      toPlanner: (text) => `Sent. The planner reads it in its next round.${withDb((db) => writeTo(db, hunt.run.id, PLANNER, text).note.replace(/^(?=.)/, "\n")) ?? ""}`,
      toValidator: (c, text) => withDb((db) => writeTo(db, hunt.run.id, c, text).note) ?? "",
      toCheck: (cell, text, start) => {
        const r = withDb((db) => writeToCheck(db, hunt.run.id, cell, text))!;
        if (start && !liveLoop(hunt.run.id)) startLong(ctx, ["run", "--cell", String(cell), "--run", String(hunt.run.id)]);
        return [!r.ended ? "" : start ? "Starting; the worker answers here in a moment." : "It goes on with your message in the next round.", r.note].filter(Boolean).join("\n");
      },
    };
    const was = busy;
    busy = true;
    for (const q of questionsOf(h)) later.add(questionKey(h, q.id));
    try {
      await ctx.ui.custom<void>((tui, theme, _keys, done) => new ChatScreen(tui, theme, act, () => done(), chat, question));
    } finally {
      busy = was;
      refresh(ctx);
    }
  };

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
    if (v.state === "stopping") return say(ctx, `Run #${v.run.id} is stopping: its last checks finish first. Start it again when the line above no longer says "stopping".`);
    if (v.live) return say(ctx, `Run #${v.run.id} is already hunting. Watch it with /hunt-board.`);
    const args = words(line).filter((a) => a !== "start");
    const scope = JSON.parse(v.run.scope_json || "{}");
    if (!(await ctx.ui.confirm(`Hunt on ${v.run.target}?`, `In scope: ${(scope.in_scope ?? []).join(", ")}\nOut of scope: ${(scope.out_of_scope ?? []).join(", ") || "nothing named"}${scope.may?.signup && signinHosts(scope).length ? `\nFor sign-up and sign-in only: ${signinHosts(scope).join(", ")}` : ""}\nWorkers send real requests to these hosts until the planner is done or you type /hunt-stop.`))) return;
    startLong(ctx, which(["hunt", ...args]));
    say(ctx, "Hunting. It goes on when you close this terminal.");
  };
  command_("hunt", {
    description: "Start hunting on the current run, e.g. /hunt --workers 4 --rounds 10",
    handler: async (line, ctx) => startHunt(ctx, line),
  });

  command_("hunt-new", {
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
      if (r.do === "chat") {
        tab = "checks";
        await openChat(ctx, chatOf(r.cell));
        continue;
      }
      if (r.do === "dig") {
        tab = "leads";
        const text = look()?.leads.find((l) => l.cell.id === r.cell)?.texts[r.lead - 1];
        const made = text && withDb((db) => digDeeper(db, r.cell, text));
        if (made) say(ctx, `Check #${made} is queued: a closer look at #${r.cell}.`);
        continue;
      }
      if (r.do === "draft") {
        tab = "findings";
        say(ctx, "Writing the draft…");
        const d = await command(["report", String(r.id), ...(look() ? ["--run", String(look()!.run.id)] : [])]);
        say(ctx, d.text, d.ok ? "info" : "error");
        continue;
      }
      tab = "questions";
      await openChat(ctx, PLANNER, r.id);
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
  command_("hunt-board", {
    description: "Open a hunt and watch it, e.g. /hunt-board 2. Without a number: the list of your hunts",
    handler: async (line, ctx) => {
      if (ctx.mode !== "tui") return say(ctx, (await command(which(["status"]))).text);
      const hunt = await pick(ctx, line, "Open which hunt?");
      if (hunt && open(ctx, hunt.config, hunt.run.id)) await board(ctx);
    },
  });

  command_("hunt-chat", {
    description: "Read and write in the chats of the planner and the workers, and answer questions: /hunt-chat, or /hunt-chat 59 for check 59. Same as the key shown above the editor",
    handler: async (line, ctx) => {
      const id = Number(line.trim().replace("#", ""));
      if (line.trim() && !look()?.cells.some((c) => c.id === id)) return say(ctx, `There is no check "${clean(line.trim())}" in the hunt on screen.`, "warning");
      await openChat(ctx, id ? chatOf(id) : undefined);
    },
  });
  pi.registerShortcut(CHAT_KEY, { description: "Chats with the planner and the workers of the hunt", handler: async (ctx) => (busy ? undefined : openChat(ctx)) });

  command_("hunt-questions", {
    description: "The open questions of all your hunts, in full",
    handler: async (_line, ctx) => {
      const list = allQuestions();
      if (!list.length) return say(ctx, "No hunt has an open question.");
      pi.sendMessage({ customType: "pi-bughunt", content: list.join("\n\n"), display: true }, { triggerTurn: false });
    },
  });

  command_("hunt-answer", {
    description: "Answer a question: /hunt-answer 8 yes for the hunt on screen, /hunt-answer 3 14 yes for question 14 of hunt 3",
    handler: async (line, ctx) => {
      const all = allHunts();
      const here = look();
      const open = (h: Hunt | undefined, id: number) => (h ? questionsOf(h).find((q) => q.id === id) : undefined);
      const mine = all.find((h) => isOnScreen(h, here));
      const two = /^#?(\d+)\s+#?(\d+)\s*([\s\S]*)$/.exec(line.trim());
      const one = /^#?(\d+)\s*([\s\S]*)$/.exec(line.trim());
      // "3 14 yes" names a hunt first; "8 2 items" is an answer that begins with a number.
      let hunt = two ? findHunt(all, two[1]) : undefined;
      let q = two ? open(hunt, Number(two[2])) : undefined;
      let text = two?.[3] ?? "";
      const own = one ? open(mine, Number(one[1])) : undefined;
      if (q && own && hunt && mine && hunt.n !== mine.n) return say(ctx, `This can be read two ways: question ${two![2]} of hunt ${hunt.n}, or question ${one![1]} of the hunt on screen. Switch with /hunt-run ${hunt.n} or /hunt-run ${mine.n} and answer there with /hunt-answer QUESTION.`, "warning");
      if (!q && own) {
        hunt = mine;
        q = own;
        text = one![2];
      }
      if (!q || !hunt) {
        const waitingNow = all.flatMap((h) => questionsOf(h).map((x) => `/hunt-answer ${h.n} ${x.id} ...   ${clean(h.run.target)}: ${clean(x.question)}`));
        return say(ctx, waitingNow.length ? `Which question? These are open:\n${waitingNow.join("\n")}` : "No hunt has an open question.", "warning");
      }
      const answer = text.trim() || (await ctx.ui.input(`${clean(hunt.run.target)}: ${clean(q.question)}`, "your answer"))?.trim();
      if (!answer) return;
      let ok = false;
      let said = "";
      try {
        ok = Boolean(withConfig(hunt.config, () => withDb((db) => {
          if (getBlocker(db, q!.id)?.run_id !== hunt!.run.id || !answerBlocker(db, q!.id, answer)) return false;
          said = rulingsText(rulingsOf(db, getBlocker(db, q!.id)!));
          return true;
        })));
      } catch {
        /* said below */
      }
      say(ctx, ok ? `Saved for ${clean(hunt.run.target)}, question #${q.id}. The planner reads it in its next round, and every check that starts from now on.${said ? `\n${said}` : ""}` : `Question #${q.id} could not be answered.`, ok ? "info" : "error");
      refresh(ctx);
    },
  });

  command_("hunt-stop", {
    description: "Stop the hunt after the checks that run now",
    handler: async (_line, ctx) => {
      say(ctx, (await command(which(["stop"]))).text);
      refresh(ctx);
    },
  });

  command_("hunt-dup", {
    description: "Say that a finding is the same bug as an earlier one, e.g. /hunt-dup F5; /hunt-dup F5 no makes it a bug of its own",
    handler: async (line, ctx) => {
      const m = /^\s*F?#?(\d+)(\s+(?:no|not|--not))?\s*$/i.exec(line);
      say(ctx, m ? (await command(which(["dup", `F${m[1]}`, ...(m[2] ? ["--not"] : [])]))).text : "Name the finding: /hunt-dup F5, or /hunt-dup F5 no");
      refresh(ctx);
    },
  });

  command_("hunt-retest", {
    description: "Is a proven bug still there? /hunt-retest F5, /hunt-retest all; alone it lists them with the last result",
    handler: async (line, ctx) => {
      const ids = [...line.matchAll(/F?#?(\d+)/gi)].map((m) => `F${m[1]}`);
      const all = /\ball\b/i.test(line);
      say(ctx, (await command(which(["retest", ...(all ? ["--all"] : ids), ...(all || ids.length ? ["--background"] : [])]))).text);
    },
  });

  command_("hunt-run", {
    description: "Switch to another hunt: pick it from the list, or name it, e.g. /hunt-run example",
    handler: async (line, ctx) => {
      const hunt = await pick(ctx, line, "Switch to which hunt?");
      if (hunt && open(ctx, hunt.config, hunt.run.id)) say(ctx, `Now on ${hunt.n}. ${clean(hunt.run.target)}.`);
    },
  });

  command_("hunt-session", {
    description: "Give a session you signed in by hand, e.g. /hunt-session A. Paste a request copied as cURL, a token, cookies or the path of a HAR file",
    handler: async (line, ctx) => {
      const v = look();
      if (!v) return say(ctx, "There is no run yet. Make one with /hunt-new.", "warning");
      const name = line.trim() || (await ctx.ui.input(`1/3  Name of this account of yours on ${clean(v.run.target)}`, "A, or the name of one you have"))?.trim();
      if (!name) return;
      const scope = JSON.parse(v.run.scope_json || "{}");
      let text: string | undefined = "";
      let hosts: string[] = [];
      for (;;) {
        text = await ctx.ui.editor("2/3  Session: a request copied as cURL, its header lines, cookies, a token, or the path of a HAR file", text);
        if (!text?.trim()) return;
        try {
          hosts = readSession(sessionText(text), (h) => checkHost(h, scope).allowed).hosts.filter((h) => checkHost(h, scope).allowed);
          break;
        } catch (e) {
          say(ctx, e instanceof Error ? e.message : String(e), "error");
        }
      }
      const at = (await ctx.ui.input(`3/3  Hosts that may get this session, separated by commas${hosts.length ? ` (enter: ${hosts.join(", ")})` : ""}`, "api.example.com"))?.trim() || hosts.join(",");
      if (!at) return;
      try {
        const s = withDb((db) => saveSession(db, getRun(db, v.run.id)!, name, readSession(sessionText(text!), (h) => checkHost(h, scope).allowed), at.split(",")))!;
        say(ctx, `${s.name} is signed in on ${s.hosts.join(", ")}${s.expires_at ? ` until ${s.expires_at}` : ""}. The hunt uses it from its next round.`);
        useScope();
      } catch (e) {
        say(ctx, e instanceof Error ? e.message : String(e), "error");
      }
    },
  });

  command_("hunt-undo", {
    description: "Bring back the hunt you removed last; it stays stopped",
    handler: async (_line, ctx) => {
      // Each config has a trash of its own; the newest of all of them is the last one removed.
      const last = configFiles().flatMap((config) => withConfig(config, () => listTrash().map((t) => ({ ...t, config })))).sort((a, b) => b.removed_at.localeCompare(a.removed_at))[0];
      if (!last) return say(ctx, "The trash is empty.");
      if (!(await ctx.ui.confirm(`Bring back ${clean(last.target)}?`, `Run #${last.run}, removed ${last.removed_at.slice(0, 16).replace("T", " ")}. It stays stopped.`))) return;
      const r = await command(["trash", "restore", last.id], last.config);
      refresh(ctx, true);
      say(ctx, r.text, r.ok ? "info" : "error");
    },
  });

  command_("hunt-rm", {
    description: "Remove a hunt, e.g. /hunt-rm 2. It asks first, and /hunt-undo brings it back",
    handler: async (line, ctx) => {
      const hunt = await pick(ctx, line, "Remove which hunt?");
      if (!hunt) return;
      const name = `${hunt.n}. ${clean(hunt.run.target)}`;
      if (hunt.state === "hunting" || hunt.state === "stopping") return say(ctx, `${name} is ${hunt.state}. Stop it first (/hunt-board ${hunt.n}, then s) and wait until it no longer says "stopping".`, "warning");
      // "No" comes first: one enter too many must not delete anything.
      const yes = "Yes, remove it";
      const now = "Delete it for good now";
      const facts = `Run #${hunt.run.id} of ${clean(hunt.run.created_at).slice(0, 10)}: ${hunt.done} checks done, ${hunt.waiting} waiting, ${hunt.findings} finding${hunt.findings === 1 ? "" : "s"}. It goes to the trash for 30 days; /hunt-undo brings it back.`;
      const choice = await ctx.ui.select(`Remove ${name}?\n${facts}`, ["No, keep it", yes, now]);
      if (choice !== yes && choice !== now) return;
      const wasOn = isOnScreen(hunt);
      if (wasOn && !ctx.isIdle()) return say(ctx, "The model is still working on this hunt. Press esc to stop it first.", "warning");
      const r = await command(["rm", "--run", String(hunt.run.id), "--force", ...(choice === now ? ["--now"] : [])], hunt.config);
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
      const quiet = READS.has(name) && !(name === "dup" && /^(?:add|rm|remove|delete|f#?\d+)$/i.test(args[1] ?? "")) || (name === "plan" && args.includes("--dry-run"));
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

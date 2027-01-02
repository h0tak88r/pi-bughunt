import { getMarkdownTheme, type Theme } from "@earendil-works/pi-coding-agent";
import { Input, Markdown, matchesKey, truncateToWidth, visibleWidth, wrapTextWithAnsi, type Component, type Focusable, type TUI, type TuiMouseEvent, type TuiMouseEventResult } from "@earendil-works/pi-tui";
import type { BlockerRow, CellRow } from "../../src/ledger.ts";
import { chatOf, PLANNER, readChat, type ChatLine, type MessageRow } from "../../src/workerchat.ts";

/** Text of a target or a model must not steer the terminal. Line breaks and tabs stay. */
export const plain = (s: unknown): string => String(s ?? "").replace(/\r\n?/g, "\n").replace(/\t/g, "  ").replace(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]+/g, " ");
const oneLine = (s: unknown): string => plain(s).replace(/\s+/g, " ").trim();

/** What the chat screen needs to know about the hunt; read again every two seconds. */
export interface ChatState {
  runId: number;
  title: string;
  live: boolean;
  cells: CellRow[];
  /** Checks whose validator works now. */
  validating: number[];
  questions: BlockerRow[];
  planner: Array<ChatLine & { question?: number; open?: boolean }>;
}

export interface ChatActions {
  look: () => ChatState | undefined;
  messages: (chat: string) => MessageRow[];
  answer: (question: number, text: string) => string;
  toPlanner: (text: string) => string;
  /** Write to a check; `start` runs one that ended. Returns what to say about it. */
  toCheck: (cell: number, text: string, start: boolean) => string;
  toValidator: (chat: string, text: string) => string;
}

interface Tab {
  chat: string;
  cell?: CellRow;
  label: string;
  running: boolean;
}

const MINUTE = 60_000;
/** Opens the chats. Not a key that Pi uses itself. */
export const CHAT_KEY = process.platform === "win32" ? "alt+w" : "ctrl+q";

/** Follow the chats of a hunt and write in them: the planner with its questions, and every worker. */
export class ChatScreen implements Component, Focusable {
  private tui: TUI;
  private theme: Theme;
  private act: ChatActions;
  private done: () => void;
  private state: ChatState | undefined;
  private chat: string;
  private lines: ChatLine[] = [];
  private at = 0;
  private live = "";
  private waiting: MessageRow[] = [];
  private blocks = new Map<string, string[]>();
  /** Lines above the newest one; 0 follows the chat. */
  private up = 0;
  private open = false;
  private input = new Input();
  private drafts = new Map<string, string>();
  /** Which open question the next line answers; the one after the last is a plain note to the planner. */
  private question = 0;
  private says = "";
  /** The text of a message to a check that ended, until it is confirmed. */
  private sure = "";
  private kept = new Set<string>();
  private timers: Array<ReturnType<typeof setInterval>> = [];
  private _focused = true;
  /** What a click meets: the tabs by column, and the question each line of the body belongs to. */
  private tabAt: Array<{ from: number; to: number; chat: string }> = [];
  private questionAt: Array<number | undefined> = [];

  constructor(tui: TUI, theme: Theme, act: ChatActions, done: () => void, first?: string, question?: number) {
    this.tui = tui;
    this.theme = theme;
    this.act = act;
    this.done = done;
    this.state = act.look();
    const running = this.state?.cells.find((c) => c.state === "running");
    this.chat = first ?? (this.state?.questions.length || !running ? PLANNER : chatOf(running.id));
    if (question) this.question = Math.max(0, this.state?.questions.findIndex((q) => q.id === question) ?? 0);
    this.kept.add(this.chat);
    this.input.focused = true;
    this.input.onSubmit = (t) => this.send(t);
    this.read();
    this.timers.push(
      setInterval(() => {
        if (this.read()) this.tui.requestRender();
      }, 400),
      setInterval(() => {
        const asked = this.state?.questions[this.question]?.id;
        this.state = this.act.look();
        // Keep on the same question when another one was answered elsewhere.
        const now = this.state?.questions.findIndex((q) => q.id === asked) ?? -1;
        if (now >= 0) this.question = now;
        this.tui.requestRender();
      }, 2000),
    );
  }

  get focused(): boolean {
    return this._focused;
  }
  set focused(v: boolean) {
    this._focused = v;
    this.input.focused = v;
  }

  dispose(): void {
    for (const t of this.timers) clearInterval(t);
  }

  invalidate(): void {
    this.blocks.clear();
    this.input.invalidate();
  }

  /** True when something new is there. */
  private read(): boolean {
    if (this.chat === PLANNER || !this.state) return false;
    const r = readChat(this.state.runId, this.chat, this.at);
    const waiting = this.act.messages(this.chat).filter((m) => m.state === "waiting");
    const changed = r.lines.length > 0 || r.live !== this.live || waiting.length !== this.waiting.length;
    this.lines.push(...r.lines);
    this.at = r.to;
    this.live = r.live;
    this.waiting = waiting;
    return changed;
  }

  private tabs(): Tab[] {
    const s = this.state;
    const out: Tab[] = [{ chat: PLANNER, label: `Planner${s?.questions.length ? ` (${s.questions.length} question${s.questions.length > 1 ? "s" : ""})` : ""}`, running: false }];
    for (const c of s?.cells ?? []) {
      const chat = chatOf(c.id);
      if (c.state === "running") this.kept.add(chat);
      if (this.kept.has(chat)) out.push({ chat, cell: c, label: `#${c.id} ${c.cls}`, running: c.state === "running" });
      const check = `validate-${c.id}`;
      const busy = Boolean(s?.validating.includes(c.id));
      if (busy) this.kept.add(check);
      if (this.kept.has(check)) out.push({ chat: check, cell: c, label: `#${c.id} validator`, running: busy });
    }
    return out;
  }

  private go(chat: string): void {
    if (chat === this.chat) return;
    this.drafts.set(this.chat, this.input.getValue());
    this.chat = chat;
    this.input.setValue(this.drafts.get(chat) ?? "");
    this.lines = [];
    this.at = 0;
    this.live = "";
    this.waiting = [];
    this.blocks.clear();
    this.up = 0;
    this.says = "";
    this.sure = "";
    this.read();
  }

  private send(raw: string): void {
    const text = raw.trim();
    if (!text || !this.state) return;
    const tab = this.tabs().find((t) => t.chat === this.chat);
    try {
      if (this.chat === PLANNER) {
        const q = this.state.questions[this.question];
        this.says = q ? this.act.answer(q.id, text) : this.act.toPlanner(text);
        this.state = this.act.look();
        this.question = Math.max(0, Math.min(this.question, (this.state?.questions.length ?? 1) - 1));
      } else if (this.chat.startsWith("validate-")) {
        if (!tab?.running) {
          this.says = "This validator has ended. Write to the worker of the check instead.";
          return;
        }
        this.says = this.act.toValidator(this.chat, text);
      } else {
        const cell = tab?.cell;
        if (!cell) return;
        if (cell.state !== "running" && this.sure !== text) {
          this.sure = text;
          this.says = this.state.live ? "This check is not running. Enter again: it goes on with your message in the next round." : `This check is not running. Enter again: it starts now with your message and sends real requests to ${cell.host}.`;
          return;
        }
        this.says = this.act.toCheck(cell.id, text, cell.state !== "running" && !this.state.live);
        this.state = this.act.look();
      }
      this.sure = "";
      this.input.setValue("");
      this.up = 0;
      this.read();
    } catch (e) {
      this.says = e instanceof Error ? e.message : String(e);
    }
  }

  private block(l: ChatLine & { question?: number; open?: boolean }, key: string, w: number): string[] {
    const id = `${key}/${w}/${this.open ? 1 : 0}/${l.open ? 1 : 0}`;
    const have = this.blocks.get(id);
    if (have) return have;
    const t = this.theme;
    const wrap = (s: string, width = w): string[] => s.split("\n").flatMap((x) => (x ? wrapTextWithAnsi(x, width) : [""]));
    const pad = (ls: string[]): string[] => ls.map((x) => `  ${x}`);
    const few = (ls: string[], n: number): string[] => (ls.length > n ? [...ls.slice(0, n), t.fg("dim", `… ${ls.length - n} more lines`)] : ls);
    let out: string[];
    const text = plain(l.text);
    switch (l.kind) {
      case "say":
        out = ["", t.fg("accent", t.bold(this.chat === PLANNER ? "Planner" : this.chat.startsWith("validate-") ? "Validator" : "Worker")) + t.fg("dim", `  ${clock(l.at)}`), ...new Markdown(text.trim(), 2, 0, getMarkdownTheme()).render(w)];
        break;
      case "you":
        out = ["", `${t.fg("success", t.bold("You"))}${t.fg("dim", `  ${l.question ? `answer to #${l.question}` : clock(l.at)}`)}`, ...pad(wrap(text, w - 2))];
        break;
      case "think":
        out = this.open ? ["", ...pad(wrap(text, w - 2).map((x) => t.fg("dim", x)))] : [truncateToWidth(`  ${t.fg("dim", `thinking: ${oneLine(text)}`)}`, w, "…")];
        break;
      case "tool":
        out = this.open ? [`  ${t.fg("accent", `> ${l.tool}`)}`, ...pad(few(wrap(text, w - 4), 60)).map((x) => t.fg("muted", x))] : [truncateToWidth(`  ${t.fg("accent", `> ${l.tool}`)} ${t.fg("muted", brief(text))}`, w, "…")];
        break;
      case "result":
        out = this.open ? pad(few(wrap(text, w - 4), 60)).map((x) => t.fg(l.failed ? "error" : "dim", x)) : [truncateToWidth(`    ${t.fg(l.failed ? "error" : "dim", oneLine(text).slice(0, 400) || "done")}`, w, "…")];
        break;
      case "note":
        out = l.question
          ? ["", `${t.fg(l.open ? "warning" : "muted", t.bold(`Question #${l.question}`))}${l.open ? t.fg("warning", "  waits for you") : ""}`, ...pad(wrap(text, w - 2))]
          : [`  ${t.fg("dim", oneLine(text))}`];
        break;
      case "start":
        out = ["", t.fg("dim", "─".repeat(Math.min(w, 40))), ...wrap(text).map((x) => t.fg("muted", x))];
        break;
      default:
        out = ["", ...wrap(`${t.bold("Ended")}  ${text}`)];
    }
    this.blocks.set(id, out);
    return out;
  }

  render(width: number): string[] {
    const t = this.theme;
    const w = Math.max(20, width);
    const cut = (s: string) => truncateToWidth(s, width, "…");
    const s = this.state;
    if (!s) return [cut(t.fg("muted", "No run yet. Close with esc and type /hunt-new."))];
    const tabs = this.tabs();
    const tab = tabs.find((x) => x.chat === this.chat) ?? tabs[0];
    const planner = this.chat === PLANNER;
    const q = planner ? s.questions[this.question] : undefined;

    const all: string[] = [];
    const owner: Array<number | undefined> = [];
    if (planner) {
      s.planner.forEach((l, i) => {
        all.push(...this.block(l, `p${i}-${l.at}`, w));
        while (owner.length < all.length) owner.push(l.open ? l.question : undefined);
      });
      if (!s.planner.length) all.push("", t.fg("muted", "The planner has not worked on this hunt yet. What you write here reaches it in its first round."));
    } else {
      this.lines.forEach((l, i) => all.push(...this.block(l, String(i), w)));
      if (!this.lines.length) all.push("", t.fg("muted", tab.cell?.summary ? plain(tab.cell.summary) : "Nothing here yet."));
      if (this.live) all.push("", t.fg("accent", t.bold("Worker")) + t.fg("dim", "  writing"), ...plain(this.live).split("\n").slice(-30).flatMap((x) => (x ? wrapTextWithAnsi(x, w - 2) : [""])).map((x) => `  ${x}`));
      for (const m of this.waiting) all.push("", `${t.fg("success", t.bold("You"))}${t.fg("warning", tab.running ? "  not read yet, the worker sees it at its next step" : "  waits until the check goes on")}`, ...wrapTextWithAnsi(plain(m.text).replace(/\n/g, " "), w - 2).map((x) => `  ${x}`));
    }

    // Around it: title, tabs, a line; then what was said back, the input and the keys.
    const asks = q ? [t.fg("warning", `Question ${this.question + 1} of ${s.questions.length}: type your answer and press enter`)] : planner ? [t.fg("muted", s.questions.length ? "A note to the planner, not an answer" : "Write to the planner, for example what to look at next")] : [];
    const said = this.says ? wrapTextWithAnsi(t.fg("warning", plain(this.says).replace(/\n/g, "  ")), w).slice(0, 4) : [];
    const height = Math.max(6, this.tui.terminal.rows - 13 - said.length);
    this.up = Math.max(0, Math.min(this.up, all.length - height));
    const end = all.length - this.up;
    const body = all.slice(Math.max(0, end - height), end).map(cut);
    this.questionAt = owner.slice(Math.max(0, end - height), end);
    while (body.length < height) body.push("");

    const names = tabs.map((x) => (x === tab ? t.fg("accent", t.bold(`[${x.label}]`)) : t.fg(x.running ? "text" : "muted", ` ${x.label} `)));
    // The open tab is always in sight, also with many workers.
    const from = Math.max(0, tabs.indexOf(tab) - 2);
    this.tabAt = [];
    let col = from ? 2 : 0;
    names.slice(from).forEach((x, i) => {
      this.tabAt.push({ from: col, to: col + visibleWidth(x), chat: tabs[from + i].chat });
      col += visibleWidth(x) + 1;
    });
    const c = tab.cell;
    const about = planner ? t.fg("muted", s.live ? "It reads what you write in its next round." : "The hunt does not run; it reads what you write when it starts again.") : `${t.fg("muted", `${c?.host ?? ""}  ${oneLine(c?.feature)}`)}  ${tab.running ? t.fg("success", `working${c?.started_at && !this.chat.startsWith("validate-") ? ` for ${Math.max(0, Math.round((Date.now() - Date.parse(c.started_at)) / MINUTE))} min` : ""}`) : t.fg("muted", `${(c?.verdict ?? c?.state ?? "").replace("_", " ")}${c?.state === "parked" && c.note ? `: ${oneLine(c.note)}` : ""}`)}`;
    const keys = [`enter send`, "tab next chat", planner && s.questions.length ? q && this.question === s.questions.length - 1 ? "ctrl+n write to the planner instead" : "ctrl+n next question" : "", "up/down scroll", planner ? "" : this.open ? "ctrl+o less" : "ctrl+o all details", "esc close"].filter(Boolean).join("   ");
    return [
      cut(`${t.fg("accent", t.bold(s.title))}  ${about}`),
      cut(`${from ? t.fg("dim", "… ") : ""}${names.slice(from).join(" ")}`),
      t.fg("dim", "─".repeat(width)),
      ...body,
      cut(this.up ? t.fg("dim", `── ${this.up} newer lines below ──`) : t.fg("dim", "─".repeat(width))),
      ...said,
      ...asks.map(cut),
      ...this.input.render(width),
      cut(t.fg("dim", keys)),
    ];
  }

  handleMouse(e: TuiMouseEvent): TuiMouseEventResult | undefined {
    if (e.type === "wheel") this.up = Math.max(0, this.up - Math.round(e.wheelDelta ?? 0));
    else if (e.type === "click" && e.button === "left") {
      const hit = e.y === 1 ? this.tabAt.find((t) => e.x >= t.from && e.x < t.to) : undefined;
      const q = this.chat === PLANNER ? this.questionAt[e.y - 3] : undefined;
      if (hit) this.go(hit.chat);
      else if (q) this.question = Math.max(0, this.state?.questions.findIndex((x) => x.id === q) ?? 0);
    } else return undefined;
    this.tui.requestRender();
    return { handled: true };
  }

  handleInput(data: string): void {
    const tabs = this.tabs();
    const step = (n: number) => this.go(tabs[(Math.max(0, tabs.findIndex((x) => x.chat === this.chat)) + n + tabs.length) % tabs.length].chat);
    if (matchesKey(data, "escape") || matchesKey(data, "ctrl+c")) return this.done();
    if (matchesKey(data, "tab")) step(1);
    else if (matchesKey(data, "shift+tab")) step(-1);
    else if (matchesKey(data, "up")) this.up += 2;
    else if (matchesKey(data, "down")) this.up -= 2;
    else if (matchesKey(data, "pageUp")) this.up += 20;
    else if (matchesKey(data, "pageDown")) this.up -= 20;
    else if (matchesKey(data, "ctrl+o")) this.open = !this.open;
    else if (matchesKey(data, "ctrl+n") && this.chat === PLANNER) this.question = (this.question + 1) % ((this.state?.questions.length ?? 0) + 1);
    else {
      this.says = this.sure ? this.says : "";
      this.input.handleInput(data);
    }
    this.up = Math.max(0, this.up);
    this.tui.requestRender();
  }
}

const clock = (at: string): string => {
  const d = new Date(at);
  return Number.isNaN(d.getTime()) ? "" : d.toTimeString().slice(0, 5);
};

/** The arguments of a tool call in one line: method and address first. */
function brief(json: string): string {
  try {
    const a = JSON.parse(json) as Record<string, unknown>;
    const first = [a.method, a.action, a.url, a.purpose, a.query, a.name, a.path, a.host].filter((x) => typeof x === "string" && x).map(String);
    return oneLine(first.length ? first.join(" ") : json).slice(0, 400);
  } catch {
    return oneLine(json).slice(0, 400);
  }
}

export interface Asked {
  hunt: string;
  id: number;
  question: string;
  /** When it was asked, and whether its hunt still runs. */
  asked?: string;
}

/** Open questions, one after the other, in place of the editor: type the answer, press enter. */
export class QuestionBox implements Component, Focusable {
  private tui: TUI;
  private theme: Theme;
  private list: Asked[];
  private answer: (q: Asked, text: string) => string;
  private done: () => void;
  private at = 0;
  private says = "";
  private input = new Input();
  private _focused = true;

  constructor(tui: TUI, theme: Theme, list: Asked[], answer: (q: Asked, text: string) => string, done: () => void) {
    this.tui = tui;
    this.theme = theme;
    this.list = [...list];
    this.answer = answer;
    this.done = done;
    this.input.focused = true;
    this.input.onSubmit = (raw) => {
      const text = raw.trim();
      const q = this.list[this.at];
      if (!text || !q) return;
      this.says = this.answer(q, text);
      this.list.splice(this.at, 1);
      this.input.setValue("");
      if (!this.list.length) return this.done();
      this.at %= this.list.length;
    };
  }

  get focused(): boolean {
    return this._focused;
  }
  set focused(v: boolean) {
    this._focused = v;
    this.input.focused = v;
  }

  invalidate(): void {
    this.input.invalidate();
  }

  render(width: number): string[] {
    const t = this.theme;
    const q = this.list[this.at];
    if (!q) return [];
    const cut = (s: string) => truncateToWidth(s, width, "…");
    const text = wrapTextWithAnsi(oneLine(q.question), Math.max(20, width - 2));
    const room = Math.max(4, this.tui.terminal.rows - 16);
    return [
      t.fg("warning", "─".repeat(width)),
      ...(this.says ? wrapTextWithAnsi(t.fg("success", plain(this.says).replace(/\n/g, "  ")), width).slice(0, 3) : []),
      cut(`${t.fg("warning", t.bold(`${q.hunt} asks`))}${t.fg("dim", `  question #${q.id}${this.list.length > 1 ? `, ${this.at + 1} of ${this.list.length}` : ""}${q.asked ? `, ${q.asked}` : ""}`)}`),
      ...text.slice(0, room).map((x) => `  ${x}`),
      ...(text.length > room ? [t.fg("dim", `  … ${CHAT_KEY} shows all of it`)] : []),
      "",
      ...this.input.render(width),
      cut(t.fg("dim", `enter send${this.list.length > 1 ? "   tab next question" : ""}   esc later (${CHAT_KEY} opens them again, or click the line above)`)),
    ];
  }

  handleInput(data: string): void {
    if (matchesKey(data, "escape") || matchesKey(data, "ctrl+c")) return this.done();
    if (matchesKey(data, "tab")) this.at = (this.at + 1) % this.list.length;
    else this.input.handleInput(data);
    this.tui.requestRender();
  }
}

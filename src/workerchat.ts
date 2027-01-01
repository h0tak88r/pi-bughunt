import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { AgentSessionEvent } from "@earendil-works/pi-coding-agent";
import { addForbidden, getCell, getRun, hostsNamed, listBlockers, listRounds, reopenCell, unparkCell } from "./ledger.ts";
import { readRulings, rulingsText } from "./rulings.ts";
import { runDir } from "./runs.ts";

/**
 * The chats of a hunt. A worker writes down what it says and does while it works (one JSON line each), so
 * any terminal can follow it. What the operator writes goes through the ledger: the worker reads it at its
 * next step, without losing what it did so far.
 */
export const PLANNER = "planner";
export const chatOf = (cellId: number | string): string => `cell-${cellId}`;
export const validatorChatOf = (cellId: number | string): string => `validate-${cellId}`;

export type ChatKind = "start" | "task" | "say" | "think" | "tool" | "result" | "you" | "note" | "end";

export interface ChatLine {
  at: string;
  kind: ChatKind;
  text: string;
  /** Name of the tool of a call or a result. */
  tool?: string;
  failed?: boolean;
  /** Number of the operator's message in the ledger. */
  message?: number;
}

const CAP = 12_000;
const cut = (s: string, n = CAP): string => (s.length > n ? `${s.slice(0, n)}\n… ${s.length - n} more characters` : s);

export function chatDir(runId: number): string {
  return path.join(runDir(runId), "chat");
}
export const chatFile = (runId: number, chat: string): string => path.join(chatDir(runId), `${chat}.jsonl`);
const liveFile = (runId: number, chat: string): string => path.join(chatDir(runId), `${chat}.live`);

interface Part {
  type?: string;
  text?: string;
  thinking?: string;
}
const textOf = (content: unknown, type: "text" | "thinking" = "text"): string =>
  typeof content === "string" ? (type === "text" ? content : "") : Array.isArray(content) ? (content as Part[]).filter((p) => p.type === type).map((p) => (type === "text" ? p.text : p.thinking) ?? "").join("\n").trim() : "";

/** Writes one chat. A disk that is full or a folder that is gone must never stop a check. */
export class ChatLog {
  private live = "";
  private shown = 0;
  /** Called with every message from outside that the model has now read. */
  onRead?: (text: string) => void;

  private runId: number;
  private chat: string;

  constructor(runId: number, chat: string) {
    this.runId = runId;
    this.chat = chat;
    try {
      fs.mkdirSync(chatDir(runId), { recursive: true });
    } catch {
      /* no chat then */
    }
  }

  add(kind: ChatKind, text: string, more: Partial<ChatLine> = {}): void {
    try {
      fs.appendFileSync(chatFile(this.runId, this.chat), `${JSON.stringify({ at: new Date().toISOString(), kind, text: cut(text), ...more })}\n`, { mode: 0o600 });
    } catch {
      /* see above */
    }
  }

  private show(text: string, force = false): void {
    if (text === this.live || (!force && Date.now() - this.shown < 400)) return;
    this.live = text;
    this.shown = Date.now();
    try {
      if (text) fs.writeFileSync(liveFile(this.runId, this.chat), cut(text), { mode: 0o600 });
      else fs.rmSync(liveFile(this.runId, this.chat), { force: true });
    } catch {
      /* see above */
    }
  }

  event(e: AgentSessionEvent): void {
    if (e.type === "message_update" && e.message.role === "assistant") this.show(textOf(e.message.content) || textOf(e.message.content, "thinking"));
    else if (e.type === "message_end") {
      if (e.message.role === "assistant") {
        this.show("", true);
        const think = textOf(e.message.content, "thinking");
        const say = textOf(e.message.content);
        if (think) this.add("think", think);
        if (say) this.add("say", say);
        const wrong = (e.message as { errorMessage?: string }).errorMessage;
        if (wrong) this.add("note", `The model failed: ${wrong.slice(0, 300)}`);
      } else if (e.message.role === "user") this.onRead?.(textOf(e.message.content));
    } else if (e.type === "tool_execution_start") this.add("tool", JSON.stringify(e.args ?? {}), { tool: e.toolName });
    else if (e.type === "tool_execution_end") this.add("result", textOf((e.result as { content?: unknown })?.content), { tool: e.toolName, ...(e.isError ? { failed: true } : {}) });
  }

  end(text: string): void {
    this.show("", true);
    this.add("end", text);
  }
}

/** The chat as far as it is written. `from` is the byte position of the last read. */
export function readChat(runId: number, chat: string, from = 0): { lines: ChatLine[]; to: number; live: string } {
  const lines: ChatLine[] = [];
  let to = from;
  try {
    const fd = fs.openSync(chatFile(runId, chat), "r");
    try {
      const size = fs.fstatSync(fd).size;
      const buf = Buffer.alloc(Math.max(0, size - from));
      fs.readSync(fd, buf, 0, buf.length, from);
      const end = buf.lastIndexOf(10) + 1;
      to = from + end;
      for (const l of buf.subarray(0, end).toString("utf8").split("\n")) {
        try {
          if (l) lines.push(JSON.parse(l) as ChatLine);
        } catch {
          /* a line that was cut off */
        }
      }
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    /* no chat yet */
  }
  let live = "";
  try {
    live = fs.readFileSync(liveFile(runId, chat), "utf8");
  } catch {
    /* nothing is being written */
  }
  return { lines, to, live };
}

export const hasChat = (runId: number, chat: string): boolean => fs.existsSync(chatFile(runId, chat));

export interface MessageRow {
  id: number;
  run_id: number;
  chat: string;
  text: string;
  /** waiting until a worker takes it, then read. */
  state: "waiting" | "read";
  created_at: string;
}

/** What an address in a message of the operator rules out counts for the whole run, like in an answer. */
function forbidFromText(db: DatabaseSync, runId: number, chat: string, text: string): string {
  const cell = getCell(db, Number(/(\d+)$/.exec(chat)?.[1] ?? 0));
  const run = getRun(db, runId);
  const about = [...new Set([...(cell ? [cell.host.toLowerCase()] : []), ...hostsNamed(run, text)])];
  const r = readRulings(text, { named: about.length === 1 ? about[0] : undefined, inScope: (h) => hostsNamed(run, h).length > 0 });
  for (const b of r.bans) addForbidden(db, runId, b, `you, in the chat ${chat}`);
  return rulingsText({ bans: r.bans, unclear: [] });
}

/** Returns what the operator should know about it, if anything. */
export function writeTo(db: DatabaseSync, runId: number, chat: string, text: string): { id: number; note: string } {
  const t = text.trim();
  if (!t) throw new Error("the message is empty");
  const id = Number(db.prepare("INSERT INTO messages (run_id, chat, text, state, created_at) VALUES (?, ?, ?, 'waiting', ?)").run(runId, chat, t, new Date().toISOString()).lastInsertRowid);
  return { id, note: forbidFromText(db, runId, chat, t) };
}

/** Write to the worker of a check. One that ended is put back in the queue, and goes on from where it was. */
export function writeToCheck(db: DatabaseSync, runId: number, cellId: number, text: string): { note: string; ended: boolean } {
  const cell = getCell(db, cellId);
  if (!cell || cell.run_id !== runId) throw new Error(`there is no check #${cellId} in this hunt`);
  const { note } = writeTo(db, runId, chatOf(cellId), text);
  if (cell.state === "parked") unparkCell(db, cellId);
  else if (cell.state !== "running" && cell.state !== "queued") reopenCell(db, cellId);
  return { note, ended: cell.state !== "running" };
}

export function messagesFor(db: DatabaseSync, runId: number, chat: string, state?: MessageRow["state"]): MessageRow[] {
  return db.prepare(`SELECT * FROM messages WHERE run_id = ? AND chat = ?${state ? " AND state = ?" : ""} ORDER BY id`).all(...[runId, chat, ...(state ? [state] : [])]) as unknown as MessageRow[];
}

export function markRead(db: DatabaseSync, id: number): void {
  db.prepare("UPDATE messages SET state = 'read' WHERE id = ?").run(id);
}

/** Checks that ended and were written to since: they go first in the next round. */
export function writtenTo(db: DatabaseSync, runId: number): number[] {
  return (db.prepare("SELECT DISTINCT c.id FROM cells c JOIN messages m ON m.run_id = c.run_id AND m.chat = 'cell-' || c.id WHERE c.run_id = ? AND m.state = 'waiting' AND c.state IN ('queued', 'parked') ORDER BY c.id").all(runId) as Array<{ id: number }>).map((r) => r.id);
}

/** What the worker reads. It says who writes, and that the rules stay as they are. */
export function operatorWords(text: string, more = 0): string {
  return `[The operator of this hunt writes to you in the chat]\n${text}\n\n[First answer them in a few plain sentences. Then do what they ask, within the scope and the rules, which code enforces and which stay as they are, and go on with the check.${more ? ` You may use ${more} more requests for it.` : ""} Your final answer still ends with the VERDICT lines.]`;
}

export const GO_ON = "[The operator has not written again. Go on with the check where you were, and end with your final answer and its VERDICT lines.]";

/** The planner's side as a chat: what it thought, what it asked, and what the operator said. */
export function plannerLines(db: DatabaseSync, runId: number): Array<ChatLine & { question?: number; open?: boolean }> {
  const out: Array<ChatLine & { question?: number; open?: boolean }> = [];
  for (const r of listRounds(db, runId, "plan")) {
    try {
      const a = JSON.parse(r.answer_json) as { assessment?: string; cells?: Array<{ cell_id: number; why: string }> };
      const picked = (a.cells ?? []).map((c) => `#${c.cell_id} ${String(c.why ?? "").replace(/\s+/g, " ").slice(0, 160)}`).join("\n");
      out.push({ at: r.created_at, kind: "say", text: `${a.assessment ?? ""}${picked ? `\n\nPicked:\n${picked}` : ""}` });
    } catch {
      /* not an answer */
    }
  }
  for (const b of listBlockers(db, runId)) {
    out.push({ at: b.created_at, kind: "note", text: String(b.question ?? ""), question: b.id, open: b.status === "open" });
    if (b.answer) out.push({ at: b.created_at, kind: "you", text: b.answer, question: b.id });
  }
  for (const m of messagesFor(db, runId, PLANNER)) out.push({ at: m.created_at, kind: "you", text: m.text, message: m.id });
  // Open questions stand at the end, where the next thing to type is.
  const open = (l: { open?: boolean }): number => (l.open ? 1 : 0);
  return out.map((l, i) => ({ l, i })).sort((a, b) => open(a.l) - open(b.l) || a.l.at.localeCompare(b.l.at) || a.i - b.i).map((x) => x.l);
}

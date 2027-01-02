import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { banText, readRulings, type Ban, type Rulings } from "./rulings.ts";
import { dbPath, hostMatches, normalizeHost, type Allowance } from "./scope.ts";
import { matchDupRule, reconcileDuplicates } from "./dedup.ts";
import { spendAsked, takeSpendAnswer } from "./spend.ts";

export type CellState = "queued" | "running" | "done" | "failed" | "dup" | "parked";
export type CellVerdict = "confirmed" | "not_confirmed" | "blocked" | "partial";

export interface RunRow {
  id: number;
  target: string;
  program: string;
  goal: string;
  brief_path: string;
  scope_json: string;
  created_at: string;
  ended_at: string | null;
  status: string;
  /** Why nothing works on it now: "rounds used up", "stopped by the operator" and so on. */
  why?: string | null;
}

export interface HostRow {
  run_id: number;
  host: string;
  ip: string | null;
  status: "live" | "blocked" | "dead";
  tech: string | null;
  notes: string | null;
}

export interface FeatureRow {
  id: number;
  run_id: number;
  host: string;
  name: string;
  endpoint: string | null;
  method: string | null;
  auth: string | null;
  about: string | null;
  /** Set by the recon agent: what the page is, the bug classes that fit, its place in the order, or why it is left out. */
  kind?: string | null;
  classes?: string | null;
  rank?: number | null;
  skip?: string | null;
}

export interface CellRow {
  id: number;
  run_id: number;
  host: string;
  feature: string;
  cls: string;
  hint: string | null;
  state: CellState;
  verdict: CellVerdict | null;
  evidence_path: string | null;
  worker: string | null;
  session_id: string | null;
  /** Why the cell is parked. */
  note?: string | null;
  /** What the worker was missing to finish. */
  need?: string | null;
  /** JSON of what the planner allowed this cell. */
  allow?: string | null;
  /** What the worker does right now, for the live view. */
  doing?: string | null;
  /** How often a blocked cell was given another try. */
  tries?: number | null;
  /** What the worker proved, ruled out or was stopped by, in one sentence. */
  summary?: string | null;
  severity?: string | null;
  /** JSON list: other things the worker saw and did not test. */
  leads?: string | null;
  /** Why it ended early, when that was not the worker's choice. */
  stop?: "timeout" | "paused" | null;
  started_at: string | null;
  ended_at: string | null;
  /** The specialist the planner named (roles.ts); empty: the class decides. */
  role?: string | null;
}

export interface FindingRow {
  id: number;
  run_id: number;
  cell_id: number | null;
  host: string | null;
  title: string | null;
  severity: string | null;
  summary: string | null;
  evidence_path: string | null;
  validator_state: string | null;
  report_state: string | null;
}

export interface RoundRow {
  id: number;
  run_id: number;
  kind: "plan" | "dream";
  prompt_ref: string | null;
  answer_json: string;
  created_at: string;
}

export interface BlockerRow {
  id: number;
  run_id: number;
  cell_id: number | null;
  kind: string | null;
  question: string | null;
  status: string | null;
  answer: string | null;
  created_at: string;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  program TEXT,
  goal TEXT,
  brief_path TEXT,
  scope_json TEXT,
  created_at TEXT NOT NULL,
  ended_at TEXT,
  status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS hosts (
  run_id INTEGER NOT NULL,
  host TEXT NOT NULL,
  ip TEXT,
  status TEXT NOT NULL DEFAULT 'blocked',
  tech TEXT,
  notes TEXT,
  PRIMARY KEY (run_id, host)
);
CREATE TABLE IF NOT EXISTS features (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  host TEXT NOT NULL,
  name TEXT NOT NULL,
  endpoint TEXT,
  method TEXT,
  auth TEXT,
  about TEXT,
  UNIQUE (run_id, host, name, endpoint, method)
);
CREATE TABLE IF NOT EXISTS cells (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  host TEXT NOT NULL,
  feature TEXT NOT NULL,
  cls TEXT NOT NULL,
  hint TEXT,
  state TEXT NOT NULL DEFAULT 'queued',
  verdict TEXT,
  evidence_path TEXT,
  worker TEXT,
  session_id TEXT,
  started_at TEXT,
  ended_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  cell_id INTEGER,
  host TEXT,
  title TEXT,
  severity TEXT,
  summary TEXT,
  evidence_path TEXT,
  validator_state TEXT,
  report_state TEXT
);
CREATE TABLE IF NOT EXISTS rounds (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  prompt_ref TEXT,
  answer_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blockers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  cell_id INTEGER,
  kind TEXT,
  question TEXT,
  status TEXT,
  answer TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dup_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host_glob TEXT NOT NULL,
  cls TEXT NOT NULL,
  feature_glob TEXT,
  report_ref TEXT,
  reason TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS known_findings (
  id INTEGER PRIMARY KEY,
  program TEXT NOT NULL,
  host TEXT,
  cls TEXT,
  title TEXT,
  status TEXT,
  severity TEXT,
  endpoints TEXT NOT NULL DEFAULT '[]',
  mentions TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  host TEXT NOT NULL,
  ids TEXT NOT NULL,
  cell_id INTEGER,
  reason TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS blind_payloads (
  payload_id TEXT PRIMARY KEY,
  run_id INTEGER NOT NULL,
  cell_id INTEGER,
  host TEXT NOT NULL,
  places TEXT NOT NULL DEFAULT '[]',
  hits INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_log (
  kind TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  synced_at TEXT NOT NULL,
  PRIMARY KEY (kind, ref_id)
);
CREATE TABLE IF NOT EXISTS usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  cell_id INTEGER,
  role TEXT NOT NULL,
  model TEXT,
  tokens_in INTEGER NOT NULL DEFAULT 0,
  tokens_cached INTEGER NOT NULL DEFAULT 0,
  tokens_out INTEGER NOT NULL DEFAULT 0,
  cost REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  chat TEXT NOT NULL,
  text TEXT NOT NULL,
  state TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS team (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  from_cell INTEGER NOT NULL,
  to_whom TEXT NOT NULL,
  text TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS retests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  finding_id INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  summary TEXT,
  answer_path TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cells_run_state ON cells(run_id, state);
CREATE INDEX IF NOT EXISTS idx_hosts_run_status ON hosts(run_id, status);
`;

export function nowIso(): string {
  return new Date().toISOString();
}

export function openDb(file: string = dbPath()): DatabaseSync {
  const target = path.resolve(file);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const db = new DatabaseSync(target);
  db.exec("PRAGMA busy_timeout = 15000;");
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec(SCHEMA);
  const have = new Set((db.prepare("PRAGMA table_info(cells)").all() as Array<{ name: string }>).map((c) => c.name));
  for (const [name, type] of [["note", "TEXT"], ["need", "TEXT"], ["allow", "TEXT"], ["doing", "TEXT"], ["tries", "INTEGER DEFAULT 0"], ["summary", "TEXT"], ["severity", "TEXT"], ["leads", "TEXT"], ["stop", "TEXT"], ["role", "TEXT"]]) {
    if (!have.has(name)) db.exec(`ALTER TABLE cells ADD COLUMN ${name} ${type}`);
  }
  const cols = new Set((db.prepare("PRAGMA table_info(features)").all() as Array<{ name: string }>).map((c) => c.name));
  for (const [name, type] of [["kind", "TEXT"], ["classes", "TEXT"], ["rank", "INTEGER"], ["skip", "TEXT"]]) if (!cols.has(name)) db.exec(`ALTER TABLE features ADD COLUMN ${name} ${type}`);
  const runCols = new Set((db.prepare("PRAGMA table_info(runs)").all() as Array<{ name: string }>).map((c) => c.name));
  if (!runCols.has("why")) db.exec("ALTER TABLE runs ADD COLUMN why TEXT");
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'forbidden'").get()) makeForbidden(db);
  try {
    reconcileDuplicates(db);
  } catch {
    /* this is best effort; never block opening the ledger */
  }
  return db;
}

function asNumber(v: unknown): number {
  return typeof v === "bigint" ? Number(v) : Number(v ?? 0);
}

export function createRun(
  db: DatabaseSync,
  input: { target: string; program?: string; goal?: string; brief_path?: string; scope_json?: string },
): number {
  const res = db
    .prepare("INSERT INTO runs (target, program, goal, brief_path, scope_json, created_at, status) VALUES (?, ?, ?, ?, ?, ?, 'active')")
    .run(input.target, input.program ?? input.target, input.goal ?? "", input.brief_path ?? "", input.scope_json ?? "{}", nowIso());
  return asNumber(res.lastInsertRowid);
}

export function latestRun(db: DatabaseSync, target?: string): RunRow | undefined {
  if (target) {
    return db.prepare("SELECT * FROM runs WHERE target = ? ORDER BY id DESC LIMIT 1").get(target) as RunRow | undefined;
  }
  return db.prepare("SELECT * FROM runs ORDER BY id DESC LIMIT 1").get() as RunRow | undefined;
}

export function getRun(db: DatabaseSync, id: number): RunRow | undefined {
  return db.prepare("SELECT * FROM runs WHERE id = ?").get(id) as RunRow | undefined;
}

export function listRuns(db: DatabaseSync): RunRow[] {
  return db.prepare("SELECT * FROM runs ORDER BY id").all() as unknown as RunRow[];
}

export const RUN_TABLES = ["hosts", "features", "cells", "findings", "rounds", "blockers", "approvals", "forbidden", "messages", "blind_payloads", "usage", "team", "retests"];

/** Class of a check that builds more impact out of a bug; any kind of proof fits it. */
export const ESCALATION = "escalation";

/** Remove a run and every row that belongs to it. The files of the run are left to the caller. */
export function deleteRun(db: DatabaseSync, id: number): Record<string, number> {
  const removed: Record<string, number> = {};
  db.exec("BEGIN IMMEDIATE");
  try {
    for (const t of RUN_TABLES) {
      const res = db.prepare(`DELETE FROM ${t} WHERE run_id = ?`).run(id);
      removed[t] = Number(res.changes ?? 0);
    }
    const res = db.prepare("DELETE FROM runs WHERE id = ?").run(id);
    removed.runs = Number(res.changes ?? 0);
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
  return removed;
}

export function updateRunStatus(db: DatabaseSync, id: number, status: string, ended = false): void {
  db.prepare("UPDATE runs SET status = ?, ended_at = CASE WHEN ? = 1 THEN ? ELSE ended_at END WHERE id = ?").run(status, ended ? 1 : 0, nowIso(), id);
}

export function setBrief(db: DatabaseSync, runId: number, file: string): void {
  db.prepare("UPDATE runs SET brief_path = ? WHERE id = ?").run(file, runId);
}

export function setRunScope(db: DatabaseSync, id: number, scopeJson: string): void {
  db.prepare("UPDATE runs SET scope_json = ? WHERE id = ?").run(scopeJson, id);
}

export function upsertHost(db: DatabaseSync, runId: number, h: Partial<HostRow> & { host: string }): void {
  db.prepare(
    "INSERT INTO hosts (run_id, host, ip, status, tech, notes) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(run_id, host) DO UPDATE SET ip=excluded.ip, status=excluded.status, tech=excluded.tech, notes=excluded.notes",
  ).run(runId, h.host, h.ip ?? null, h.status ?? "blocked", h.tech ?? null, h.notes ?? null);
}

export function listHosts(db: DatabaseSync, runId: number, status?: string): HostRow[] {
  if (status) return db.prepare("SELECT * FROM hosts WHERE run_id = ? AND status = ? ORDER BY host").all(runId, status) as unknown as HostRow[];
  return db.prepare("SELECT * FROM hosts WHERE run_id = ? ORDER BY host").all(runId) as unknown as HostRow[];
}

export function upsertFeature(
  db: DatabaseSync,
  runId: number,
  f: { host: string; name: string; endpoint?: string | null; method?: string | null; auth?: string | null; about?: string | null },
): number {
  const existing = db
    .prepare("SELECT id FROM features WHERE run_id = ? AND host = ? AND name = ? AND COALESCE(endpoint,'') = COALESCE(?,'') AND COALESCE(method,'') = COALESCE(?,'')")
    .get(runId, f.host, f.name, f.endpoint ?? null, f.method ?? null) as { id: number } | undefined;
  if (existing) {
    db.prepare("UPDATE features SET auth = COALESCE(?, auth), about = COALESCE(?, about) WHERE id = ?").run(f.auth ?? null, f.about ?? null, existing.id);
    return existing.id;
  }
  const res = db
    .prepare("INSERT INTO features (run_id, host, name, endpoint, method, auth, about) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(runId, f.host, f.name, f.endpoint ?? null, f.method ?? null, f.auth ?? null, f.about ?? null);
  return asNumber(res.lastInsertRowid);
}

/** What the recon agent says about a page; fields left out stay as they are. */
export function rankFeature(db: DatabaseSync, id: number, r: { kind?: string; classes?: string[]; rank?: number; skip?: string | null; about?: string }): void {
  db.prepare("UPDATE features SET kind = COALESCE(?, kind), classes = COALESCE(?, classes), rank = COALESCE(?, rank), skip = ?, about = COALESCE(?, about) WHERE id = ?").run(r.kind ?? null, r.classes ? JSON.stringify(r.classes) : null, r.rank ?? null, r.skip ?? null, r.about ?? null, id);
}

export function listFeatures(db: DatabaseSync, runId: number, host?: string): FeatureRow[] {
  if (host) return db.prepare("SELECT * FROM features WHERE run_id = ? AND host = ? ORDER BY id").all(runId, host) as unknown as FeatureRow[];
  return db.prepare("SELECT * FROM features WHERE run_id = ? ORDER BY skip IS NOT NULL, rank IS NULL, rank, host, id").all(runId) as unknown as FeatureRow[];
}

export function insertCells(
  db: DatabaseSync,
  runId: number,
  cells: Array<{ host: string; feature: string; cls: string; hint?: string | null }>,
): number[] {
  const ids: number[] = [];
  const stmt = db.prepare("INSERT INTO cells (run_id, host, feature, cls, hint, state) VALUES (?, ?, ?, ?, ?, ?)");
  const exists = db.prepare("SELECT id FROM cells WHERE run_id = ? AND host = ? AND feature = ? AND cls = ? LIMIT 1");
  for (const c of cells) {
    const prev = exists.get(runId, c.host, c.feature, c.cls) as { id: number } | undefined;
    if (prev) continue;
    const dup = matchDupRule(db, c.host, c.feature, c.cls);
    const res = stmt.run(runId, c.host, c.feature, c.cls, c.hint ?? null, dup ? "dup" : "queued");
    if (!dup) ids.push(asNumber(res.lastInsertRowid));
  }
  return ids;
}

/**
 * Append dreamer ideas as queued cells for the next planner round. Each idea is attached to the
 * host/feature/class of the worker answer it quotes; duplicates (same hint) are skipped.
 */
export function insertDreamCells(
  db: DatabaseSync,
  runId: number,
  ideas: Array<{ kind: string; text: string; host?: string; feature?: string; class?: string; evidence: Array<{ test: string; quote: string }> }>,
): { inserted: number; dup: number } {
  const hosts = new Set(listHosts(db, runId).map((h) => h.host.toLowerCase()));
  const classes = new Set(cellClasses(db, runId));
  const cells = db.prepare("SELECT * FROM cells WHERE run_id = ?").all(runId) as unknown as CellRow[];
  const byId = new Map(cells.map((c) => [c.id, c]));
  const existingHints = new Set(cells.map((c) => c.hint ?? ""));
  const findHint = db.prepare("SELECT id FROM cells WHERE run_id = ? AND hint = ? LIMIT 1");
  const ins = db.prepare("INSERT INTO cells (run_id, host, feature, cls, hint, state) VALUES (?, ?, ?, ?, ?, ?)");
  let inserted = 0;
  let dup = 0;
  for (const idea of ideas) {
    let ref: CellRow | undefined;
    for (const e of idea.evidence ?? []) {
      const id = Number(/cell-(\d+)/.exec(String(e.test))?.[1] ?? 0);
      if (id && byId.has(id)) {
        ref = byId.get(id);
        break;
      }
    }
    // A sign-up is never repeated from an idea: each one makes accounts on the target.
    if (!ref || ref.cls === "signup") continue;
    const quotes = (idea.evidence ?? []).map((e) => `"${String(e.quote).replace(/\s+/g, " ").slice(0, 180)}" (${e.test})`).join(" ; ");
    const hint = `[dreamer:${idea.kind}] ${String(idea.text).replace(/\s+/g, " ").slice(0, 600)} | grounded in ${quotes}`;
    if (existingHints.has(hint) || findHint.get(runId, hint)) continue;
    // The test goes to the host it sends its requests to, which is often not the one it was seen on:
    // scope, pace, accounts and duplicates all hang on that host.
    const said = String(idea.host ?? "").trim().toLowerCase();
    const named = [...String(idea.text).matchAll(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi)].map((m) => m[0].toLowerCase()).find((h) => hosts.has(h));
    const host = hosts.has(said) ? said : named ?? ref.host;
    const feature = host === ref.host && !idea.feature ? ref.feature : String(idea.feature ?? "").replace(/\s+/g, " ").trim().slice(0, 80) || "root";
    const cls = classes.has(String(idea.class)) ? String(idea.class) : ref.cls;
    // The same spot again and again without a result: the ideas have run dry there.
    const before = cells.filter((c) => c.host === host && c.feature === feature && c.cls === cls && c.state === "done");
    if (before.length >= 4 && !before.some((c) => c.verdict === "partial" || c.verdict === "confirmed")) {
      dup++;
      continue;
    }
    const rule = matchDupRule(db, host, feature, cls);
    if (rule) {
      dup++;
      continue;
    }
    ins.run(runId, host, feature, cls, hint.slice(0, 1500), "queued");
    existingHints.add(hint);
    inserted++;
  }
  return { inserted, dup };
}

/** Bug classes a run knows, from its own cells and the usual ones. */
function cellClasses(db: DatabaseSync, runId: number): string[] {
  return [...KNOWN_CLASSES, ...(db.prepare("SELECT DISTINCT cls FROM cells WHERE run_id = ? AND cls <> 'signup'").all(runId) as Array<{ cls: string }>).map((c) => c.cls)];
}
/** The ids of BUG_CLASSES in matrix.ts, which imports this file; a selftest keeps the two the same. */
export const KNOWN_CLASSES = ["idor", "bfla", "auth-bypass", "ato", "business-logic", "race-condition", "ssrf", "sqli", "xss", "file-upload", "oauth", "jwt", "saml", "graphql", "web-cache", "http-smuggling", "ssti", "cloud-misconfig", "mobile-app", "desktop-app", "llm-ai"];

const SEVERITY = ["critical", "high", "medium", "low"];

/** Partial results and signs that no worker followed, the most serious first, without those dug into already. */
export function openLeads(db: DatabaseSync, runId: number): Array<{ cell: CellRow; texts: string[] }> {
  const all = listCells(db, runId);
  const dug = all.map((c) => /^\[operator\] Dig deeper into check #\d+: ([\s\S]*)/.exec(c.hint ?? "")?.[1]).filter((x): x is string => Boolean(x));
  const rank = (c: CellRow): number => (c.verdict === "partial" ? 0 : 10) + (SEVERITY.indexOf(String(c.severity).toLowerCase()) + 1 || 5);
  return all
    .filter((c) => c.state === "done")
    .map((cell) => ({ cell, texts: [...(cell.verdict === "partial" && cell.summary ? [cell.summary] : []), ...leadsOf(cell)].map((t) => t.replace(/\s+/g, " ").trim()).filter((t) => t && !dug.includes(t.slice(0, 1400))) }))
    .filter((l) => l.texts.length)
    .sort((a, b) => rank(a.cell) - rank(b.cell) || b.cell.id - a.cell.id);
}

/** Queue a closer look at what a check left open; the planner picks it like any other. */
export function digDeeper(db: DatabaseSync, id: number, lead?: string): number | undefined {
  const c = getCell(db, id);
  if (!c) return undefined;
  const what = (lead ?? c.summary ?? c.hint ?? "").replace(/\s+/g, " ").trim();
  const hint = `[operator] Dig deeper into check #${c.id}: ${what}`.slice(0, 1500);
  const same = db.prepare("SELECT id FROM cells WHERE run_id = ? AND hint = ? LIMIT 1").get(c.run_id, hint) as { id: number } | undefined;
  if (same) return same.id;
  return asNumber(db.prepare("INSERT INTO cells (run_id, host, feature, cls, hint, state) VALUES (?, ?, ?, ?, ?, 'queued')").run(c.run_id, c.host, c.feature, c.cls, hint).lastInsertRowid);
}

export function listCells(db: DatabaseSync, runId: number, state?: CellState): CellRow[] {
  if (state) return db.prepare("SELECT * FROM cells WHERE run_id = ? AND state = ? ORDER BY id").all(runId, state) as unknown as CellRow[];
  return db.prepare("SELECT * FROM cells WHERE run_id = ? ORDER BY id").all(runId) as unknown as CellRow[];
}

export function getCell(db: DatabaseSync, id: number): CellRow | undefined {
  return db.prepare("SELECT * FROM cells WHERE id = ?").get(id) as CellRow | undefined;
}

export function setRole(db: DatabaseSync, id: number, role: string | null): void {
  db.prepare("UPDATE cells SET role = ? WHERE id = ?").run(role, id);
}

export function setNeed(db: DatabaseSync, id: number, need: string): void {
  db.prepare("UPDATE cells SET need = ? WHERE id = ?").run(need || null, id);
}

/** What workers were missing, the most frequent first. */
export function listNeeds(db: DatabaseSync, runId: number): Array<{ need: string; cells: number[] }> {
  const by = new Map<string, number[]>();
  for (const c of listCells(db, runId)) if (c.need) by.set(c.need, [...(by.get(c.need) ?? []), c.id]);
  return [...by].map(([need, cells]) => ({ need, cells })).sort((a, b) => b.cells.length - a.cells.length);
}

export function setAllowance(db: DatabaseSync, id: number, allow: Allowance): void {
  db.prepare("UPDATE cells SET allow = ? WHERE id = ?").run(JSON.stringify(allow), id);
}

export function allowanceOf(cell: Pick<CellRow, "allow">): Allowance {
  try {
    return (JSON.parse(cell.allow || "{}") as Allowance) ?? {};
  } catch {
    return {};
  }
}

export function setDoing(db: DatabaseSync, id: number, text: string | null): void {
  db.prepare("UPDATE cells SET doing = ? WHERE id = ?").run(text?.slice(0, 160) ?? null, id);
}

/** What the worker of a check said, for the next planner round and the lists. */
export function setOutcome(db: DatabaseSync, id: number, o: { summary: string; severity: string; leads: string[]; stop?: "timeout" | "paused" | null }): void {
  db.prepare("UPDATE cells SET summary = ?, severity = ?, leads = ?, stop = ? WHERE id = ?").run(o.summary || null, o.severity || null, JSON.stringify(o.leads), o.stop ?? null, id);
}

export function leadsOf(cell: Pick<CellRow, "leads">): string[] {
  try {
    const l = JSON.parse(cell.leads || "[]");
    return Array.isArray(l) ? l.map(String) : [];
  } catch {
    return [];
  }
}

const MAX_TRIES = 2;
const NEEDS_SESSION = /\b(?:account|session|credential|signed.?in|log.?in|token|cookie)s?\b/i;

/**
 * Finished checks whose reason to stop is gone, with that reason: they get another try. `hasAccount`
 * says whether we have an account for a host that this check did not have.
 */
export function listRetryable(db: DatabaseSync, runId: number, hasAccount: (host: string, since: string | null, wasSignedIn: boolean) => boolean = () => false): Array<CellRow & { again: string }> {
  const answered = listBlockers(db, runId).filter((b) => b.status === "answered" && b.cell_id);
  const out: Array<CellRow & { again: string }> = [];
  // A worker that ended without an answer has settled nothing.
  for (const c of listCells(db, runId, "failed")) if (c.cls !== "signup" && !c.verdict && (c.tries ?? 0) < MAX_TRIES) out.push({ ...c, again: "its worker ended without an answer" });
  for (const c of listCells(db, runId, "done")) {
    if (c.cls === "signup" || (c.verdict !== "blocked" && c.verdict !== "partial") || (c.tries ?? 0) >= MAX_TRIES) continue;
    const need = c.need ?? "";
    const why =
      c.stop === "timeout" ? "ran out of time"
      : c.stop === "paused" ? "its host was paused"
      : /\ballowance\b[\s\S]*\b(?:scripts?|requests?|blind|race|callback|raw(?:http)?)\b/i.test(need) ? (c.tries ? "" : `asked for ${need}`)
      : answered.some((b) => b.cell_id === c.id) && !c.tries ? "the operator answered its question"
      : NEEDS_SESSION.test(need) && hasAccount(c.host, c.ended_at, c.note === SIGNED_IN || Boolean(c.tries)) ? "there is an account for this host now"
      : "";
    if (why) out.push({ ...c, again: why });
  }
  return out;
}

/** Note of a finished check that had an account of ours to use. */
export const SIGNED_IN = "ran with our accounts";

export function setNote(db: DatabaseSync, id: number, note: string | null): void {
  db.prepare("UPDATE cells SET note = ? WHERE id = ?").run(note, id);
}

export function reopenCell(db: DatabaseSync, id: number): void {
  db.prepare("UPDATE cells SET state = 'queued', verdict = NULL, need = NULL, stop = NULL, note = NULL, started_at = NULL, ended_at = NULL, tries = COALESCE(tries, 0) + 1 WHERE id = ?").run(id);
}

export interface BlindRow {
  payload_id: string;
  run_id: number;
  cell_id: number | null;
  host: string;
  places: string;
  hits: number;
  created_at: string;
}

export function addBlind(db: DatabaseSync, b: { payload_id: string; run_id: number; cell_id: number | null; host: string }): void {
  db.prepare("INSERT OR IGNORE INTO blind_payloads (payload_id, run_id, cell_id, host, created_at) VALUES (?, ?, ?, ?, ?)").run(b.payload_id, b.run_id, b.cell_id, b.host, nowIso());
}

export function listBlind(db: DatabaseSync, runId: number): BlindRow[] {
  return db.prepare("SELECT * FROM blind_payloads WHERE run_id = ? ORDER BY created_at").all(runId) as unknown as BlindRow[];
}

export function updateBlind(db: DatabaseSync, id: string, patch: { places?: string[]; hits?: number }): void {
  if (patch.places) db.prepare("UPDATE blind_payloads SET places = ? WHERE payload_id = ?").run(JSON.stringify(patch.places), id);
  if (patch.hits !== undefined) db.prepare("UPDATE blind_payloads SET hits = ? WHERE payload_id = ?").run(patch.hits, id);
}

export function parkCell(db: DatabaseSync, id: number, note: string): void {
  db.prepare("UPDATE cells SET state = 'parked', note = ? WHERE id = ? AND state IN ('queued','parked')").run(note, id);
}

export function unparkCell(db: DatabaseSync, id: number): void {
  db.prepare("UPDATE cells SET state = 'queued', note = NULL WHERE id = ? AND state = 'parked'").run(id);
}

export interface ApprovalRow {
  id: number;
  run_id: number;
  host: string;
  ids: string;
  cell_id: number | null;
  reason: string | null;
  created_at: string;
}

export function addApproval(db: DatabaseSync, a: { run_id: number; host: string; ids: string[]; cell_id?: number | null; reason: string }): number {
  const res = db
    .prepare("INSERT INTO approvals (run_id, host, ids, cell_id, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run(a.run_id, a.host.toLowerCase(), JSON.stringify(a.ids), a.cell_id ?? null, a.reason, nowIso());
  return asNumber(res.lastInsertRowid);
}

export function listApprovals(db: DatabaseSync, runId: number): ApprovalRow[] {
  return db.prepare("SELECT * FROM approvals WHERE run_id = ? ORDER BY id").all(runId) as unknown as ApprovalRow[];
}

export function removeApproval(db: DatabaseSync, id: number): boolean {
  return Number(db.prepare("DELETE FROM approvals WHERE id = ?").run(id).changes) > 0;
}

export function startCell(db: DatabaseSync, id: number, worker: string, sessionId: string | null): void {
  db.prepare("UPDATE cells SET state = 'running', worker = ?, session_id = ?, started_at = ? WHERE id = ?").run(worker, sessionId, nowIso(), id);
}

export function setCellSession(db: DatabaseSync, id: number, sessionId: string | null): void {
  db.prepare("UPDATE cells SET session_id = ? WHERE id = ?").run(sessionId, id);
}

export function updateCellResult(db: DatabaseSync, id: number, r: { verdict: CellVerdict; evidence_path?: string | null }): void {
  db.prepare("UPDATE cells SET verdict = ?, evidence_path = COALESCE(?, evidence_path) WHERE id = ?").run(r.verdict, r.evidence_path ?? null, id);
}

export function finishCell(
  db: DatabaseSync,
  id: number,
  r: { state: CellState; verdict?: CellVerdict | null; evidence_path?: string | null; worker?: string | null; session_id?: string | null },
): void {
  db.prepare(
    "UPDATE cells SET state = ?, verdict = COALESCE(?, verdict), evidence_path = COALESCE(?, evidence_path), worker = COALESCE(?, worker), session_id = COALESCE(?, session_id), ended_at = ?, doing = NULL WHERE id = ?",
  ).run(r.state, r.verdict ?? null, r.evidence_path ?? null, r.worker ?? null, r.session_id ?? null, nowIso(), id);
}

export function resetRunningCells(db: DatabaseSync, runId: number): number {
  const res = db.prepare("UPDATE cells SET state = 'queued', started_at = NULL, ended_at = NULL, doing = NULL WHERE run_id = ? AND state = 'running'").run(runId);
  return asNumber(res.changes);
}

export function addFinding(
  db: DatabaseSync,
  f: { run_id: number; cell_id?: number | null; host?: string | null; title?: string | null; severity?: string | null; summary?: string | null; evidence_path?: string | null; validator_state?: string | null; report_state?: string | null },
): number {
  const res = db
    .prepare(
      "INSERT INTO findings (run_id, cell_id, host, title, severity, summary, evidence_path, validator_state, report_state) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .run(f.run_id, f.cell_id ?? null, f.host ?? null, f.title ?? null, f.severity ?? null, f.summary ?? null, f.evidence_path ?? null, f.validator_state ?? "pending", f.report_state ?? "none");
  return asNumber(res.lastInsertRowid);
}

export function updateFinding(db: DatabaseSync, id: number, patch: Partial<Pick<FindingRow, "title" | "severity" | "summary" | "validator_state" | "report_state">>): void {
  const cur = db.prepare("SELECT * FROM findings WHERE id = ?").get(id) as FindingRow | undefined;
  if (!cur) throw new Error(`finding ${id} not found`);
  db.prepare("UPDATE findings SET title = ?, severity = ?, summary = ?, validator_state = ?, report_state = ? WHERE id = ?").run(
    patch.title ?? cur.title,
    patch.severity ?? cur.severity,
    patch.summary ?? cur.summary,
    patch.validator_state ?? cur.validator_state,
    patch.report_state ?? cur.report_state,
    id,
  );
}

export interface Usage {
  tokens_in: number;
  tokens_cached: number;
  tokens_out: number;
  cost: number;
}

export function addUsage(db: DatabaseSync, u: { run_id: number; cell_id?: number | null; role: string; model?: string } & Usage): void {
  if (!(u.tokens_in || u.tokens_cached || u.tokens_out || u.cost)) return;
  db.prepare("INSERT INTO usage (run_id, cell_id, role, model, tokens_in, tokens_cached, tokens_out, cost, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)").run(u.run_id, u.cell_id ?? null, u.role, u.model ?? null, Math.round(u.tokens_in), Math.round(u.tokens_cached), Math.round(u.tokens_out), u.cost, nowIso());
}

const USAGE_SUM = "COALESCE(SUM(tokens_in),0) AS tokens_in, COALESCE(SUM(tokens_cached),0) AS tokens_cached, COALESCE(SUM(tokens_out),0) AS tokens_out, COALESCE(SUM(cost),0) AS cost";

/** What a run has used, in all or since a time. Cost is the list price of the model; 0 when Pi knows none. */
export function usageOf(db: DatabaseSync, runId: number, since = ""): Usage {
  return db.prepare(`SELECT ${USAGE_SUM} FROM usage WHERE run_id = ? AND created_at >= ?`).get(runId, since) as unknown as Usage;
}

export function usageByRole(db: DatabaseSync, runId: number): Array<Usage & { role: string; model: string | null; calls: number }> {
  return db.prepare(`SELECT role, model, COUNT(*) AS calls, ${USAGE_SUM} FROM usage WHERE run_id = ? GROUP BY role, model ORDER BY tokens_in + tokens_cached DESC`).all(runId) as never;
}

const short = (n: number): string => (n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e3 ? `${Math.round(n / 1e3)}k` : String(n));
export function usageText(u: Usage): string {
  return `${short(u.tokens_in + u.tokens_cached)} tokens read${u.tokens_cached ? ` (${Math.round((100 * u.tokens_cached) / (u.tokens_in + u.tokens_cached))}% cached)` : ""}, ${short(u.tokens_out)} written${u.cost ? `, $${u.cost.toFixed(2)}` : ""}`;
}

/** Why a run is not being worked on, in words for the operator; null while it is. */
/** Why a hunt ends when its planner is done. */
export const NOTHING_LEFT = "the planner sees nothing left worth a check";

/** The status as the operator reads it: a hunt that came to its end was not stopped by anybody. */
export function statusWord(run: Pick<RunRow, "status" | "why">): string {
  return run.status === "stopped" && run.why === NOTHING_LEFT ? "finished" : String(run.status ?? "");
}

export function setWhy(db: DatabaseSync, runId: number, why: string | null): void {
  db.prepare("UPDATE runs SET why = ? WHERE id = ?").run(why, runId);
}

export function listFindings(db: DatabaseSync, runId: number): FindingRow[] {
  return db.prepare("SELECT * FROM findings WHERE run_id = ? ORDER BY id").all(runId) as unknown as FindingRow[];
}

export function addRound(db: DatabaseSync, runId: number, kind: "plan" | "dream", promptRef: string | null, answerJson: string): number {
  const res = db.prepare("INSERT INTO rounds (run_id, kind, prompt_ref, answer_json, created_at) VALUES (?, ?, ?, ?, ?)").run(runId, kind, promptRef, answerJson, nowIso());
  return asNumber(res.lastInsertRowid);
}

export function listRounds(db: DatabaseSync, runId: number, kind?: "plan" | "dream"): RoundRow[] {
  if (kind) return db.prepare("SELECT * FROM rounds WHERE run_id = ? AND kind = ? ORDER BY id").all(runId, kind) as unknown as RoundRow[];
  return db.prepare("SELECT * FROM rounds WHERE run_id = ? ORDER BY id").all(runId) as unknown as RoundRow[];
}

export function addBlocker(
  db: DatabaseSync,
  b: { run_id: number; cell_id?: number | null; kind?: string | null; question: string; status?: string | null; answer?: string | null },
): number {
  const res = db
    .prepare("INSERT INTO blockers (run_id, cell_id, kind, question, status, answer, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(b.run_id, b.cell_id ?? null, b.kind ?? "operator", b.question, b.status ?? "open", b.answer ?? null, nowIso());
  return asNumber(res.lastInsertRowid);
}

export function listBlockers(db: DatabaseSync, runId: number): BlockerRow[] {
  return db.prepare("SELECT * FROM blockers WHERE run_id = ? ORDER BY id").all(runId) as unknown as BlockerRow[];
}

export function getBlocker(db: DatabaseSync, id: number): BlockerRow | undefined {
  return db.prepare("SELECT * FROM blockers WHERE id = ?").get(id) as BlockerRow | undefined;
}

export function answerBlocker(db: DatabaseSync, id: number, answer: string): boolean {
  const res = db.prepare("UPDATE blockers SET status = 'answered', answer = ? WHERE id = ?").run(String(answer ?? ""), id);
  const row = Number(res.changes) > 0 ? getBlocker(db, id) : undefined;
  // A yes to a question about money opens that one tool; such an answer is no rule about addresses.
  if (row && spendAsked(row.question)) takeSpendAnswer(db, row.run_id, row.question, answer);
  else if (row) forbidFromAnswer(db, row);
  return Boolean(row);
}

export interface ForbiddenRow extends Ban {
  id: number;
  run_id: number;
  reason: string | null;
  created_at: string;
}

/** The table of a ledger made before it existed, filled from the answers that are already there. */
function makeForbidden(db: DatabaseSync): void {
  db.exec("BEGIN IMMEDIATE");
  try {
    if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'forbidden'").get()) {
      db.exec(`CREATE TABLE forbidden (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL,
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  method TEXT NOT NULL DEFAULT '',
  reason TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (run_id, host, path, method)
)`);
      for (const r of listRuns(db)) forbidFromAnswers(db, r.id);
    }
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
}

export function addForbidden(db: DatabaseSync, runId: number, b: Ban, reason: string): number {
  db.prepare("INSERT OR IGNORE INTO forbidden (run_id, host, path, method, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)").run(runId, b.host.toLowerCase(), b.path, b.method.toUpperCase(), reason, nowIso());
  return asNumber((db.prepare("SELECT id FROM forbidden WHERE run_id = ? AND host = ? AND path = ? AND method = ?").get(runId, b.host.toLowerCase(), b.path, b.method.toUpperCase()) as { id: number }).id);
}

export function listForbidden(db: DatabaseSync, runId: number): ForbiddenRow[] {
  return db.prepare("SELECT * FROM forbidden WHERE run_id = ? ORDER BY id").all(runId) as unknown as ForbiddenRow[];
}

export function removeForbidden(db: DatabaseSync, runId: number, id: number): boolean {
  return Number(db.prepare("DELETE FROM forbidden WHERE run_id = ? AND id = ?").run(runId, id).changes) > 0;
}

/** The hosts of the run's scope that a text names. The domain of a mail address is one only with `withMail`. */
export function hostsNamed(run: Pick<RunRow, "scope_json"> | undefined, text: string, withMail = false): string[] {
  let rules: string[] = [];
  try {
    rules = (JSON.parse(run?.scope_json || "{}") as { in_scope?: string[] }).in_scope ?? [];
  } catch {
    /* no scope, no names */
  }
  const names = (withMail ? String(text).replaceAll("@", " ") : String(text)).toLowerCase().match(/(?<![@\w.-])(?:(?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})/g) ?? [];
  return [...new Set(names.map(normalizeHost))].filter((h) => rules.some((r) => hostMatches(h, r)));
}

/** What an answer rules out. An address without a host belongs to the one host the question is about, else to all. */
export function rulingsOf(db: DatabaseSync, b: BlockerRow): Rulings {
  const run = getRun(db, b.run_id);
  const cell = b.cell_id ? getCell(db, b.cell_id) : undefined;
  const about = [...new Set([...(cell ? [cell.host.toLowerCase()] : []), ...hostsNamed(run, `${b.question ?? ""} ${b.answer ?? ""}`)])];
  return readRulings(b.answer ?? "", { named: about.length === 1 ? about[0] : undefined, inScope: (h) => hostsNamed(run, h).length > 0 });
}

/** For a run that was saved before this table existed. */
export function forbidFromAnswers(db: DatabaseSync, runId: number): void {
  for (const b of listBlockers(db, runId)) if (b.answer) forbidFromAnswer(db, b);
}

function forbidFromAnswer(db: DatabaseSync, b: BlockerRow): void {
  for (const ban of rulingsOf(db, b).bans) addForbidden(db, b.run_id, ban, `your answer to question #${b.id}`);
}

export function isSynced(db: DatabaseSync, kind: string, refId: string): boolean {
  return Boolean(db.prepare("SELECT 1 AS x FROM sync_log WHERE kind = ? AND ref_id = ?").get(kind, refId));
}

export function markSynced(db: DatabaseSync, kind: string, refId: string): void {
  db.prepare("INSERT OR REPLACE INTO sync_log (kind, ref_id, synced_at) VALUES (?, ?, ?)").run(kind, refId, nowIso());
}

export function renderStatus(db: DatabaseSync, run: RunRow): string {
  const lines: string[] = [];
  lines.push(`RUN #${run.id}  target=${run.target}  program=${run.program}  status=${statusWord(run)}`);
  lines.push(`  goal: ${run.goal}`);
  lines.push(`  brief: ${run.brief_path}`);
  lines.push(`  created: ${run.created_at}${run.ended_at ? `  ended: ${run.ended_at}` : ""}`);
  const hosts = listHosts(db, run.id);
  const byStatus = { live: 0, blocked: 0, dead: 0 } as Record<string, number>;
  for (const h of hosts) byStatus[h.status] = (byStatus[h.status] ?? 0) + 1;
  lines.push(`HOSTS (${hosts.length}): live=${byStatus.live ?? 0} blocked=${byStatus.blocked ?? 0} dead=${byStatus.dead ?? 0}`);
  for (const h of hosts.filter((x) => x.status === "live").slice(0, 30)) {
    lines.push(`  live  ${h.host}${h.tech ? `  [${h.tech}]` : ""}${h.notes ? `  ${h.notes.slice(0, 100)}` : ""}`);
  }
  if (byStatus.live > 30) lines.push(`  ... and ${byStatus.live - 30} more live hosts`);
  const features = listFeatures(db, run.id);
  lines.push(`FEATURES (${features.length})`);
  for (const f of features.slice(0, 20)) lines.push(`  ${f.host} :: ${f.name} ${f.method ?? "GET"} ${f.endpoint ?? "/"} auth=${f.auth ?? "unknown"}`);
  if (features.length > 20) lines.push(`  ... and ${features.length - 20} more`);
  const cells = listCells(db, run.id);
  const byState: Record<string, number> = {};
  const byVerdict: Record<string, number> = {};
  for (const c of cells) {
    byState[c.state] = (byState[c.state] ?? 0) + 1;
    if (c.verdict) byVerdict[c.verdict] = (byVerdict[c.verdict] ?? 0) + 1;
  }
  lines.push(`CELLS (${cells.length}): ` + Object.entries(byState).map(([k, v]) => `${k}=${v}`).join(" ") + (Object.keys(byVerdict).length ? "  verdicts: " + Object.entries(byVerdict).map(([k, v]) => `${k}=${v}`).join(" ") : ""));
  for (const c of cells.slice(0, 50)) {
    lines.push(`  #${c.id} [${c.state}${c.verdict ? `/${c.verdict}` : ""}] ${c.host} :: ${c.feature} :: ${c.cls}${c.session_id ? ` (session ${c.session_id.slice(0, 14)}…)` : ""}${c.state === "parked" && c.note ? ` — ${c.note}` : ""}${c.evidence_path ? ` evidence=${c.evidence_path}` : ""}`);
  }
  if (cells.length > 50) lines.push(`  ... and ${cells.length - 50} more cells`);
  const needs = listNeeds(db, run.id);
  if (needs.length) lines.push(`WORKERS WERE MISSING (${needs.length})`, ...needs.slice(0, 20).map((n) => `  ${n.need} (cells ${n.cells.join(", ")})`));
  const findings = listFindings(db, run.id);
  const used = usageOf(db, run.id);
  if (used.tokens_in || used.tokens_cached || used.cost) lines.push(`USAGE: ${usageText(used)}`);
  if (run.why) lines.push(`${statusWord(run) === "finished" ? "FINISHED" : "NOT RUNNING"}: ${run.why}`);
  const twins = findings.filter((f) => f.report_state === "duplicate").length;
  lines.push(`FINDINGS (${findings.length - twins}${twins ? `, and ${twins} that are the same bug again` : ""})`);
  for (const f of findings) lines.push(`  F#${f.id} [${f.severity ?? "-"} / validator=${f.validator_state ?? "-"} / report=${f.report_state ?? "-"}] ${f.title ?? "(untitled)"} @ ${f.host ?? "-"} (cell #${f.cell_id ?? "-"})`);
  const rounds = listRounds(db, run.id);
  lines.push(`ROUNDS (${rounds.length})`);
  for (const r of rounds) {
    let a: Record<string, unknown> = {};
    try {
      a = JSON.parse(r.answer_json) as Record<string, unknown>;
    } catch {
      /* ignore */
    }
    const extra = r.kind === "plan" ? `done=${String(a.done ?? "?")} surfaces=${Array.isArray(a.surfaces) ? a.surfaces.length : 0}` : `ideas=${Array.isArray(a.ideas) ? a.ideas.length : 0}`;
    lines.push(`  R#${r.id} ${r.kind} ${extra} ref=${r.prompt_ref ?? "-"}`);
  }
  const blockers = listBlockers(db, run.id);
  lines.push(`BLOCKERS (${blockers.length})`);
  for (const b of blockers.slice(0, 20)) lines.push(`  B#${b.id} [${b.status ?? "open"}] cell=${b.cell_id ?? "-"}: ${b.question}${b.answer ? ` — answer: ${b.answer}` : ""}`);
  const banned = listForbidden(db, run.id);
  if (banned.length) lines.push(`RULED OUT BY YOU (${banned.length})`, ...banned.map((b) => `  #${b.id} ${banText(b)} — ${b.reason ?? ""}`));
  const blind = listBlind(db, run.id);
  if (blind.length) lines.push(`BLIND XSS (${blind.length})`, ...blind.map((b) => `  ${b.payload_id} cell=${b.cell_id ?? "-"} ${b.host} fired=${b.hits} in ${(JSON.parse(b.places) as string[]).join("; ") || "no field noted"}`));
  return lines.join("\n");
}

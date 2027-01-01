import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { dbPath, type Allowance } from "./scope.ts";
import { matchDupRule, reconcileDuplicates } from "./dedup.ts";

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
  started_at: string | null;
  ended_at: string | null;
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
  for (const [name, type] of [["note", "TEXT"], ["need", "TEXT"], ["allow", "TEXT"], ["doing", "TEXT"], ["tries", "INTEGER DEFAULT 0"]]) {
    if (!have.has(name)) db.exec(`ALTER TABLE cells ADD COLUMN ${name} ${type}`);
  }
  const cols = new Set((db.prepare("PRAGMA table_info(features)").all() as Array<{ name: string }>).map((c) => c.name));
  for (const [name, type] of [["kind", "TEXT"], ["classes", "TEXT"], ["rank", "INTEGER"], ["skip", "TEXT"]]) if (!cols.has(name)) db.exec(`ALTER TABLE features ADD COLUMN ${name} ${type}`);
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

const RUN_TABLES = ["hosts", "features", "cells", "findings", "rounds", "blockers", "approvals", "blind_payloads"];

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
  ideas: Array<{ kind: string; text: string; evidence: Array<{ test: string; quote: string }> }>,
): { inserted: number; dup: number } {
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
    const rule = matchDupRule(db, ref.host, ref.feature, ref.cls);
    if (rule) {
      dup++;
      continue;
    }
    ins.run(runId, ref.host, ref.feature, ref.cls, hint.slice(0, 1500), "queued");
    existingHints.add(hint);
    inserted++;
  }
  return { inserted, dup };
}

export function listCells(db: DatabaseSync, runId: number, state?: CellState): CellRow[] {
  if (state) return db.prepare("SELECT * FROM cells WHERE run_id = ? AND state = ? ORDER BY id").all(runId, state) as unknown as CellRow[];
  return db.prepare("SELECT * FROM cells WHERE run_id = ? ORDER BY id").all(runId) as unknown as CellRow[];
}

export function getCell(db: DatabaseSync, id: number): CellRow | undefined {
  return db.prepare("SELECT * FROM cells WHERE id = ?").get(id) as CellRow | undefined;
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

/** Finished checks that only lacked an allowance: the planner may give them one more try. */
export function listRetryable(db: DatabaseSync, runId: number): CellRow[] {
  return listCells(db, runId, "done").filter((c) => c.cls !== "signup" && (c.verdict === "blocked" || c.verdict === "partial") && /\ballowance\b/i.test(c.need ?? "") && !c.tries);
}

export function reopenCell(db: DatabaseSync, id: number): void {
  db.prepare("UPDATE cells SET state = 'queued', verdict = NULL, need = NULL, started_at = NULL, ended_at = NULL, tries = COALESCE(tries, 0) + 1 WHERE id = ?").run(id);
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
  return Number(res.changes) > 0;
}

export function isSynced(db: DatabaseSync, kind: string, refId: string): boolean {
  return Boolean(db.prepare("SELECT 1 AS x FROM sync_log WHERE kind = ? AND ref_id = ?").get(kind, refId));
}

export function markSynced(db: DatabaseSync, kind: string, refId: string): void {
  db.prepare("INSERT OR REPLACE INTO sync_log (kind, ref_id, synced_at) VALUES (?, ?, ?)").run(kind, refId, nowIso());
}

export function renderStatus(db: DatabaseSync, run: RunRow): string {
  const lines: string[] = [];
  lines.push(`RUN #${run.id}  target=${run.target}  program=${run.program}  status=${run.status}`);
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
  lines.push(`FINDINGS (${findings.length})`);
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
  const blind = listBlind(db, run.id);
  if (blind.length) lines.push(`BLIND XSS (${blind.length})`, ...blind.map((b) => `  ${b.payload_id} cell=${b.cell_id ?? "-"} ${b.host} fired=${b.hits} in ${(JSON.parse(b.places) as string[]).join("; ") || "no field noted"}`));
  return lines.join("\n");
}

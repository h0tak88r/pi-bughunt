import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { deleteRun, forbidFromAnswers, getRun, openDb, RUN_TABLES, type RunRow } from "./ledger.ts";
import { stateDir } from "./scope.ts";
import { rawSettings, settingsFile } from "./settings.ts";
import { evidenceRootFor, runDirFor } from "./worker.ts";

/**
 * A removed hunt goes to the trash of its ledger for 30 days: its rows as JSON, its run folder and its
 * evidence. A hunt can also be packed in one file and read back as a hunt of its own.
 */
export const KEEP_DAYS = 30;

const trashDir = (): string => path.join(stateDir(), "trash");

type Row = Record<string, string | number | bigint | null>;
interface Packed {
  format: 1;
  removed_at: string;
  run: Row;
  tables: Record<string, Row[]>;
}

export interface TrashItem {
  id: string;
  run: number;
  target: string;
  removed_at: string;
  dir: string;
}

function pack(db: DatabaseSync, run: RunRow): Packed {
  const tables: Packed["tables"] = {};
  for (const t of RUN_TABLES) tables[t] = db.prepare(`SELECT * FROM ${t} WHERE run_id = ?`).all(run.id) as Row[];
  return { format: 1, removed_at: new Date().toISOString(), run: db.prepare("SELECT * FROM runs WHERE id = ?").get(run.id) as Row, tables };
}

/** Put the rows back with the ids they had; refused when one of them is taken. */
function unpack(db: DatabaseSync, p: Packed): void {
  if (getRun(db, Number(p.run.id))) throw new Error(`there is already a run #${p.run.id} in this ledger`);
  const insert = (table: string, row: Row): void => {
    const have = new Set((db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map((c) => c.name));
    const cols = Object.keys(row).filter((c) => have.has(c));
    db.prepare(`INSERT INTO ${table} (${cols.map((c) => `"${c}"`).join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`).run(...cols.map((c) => row[c]));
  };
  db.exec("BEGIN IMMEDIATE");
  try {
    insert("runs", p.run);
    for (const t of RUN_TABLES) for (const row of p.tables[t] ?? []) insert(t, row);
    if (!p.tables.forbidden) forbidFromAnswers(db, Number(p.run.id));
    db.exec("COMMIT");
  } catch (e) {
    db.exec("ROLLBACK");
    throw e;
  }
}

/** Move a run to the trash. Its rows are on disk before they leave the ledger. */
export function trashRun(db: DatabaseSync, run: RunRow): TrashItem {
  const at = new Date().toISOString();
  const id = `${at.slice(0, 19).replace(/[-:]/g, "")}-run-${run.id}`;
  const dir = path.join(trashDir(), id);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(dir, "run.json"), JSON.stringify(pack(db, run)), { mode: 0o600 });
  fs.writeFileSync(path.join(dir, "REMOVED-ON-PURPOSE.md"), `The operator removed this hunt (${run.target}, run #${run.id}) on ${at.slice(0, 10)}. It is not lost or broken: do not restore it unless they ask for it.\n`);
  deleteRun(db, run.id);
  for (const [from, to] of [[runDirFor(run.id), "run"], [evidenceRootFor(run.id), "evidence"]] as const) if (fs.existsSync(from)) fs.renameSync(from, path.join(dir, to));
  return { id, run: run.id, target: run.target, removed_at: at, dir };
}

export function listTrash(): TrashItem[] {
  let names: string[] = [];
  try {
    names = fs.readdirSync(trashDir()).sort();
  } catch {
    return [];
  }
  return names.flatMap((id) => {
    try {
      const p = JSON.parse(fs.readFileSync(path.join(trashDir(), id, "run.json"), "utf8")) as Packed;
      return [{ id, run: Number(p.run.id), target: String(p.run.target), removed_at: p.removed_at, dir: path.join(trashDir(), id) }];
    } catch {
      return [];
    }
  });
}

/** The item meant by its id, its run number or its program; the newest when several fit. */
export function findTrash(text: string): TrashItem | undefined {
  const want = text.trim().toLowerCase();
  const all = listTrash().reverse();
  return want ? all.find((t) => t.id.toLowerCase() === want) ?? all.find((t) => `#${t.run}` === want || String(t.run) === want || t.target.toLowerCase() === want) : all[0];
}

export function restoreRun(db: DatabaseSync, item: TrashItem): number {
  const p = JSON.parse(fs.readFileSync(path.join(item.dir, "run.json"), "utf8")) as Packed;
  unpack(db, p);
  for (const [to, from] of [[runDirFor(item.run), "run"], [evidenceRootFor(item.run), "evidence"]] as const) {
    const src = path.join(item.dir, from);
    if (!fs.existsSync(src)) continue;
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.renameSync(src, to);
  }
  // It comes back stopped: the operator decides when it hunts again.
  db.prepare("UPDATE runs SET status = 'stopped', why = 'restored from the trash' WHERE id = ?").run(item.run);
  fs.rmSync(item.dir, { recursive: true, force: true });
  return item.run;
}

/** Delete what has been in the trash for longer than `days`. */
export function emptyTrash(days = KEEP_DAYS): TrashItem[] {
  const old = listTrash().filter((t) => Date.now() - Date.parse(t.removed_at) >= days * 86_400_000);
  for (const t of old) fs.rmSync(t.dir, { recursive: true, force: true });
  return old;
}

/** One file with the whole hunt. Passwords and sessions of our accounts stay out of it. */
export function exportRun(db: DatabaseSync, run: RunRow, file: string): string {
  const out = path.resolve(file);
  if (fs.existsSync(out)) throw new Error(`${out} exists already`);
  const tmp = fs.mkdtempSync(path.join(stateDir(), "export-"));
  try {
    const p = pack(db, run);
    const scope = JSON.parse(String(p.run.scope_json || "{}"));
    delete scope.accounts_file;
    p.run.scope_json = JSON.stringify(scope);
    fs.writeFileSync(path.join(tmp, "run.json"), JSON.stringify({ ...p, state_dir: stateDir() }), { mode: 0o600 });
    const copy = (from: string, to: string) => fs.existsSync(from) && fs.cpSync(from, path.join(tmp, to), { recursive: true, filter: (f) => !/^(?:accounts\.json|loop\.pid|signup-.*\.json|sessions|.*\.live)$/.test(path.basename(f)) });
    copy(runDirFor(run.id), "run");
    copy(evidenceRootFor(run.id), "evidence");
    fs.mkdirSync(path.dirname(out), { recursive: true });
    execFileSync("tar", ["-czf", out, "-C", tmp, "."], { stdio: "pipe" });
    fs.chmodSync(out, 0o600);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return out;
}

/** Read an exported hunt as a hunt of its own: a new config next to this one, with its own ledger. */
export function importRun(file: string): { config: string; target: string } {
  const list = execFileSync("tar", ["-tzf", file], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 }).split("\n").filter(Boolean);
  if (list.some((n) => path.isAbsolute(n) || n.split("/").includes(".."))) throw new Error("this file has paths that leave its folder; it was not read");
  const kinds = execFileSync("tar", ["-tvzf", file], { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 }).split("\n").filter(Boolean);
  if (kinds.some((l) => !/^[-d]/.test(l))) throw new Error("this file holds links or devices; it was not read");
  const configs = path.dirname(path.resolve(settingsFile()));
  const tmp = fs.mkdtempSync(path.join(path.dirname(stateDir()), "pi-bughunt-import-"));
  try {
    execFileSync("tar", ["-xzf", file, "-C", tmp, "--no-same-owner"], { stdio: "pipe" });
    const p = JSON.parse(fs.readFileSync(path.join(tmp, "run.json"), "utf8")) as Packed & { state_dir?: string };
    if (p.format !== 1) throw new Error("this is not an exported hunt");
    const base = String(p.run.target).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "hunt";
    let name = `${base}-import`;
    for (let i = 2; fs.existsSync(path.join(configs, `${name}.json`)) || fs.existsSync(path.join(path.dirname(stateDir()), `pi-bughunt-${name}`)); i++) name = `${base}-import-${i}`;
    const state = path.join(path.dirname(stateDir()), `pi-bughunt-${name}`);
    fs.mkdirSync(path.join(state, "runs"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(state, "evidence"), { recursive: true, mode: 0o700 });
    const id = Number(p.run.id);
    if (!(id > 0)) throw new Error("the run in this file has no number");
    if (fs.existsSync(path.join(tmp, "run"))) fs.renameSync(path.join(tmp, "run"), path.join(state, "runs", `run-${id}`));
    if (fs.existsSync(path.join(tmp, "evidence"))) fs.renameSync(path.join(tmp, "evidence"), path.join(state, "evidence", `run-${id}`));
    // Paths in the rows point to where the hunt was made.
    const moved = JSON.parse(p.state_dir ? JSON.stringify(p).split(JSON.stringify(p.state_dir).slice(1, -1)).join(JSON.stringify(state).slice(1, -1)) : JSON.stringify(p)) as Packed;
    moved.run.status = "stopped";
    moved.run.why = "imported";
    const db = openDb(path.join(state, "swarm.db"));
    try {
      unpack(db, moved);
    } finally {
      db.close();
    }
    const config = path.join(configs, `${name}.json`);
    fs.writeFileSync(config, `${JSON.stringify({ ...rawSettings(), state_dir: state }, null, 2)}\n`, { mode: 0o600, flag: "wx" });
    return { config, target: String(p.run.target) };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

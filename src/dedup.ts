import type { DatabaseSync } from "node:sqlite";
import { hostMatches } from "./scope.ts";

function nowIso(): string {
  return new Date().toISOString();
}

export interface DupRuleRow {
  id: number;
  host_glob: string;
  cls: string;
  feature_glob: string | null;
  report_ref: string | null;
  reason: string | null;
  created_at: string;
}

function globMatch(value: string, pattern: string): boolean {
  const v = String(value ?? "").trim().toLowerCase();
  const p = String(pattern ?? "").trim().toLowerCase();
  if (p === "*" || p === "") return true;
  if (!p.includes("*") && !p.includes("?")) return v === p;
  const esc = p.replace(/[.+^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*").replaceAll("?", ".");
  return new RegExp(`^${esc}$`).test(v);
}

export function listDupRules(db: DatabaseSync): DupRuleRow[] {
  return db.prepare("SELECT * FROM dup_rules ORDER BY id").all() as unknown as DupRuleRow[];
}

export function addDupRule(
  db: DatabaseSync,
  r: { host_glob: string; cls: string; feature_glob?: string | null; report_ref?: string | null; reason?: string | null },
): number {
  const res = db
    .prepare("INSERT INTO dup_rules (host_glob, cls, feature_glob, report_ref, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)")
    .run(
      String(r.host_glob || "*").trim().toLowerCase(),
      String(r.cls || "*").trim().toLowerCase(),
      r.feature_glob ? String(r.feature_glob).trim().toLowerCase() : null,
      r.report_ref ?? null,
      r.reason ?? null,
      nowIso(),
    );
  return Number(res.lastInsertRowid);
}

export function removeDupRule(db: DatabaseSync, id: number): boolean {
  const res = db.prepare("DELETE FROM dup_rules WHERE id = ?").run(id);
  return Number(res.changes) > 0;
}

export function matchDupRule(db: DatabaseSync, host: string, feature: string, cls: string): DupRuleRow | null {
  const c = String(cls ?? "").trim().toLowerCase();
  for (const rule of listDupRules(db)) {
    if (rule.cls !== "*" && String(rule.cls).toLowerCase() !== c) continue;
    if (!hostMatches(host, rule.host_glob)) continue;
    if (rule.feature_glob && rule.feature_glob.trim() && !globMatch(feature, rule.feature_glob)) continue;
    return rule;
  }
  return null;
}

/**
 * Mark existing findings matching a dup rule as report_state='duplicate' and their cells state='dup'.
 * Also marks any queued/running cell that matches a rule as dup. Idempotent.
 */
export function reconcileDuplicates(db: DatabaseSync): { cellsMarkedDup: number; findingsMarkedDuplicate: number } {
  const rules = listDupRules(db);
  let cellsMarkedDup = 0;
  let findingsMarkedDuplicate = 0;
  if (!rules.length) return { cellsMarkedDup, findingsMarkedDuplicate };
  const cells = db.prepare("SELECT id, host, feature, cls, state FROM cells").all() as Array<{ id: number; host: string; feature: string; cls: string; state: string }>;
  const markCell = db.prepare("UPDATE cells SET state = 'dup' WHERE id = ?");
  const markFinding = db.prepare("UPDATE findings SET report_state = 'duplicate' WHERE cell_id = ? AND COALESCE(report_state,'none') != 'duplicate'");
  const findingForCell = db.prepare("SELECT id, report_state FROM findings WHERE cell_id = ?");
  for (const c of cells) {
    const rule = matchRuleList(rules, c.host, c.feature, c.cls);
    if (!rule) continue;
    const fRes = markFinding.run(c.id);
    findingsMarkedDuplicate += Number(fRes.changes);
    const hasDupFinding = (findingForCell.all(c.id) as Array<{ report_state: string | null }>).some((f) => f.report_state === "duplicate");
    // Mark the cell dup when its finding is a duplicate, or it is still pending (never overwrite done/failed history).
    if ((hasDupFinding || c.state === "queued" || c.state === "running" || c.state === "parked") && c.state !== "dup") {
      markCell.run(c.id);
      cellsMarkedDup++;
    }
  }
  // Findings with no cell_id but matching host/title class: mark by host + title heuristic.
  for (const rule of rules) {
    if (rule.cls === "*") continue;
    const fs = db.prepare("SELECT id, host, title, report_state FROM findings WHERE cell_id IS NULL").all() as Array<{ id: number; host: string | null; title: string | null; report_state: string | null }>;
    for (const f of fs) {
      if (!f.host || f.report_state === "duplicate") continue;
      if (!hostMatches(f.host, rule.host_glob)) continue;
      const t = String(f.title ?? "").toLowerCase();
      const clsWords = String(rule.cls).replace("-", " ");
      if (t.includes(clsWords) || t.includes(String(rule.cls))) {
        db.prepare("UPDATE findings SET report_state = 'duplicate' WHERE id = ?").run(f.id);
        findingsMarkedDuplicate++;
      }
    }
  }
  return { cellsMarkedDup, findingsMarkedDuplicate };
}

function matchRuleList(rules: DupRuleRow[], host: string, feature: string, cls: string): DupRuleRow | null {
  const c = String(cls ?? "").trim().toLowerCase();
  for (const rule of rules) {
    if (rule.cls !== "*" && String(rule.cls).toLowerCase() !== c) continue;
    if (!hostMatches(host, rule.host_glob)) continue;
    if (rule.feature_glob && rule.feature_glob.trim() && !globMatch(feature, rule.feature_glob)) continue;
    return rule;
  }
  return null;
}

export function formatDupRule(r: DupRuleRow): string {
  return `D#${r.id} host=${r.host_glob} cls=${r.cls} feature=${r.feature_glob ?? "*"} ref=${r.report_ref ?? "-"} — ${r.reason ?? ""}`;
}

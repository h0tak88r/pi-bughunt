import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import {
  addApproval,
  addFinding,
  createRun,
  finishCell,
  getBlocker,
  getCell,
  getRun,
  insertDreamCells,
  latestRun,
  listApprovals,
  answerBlocker,
  listBlind,
  listBlockers,
  setAllowance,
  listCells,
  listFeatures,
  listFindings,
  listHosts,
  openDb,
  removeApproval,
  renderStatus,
  resetRunningCells,
  setRunScope,
  updateFinding,
  updateRunStatus,
  upsertFeature,
  upsertHost,
  type CellRow,
  type RunRow,
} from "./ledger.ts";
import { checkHost, dbPath, stateDir, type Allowance, type ScopeConfig } from "./scope.ts";
import { scopeFromBrief } from "./brief.ts";
import { killBrowsers } from "./browser.ts";
import { blindMissing, pollBlind } from "./blind.ts";
import { exactHosts, featuresFromUrls, probeHosts, readHostsFile, reconRootsFromScope, toolInventory, toolRecon } from "./recon.ts";
import { isRunStopped, liveLoop } from "./runs.ts";
import { effortFor, researchHeader, saveSetting, settings, settingsFile } from "./settings.ts";
import { applyAsmPlan, fetchAsmCorpus, parseAsmCorpus, previewAsmApply } from "./asmrecon.ts";
import { applyMatrix, CLASS_BY_ID } from "./matrix.ts";
import { clampAllowance, permitted, runPlannerRound } from "./planner.ts";
import { runDreamRound, type DreamResult } from "./dreamer.ts";
import { runCellWorker, runDirFor, scopeFromRun } from "./worker.ts";
import { runValidator } from "./validator.ts";
import { runPool } from "./pool.ts";
import { addDupRule, formatDupRule, listDupRules, reconcileDuplicates, removeDupRule } from "./dedup.ts";
import { notify } from "./notify.ts";
import { autoarAuth, programFindings, syncRun } from "./autoar.ts";
import { loadAccounts } from "./accounts.ts";
import { listKnown, matchKnown, saveKnown } from "./known.ts";
import { endpointsOf } from "./notes.ts";
import { addAccountHosts, dropSilentHosts, parkHopeless } from "./preflight.ts";
import { runPractice } from "./practice.ts";
import { createDashboardServer } from "./dashboard.ts";

const DEFAULT_GOAL = "a High or Critical bug";
const MAX_MATRIX_CELLS = 40;

interface Parsed {
  command: string;
  positional: string[];
  flags: Record<string, string | boolean | string[]>;
  cells: number[];
}

function parseArgs(argv: string[]): Parsed {
  const flags: Record<string, string | boolean | string[]> = {};
  const positional: string[] = [];
  const cells: number[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      let key = eq > 0 ? a.slice(2, eq) : a.slice(2);
      let val: string | boolean = true;
      if (eq > 0) val = a.slice(eq + 1);
      else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) val = argv[++i];
      if (key === "cell") {
        for (const tok of String(val).split(",")) {
          const n = Number(tok);
          if (Number.isFinite(n) && n > 0) cells.push(n);
        }
      } else if (key === "in-scope" || key === "out-of-scope" || key === "third-party" || key === "test-hosts" || key === "ids") {
        const prev = (flags[key] as string[] | undefined) ?? [];
        for (const tok of String(val).split(",")) if (tok.trim()) prev.push(tok.trim().toLowerCase());
        flags[key] = prev;
      } else {
        flags[key] = val;
      }
    } else {
      positional.push(a);
    }
  }
  return { command: positional[0] ?? "", positional: positional.slice(1), flags, cells };
}

function strFlag(flags: Parsed["flags"], key: string, fallback = ""): string {
  const v = flags[key];
  if (typeof v === "string") return v;
  return fallback;
}

function numFlag(flags: Parsed["flags"], key: string, fallback: number): number {
  const v = Number(strFlag(flags, key, ""));
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

function boolFlag(flags: Parsed["flags"], key: string): boolean {
  const v = flags[key];
  return v === true || v === "true" || v === "1";
}

function resolveRun(db: DatabaseSync, flags: Parsed["flags"]): RunRow {
  const id = Number(strFlag(flags, "run", ""));
  if (Number.isFinite(id) && id > 0) {
    const run = getRun(db, id);
    if (!run) throw new Error(`run #${id} not found in ${dbPath()}`);
    return run;
  }
  const target = strFlag(flags, "target", "");
  const run = latestRun(db, target || undefined);
  if (!run) throw new Error("no run found in the ledger; run `pi-bughunt init` first (pi-bughunt help shows how)");
  return run;
}

function scopeFileFor(runId: number): string {
  const dir = path.join(runDirFor(runId), "scopes");
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, "scope.json");
}

function writeScopeFile(run: RunRow, scope: ScopeConfig): string {
  const file = scopeFileFor(run.id);
  fs.writeFileSync(file, JSON.stringify(scope, null, 2) + "\n", { mode: 0o600 });
  return file;
}

const onOff = (flags: Parsed["flags"], key: string): boolean | undefined => {
  const v = flags[key];
  if (v === undefined) return undefined;
  if (v === true || v === "on" || v === "yes") return true;
  if (v === "off" || v === "no") return false;
  throw new Error(`--${key} takes on or off`);
};

function applyMay(scope: ScopeConfig, flags: Parsed["flags"]): void {
  const script = onOff(flags, "scripts");
  const blind = onOff(flags, "blind-xss");
  scope.may = { script: script ?? scope.may?.script ?? true, blind_xss: blind ?? scope.may?.blind_xss ?? false };
}

async function cmdInit(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const list = (key: string) => (Array.isArray(parsed.flags[key]) ? (parsed.flags[key] as string[]) : undefined);
  const rawBrief = strFlag(parsed.flags, "brief", "");
  const target = strFlag(parsed.flags, "target", "") || (rawBrief ? path.basename(path.dirname(path.resolve(rawBrief))) : (list("in-scope")?.[0] ?? "").replace(/^\*\./, ""));
  if (!target) throw new Error("name the program: pi-bughunt init --target NAME --in-scope '*.example.com' (or --brief FILE)");
  const goal = strFlag(parsed.flags, "goal", DEFAULT_GOAL);
  const briefPath = rawBrief ? path.resolve(rawBrief) : "";
  if (briefPath && !(fs.existsSync(briefPath) && fs.statSync(briefPath).isFile())) throw new Error(`brief not found: ${briefPath}`);
  const scope: ScopeConfig = briefPath ? scopeFromBrief(briefPath) : { in_scope: [], out_of_scope: [], third_party: [], max_requests: 10, min_interval_ms: 2000 };
  if (list("in-scope")) scope.in_scope = list("in-scope")!;
  if (list("out-of-scope")) scope.out_of_scope = [...new Set([...(scope.out_of_scope ?? []), ...list("out-of-scope")!])];
  if (list("third-party")) scope.third_party = list("third-party")!;
  if (list("test-hosts")) scope.test_hosts = list("test-hosts")!;
  applyMay(scope, parsed.flags);
  const given = strFlag(parsed.flags, "accounts", "");
  const accountsFile = given ? path.resolve(given) : briefPath ? path.join(path.dirname(briefPath), "auth.json") : "";
  if (given && !loadAccounts(accountsFile).length) throw new Error(`no accounts could be read from ${accountsFile}`);
  if (accountsFile && fs.existsSync(accountsFile)) scope.accounts_file = accountsFile;
  if (!scope.in_scope.length) throw new Error(`no in-scope hosts ${briefPath ? `could be read from ${briefPath}` : "given"}; pass --in-scope a,b`);
  const program = strFlag(parsed.flags, "program", target);
  const runId = createRun(db, { target, program, goal, brief_path: briefPath, scope_json: JSON.stringify(scope) });
  const run = getRun(db, runId)!;
  writeScopeFile(run, scope);
  console.log(`INIT run #${runId} target=${target} program=${program}`);
  console.log(`  goal: ${goal}`);
  console.log(`  brief: ${briefPath || "(none)"}`);
  console.log(`  in scope: ${scope.in_scope.join(", ")}`);
  console.log(`  out of scope: ${(scope.out_of_scope ?? []).join(", ") || "(nothing named)"}`);
  console.log(`  third party, never tested: ${(scope.third_party ?? []).join(", ") || "(none)"}`);
  printSafety(scope);
  console.log(`  requests: one at a time per host, ${scope.min_interval_ms} ms apart, ${scope.max_requests} per check; header ${researchHeader().name}: ${researchHeader().value}`);
  console.log(`  ledger: ${dbPath()}`);
  console.log(`Check the scope above against the program's page. Next: pi-bughunt recon`);
}

function printSafety(scope: ScopeConfig): void {
  console.log(`  test hosts: ${(scope.test_hosts ?? []).join(", ") || "(none: every host is treated as production)"}`);
  const accounts = loadAccounts(scope.accounts_file);
  console.log(`  our accounts: ${accounts.map((a) => `${a.name}@${a.host}`).join(", ") || "(none)"}`);
  console.log(`  the planner may hand out: scripts ${scope.may?.script === false ? "off" : "on"}, blind XSS ${scope.may?.blind_xss ? "on" : "off"}`);
}

/** Show or change which hosts are test hosts and where our accounts are. */
function cmdScope(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const scope = JSON.parse(run.scope_json || "{}") as ScopeConfig;
  if (Array.isArray(parsed.flags["test-hosts"])) scope.test_hosts = (parsed.flags["test-hosts"] as string[]).filter((h) => h !== "none");
  const accounts = strFlag(parsed.flags, "accounts", "");
  if (accounts) {
    scope.accounts_file = path.resolve(accounts);
    if (!loadAccounts(scope.accounts_file).length) throw new Error(`no accounts could be read from ${scope.accounts_file}`);
  }
  applyMay(scope, parsed.flags);
  setRunScope(db, run.id, JSON.stringify(scope));
  writeScopeFile(run, scope);
  console.log(`SCOPE run #${run.id} target=${run.target}`);
  console.log(`  in scope: ${(scope.in_scope ?? []).join(", ")}`);
  printSafety(scope);
}

/** The operator's yes for one real record on production. */
function cmdAllow(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const sub = parsed.positional[0] ?? "";
  if (sub === "rm") {
    const id = Number(parsed.positional[1]);
    console.log(removeApproval(db, id) ? `ALLOW #${id} removed` : `ALLOW #${id} not found`);
    return;
  }
  const host = strFlag(parsed.flags, "host", "");
  const ids = (parsed.flags["ids"] as string[] | undefined) ?? [];
  if (host || ids.length) {
    const reason = strFlag(parsed.flags, "reason", "");
    if (!host || !ids.length || !reason) throw new Error('usage: pi-bughunt allow --host HOST --ids 1[,2] [--cell N] --reason "..."');
    if (host.includes("*")) throw new Error("name one host, without a wildcard");
    if (ids.length > 3) throw new Error("at most 3 ids at a time");
    if (!checkHost(host, scopeFromRun(run)).allowed) throw new Error(`${host} is not in scope`);
    const id = addApproval(db, { run_id: run.id, host, ids, cell_id: parsed.cells[0] ?? null, reason });
    console.log(`ALLOW #${id}: ids ${ids.join(", ")} on ${host}${parsed.cells[0] ? ` for cell #${parsed.cells[0]}` : " for every cell of this run"}`);
  }
  const rows = listApprovals(db, run.id);
  console.log(`APPROVED IDS (${rows.length})`);
  for (const r of rows) console.log(`  #${r.id} ${r.host} ids=${(JSON.parse(r.ids) as string[]).join(",")} cell=${r.cell_id ?? "all"} — ${r.reason ?? ""}`);
}

/** Copy the program's known bugs from AutoAR (read only) for the duplicate check. */
async function pullKnown(db: DatabaseSync, run: RunRow): Promise<string> {
  if (!autoarAuth()) return "known bugs: AutoAR is not set up, so duplicates are found only by your own `dup add` rules";
  try {
    const n = saveKnown(db, run.program, await programFindings(run.program));
    return `known bugs: ${n} read from AutoAR`;
  } catch (e) {
    const have = listKnown(db, run.program).length;
    return `known bugs: AutoAR not reachable (${(e instanceof Error ? e.message : String(e)).slice(0, 120)}); using ${have} from the last time${have ? "" : ", so duplicates will NOT be noticed"}`;
  }
}

async function cmdRecon(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const scope = scopeFromRun(run);
  const dryRun = boolFlag(parsed.flags, "dry-run");
  const roots = reconRootsFromScope(scope);
  const hostsFile = strFlag(parsed.flags, "hosts", "");
  let source = strFlag(parsed.flags, "source", "auto").trim().toLowerCase();
  if (source === "auto") source = hostsFile ? "hosts" : autoarAuth() ? "autoar" : (await toolInventory()).tools.subfinder ? "tools" : "hosts";
  if (!["autoar", "tools", "hosts"].includes(source)) throw new Error(`unknown --source ${source} (auto, autoar, tools or hosts)`);
  console.log(`RECON run #${run.id} target=${run.target} source=${source}${dryRun ? " (dry-run: nothing is saved, no target is contacted)" : ""}`);
  console.log(`  below: ${roots.join(", ")}`);

  if (source === "autoar") {
    try {
      const raw = await fetchAsmCorpus(roots, (l) => console.log(`  ${l}`));
      const plan = parseAsmCorpus(raw, scope);
      const counts = dryRun ? previewAsmApply(db, run.id, plan) : applyAsmPlan(db, run.id, plan);
      console.log("  asm per-root:");
      for (const s of plan.perRoot) {
        console.log(
          `    ${s.root}: subdomains=${s.subdomains} live=${s.live} endpoints=${s.endpoints} (kept=${s.endpointsKept} dropped=${s.endpointsDropped}) js=${s.js} (kept=${s.jsKept} dropped=${s.jsDropped}) hosts kept=${s.hostsKept} dropped=${s.hostsDropped} features=${s.features}`,
        );
      }
      console.log(`  asm hosts: added=${counts.hostsAdded} updated=${counts.hostsUpdated} (live=${counts.hostsLive} blocked=${counts.hostsBlocked})`);
      console.log(`  asm features: added=${counts.featuresAdded} updated=${counts.featuresUpdated} duplicate-skipped=${plan.duplicateFeatures}`);
      console.log(
        `  asm out-of-scope dropped: hosts=${plan.droppedHosts.length} rows=${plan.droppedRows}${plan.droppedHosts.length ? ` (${plan.droppedHosts.slice(0, 8).join(", ")}${plan.droppedHosts.length > 8 ? ", ..." : ""})` : ""}`,
      );
      if (dryRun) {
        console.log(`  dry-run: no DB writes; would upsert ${plan.hosts.length} hosts and ${plan.features.length} features (${counts.hostsAdded} hosts new, ${counts.featuresAdded} features new)`);
        const sampleLive = plan.hosts.filter((h) => h.status === "live").slice(0, 6);
        if (sampleLive.length) console.log(`  dry-run sample live hosts: ${sampleLive.map((h) => `${h.host}[${h.status}${h.tech ? `:${h.tech}` : ""}]`).join(" ; ")}`);
        console.log(`  dry-run sample features: ${plan.features.slice(0, 8).map((f) => `${f.host} ${f.name} ${f.method} ${f.endpoint}`).join(" ; ")}`);
      }
    } catch (e) {
      const msg = (e instanceof Error ? e.message : String(e)).replace(/Bearer\s+\S+/gi, "Bearer <redacted>");
      console.log(`  asm corpus failed: ${msg.slice(0, 200)} `);
    }
  }

  if (source === "tools") {
    if (dryRun) {
      const inv = await toolInventory();
      console.log(`  tools${settings().recon?.ssh ? ` on ${settings().recon!.ssh}` : ""}: ${inv.reachable ? Object.entries(inv.tools).map(([t, ok]) => `${t}=${ok ? "yes" : "no"}`).join(" ") : inv.error}`);
    } else {
      const res = await toolRecon(roots, scope, (l) => console.log(`  ${l}`));
      for (const h of res.hosts) upsertHost(db, run.id, { ...h, tech: h.tech || null });
      for (const f of res.features) upsertFeature(db, run.id, f);
      console.log(`  tools: ${res.hosts.length} hosts, ${res.features.length} features`);
      for (const e of res.errors) console.log(`  note: ${e}`);
    }
  }
  const listed = hostsFile ? readHostsFile(hostsFile) : { hosts: [], urls: [] };
  const known = new Set(listHosts(db, run.id).filter((h) => h.status === "live").map((h) => h.host));
  const probe = [...new Set([...exactHosts(scope), ...listed.hosts])].filter((h) => checkHost(h, scope).allowed && !known.has(h));
  const dropped = listed.hosts.filter((h) => !checkHost(h, scope).allowed);
  if (dropped.length) console.log(`  not in scope, left out: ${dropped.slice(0, 10).join(", ")}${dropped.length > 10 ? ` and ${dropped.length - 10} more` : ""}`);
  if (dryRun) console.log(`  would send one GET / to: ${probe.join(", ") || "(no host)"}`);
  else {
    if (probe.length) {
      const res = await probeHosts(probe, scope, { runDir: runDirFor(run.id), urls: listed.urls, log: (l) => console.log(`  ${l}`) });
      for (const h of res.hosts) upsertHost(db, run.id, { ...h, tech: h.tech || null });
      for (const f of res.features) upsertFeature(db, run.id, f);
    }
    for (const f of featuresFromUrls(listed.urls, scope, "your list")) upsertFeature(db, run.id, f);
  }
  const byStatus: Record<string, number> = {};
  for (const h of listHosts(db, run.id)) byStatus[h.status] = (byStatus[h.status] ?? 0) + 1;
  console.log(`  in the ledger: hosts ${Object.entries(byStatus).map(([k, v]) => `${k}=${v}`).join(" ") || "none"}, features ${listFeatures(db, run.id).length}`);
  if (!byStatus.live) console.log(`  No live host yet. Give a list with --hosts FILE, or name exact hosts with init --in-scope.`);
}

function printMatrixPreview(db: DatabaseSync, runId: number, candidateCount: number, inserted: number, caps: { maxCells: number }): void {
  const queued = listCells(db, runId, "queued");
  console.log(`MATRIX run #${runId}: ${candidateCount} candidate cells ranked; ${queued.length} queued in ledger (cap ${caps.maxCells}); ${inserted} newly inserted`);
  const byClass = new Map<string, number>();
  for (const c of queued) byClass.set(c.cls, (byClass.get(c.cls) ?? 0) + 1);
  console.log(`  classes: ${[...byClass.entries()].map(([k, v]) => `${k}=${v}`).join(" ")}`);
  console.log(`  top queued cells:`);
  for (const c of queued.slice(0, 25)) {
    console.log(`    #${c.id} ${c.host} :: ${c.feature} :: ${c.cls} — ${(c.hint ?? "").replace(/\s+/g, " ").slice(0, 140)}`);
  }
  if (queued.length > 25) console.log(`    ... and ${queued.length - 25} more queued cells (see status)`);
  const preview = queued.slice(0, 3);
  console.log(`  PLANNER PREVIEW (dry-run: planner model not called, no worker run): planner round 1 may pick at most 3 of the queued cells, e.g.:`);
  for (const c of preview) console.log(`    #${c.id} ${c.host} :: ${c.feature} :: ${c.cls}`);
}

async function cmdPlan(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const scope = scopeFromRun(run);
  const allowedHost = (h: string) => checkHost(h, scope).allowed;
  const maxCells = Math.min(MAX_MATRIX_CELLS, numFlag(parsed.flags, "max-cells", MAX_MATRIX_CELLS));
  if (boolFlag(parsed.flags, "dry-run")) {
    const { inserted, candidates } = applyMatrix(db, run.id, { maxCells, allowedHost });
    printMatrixPreview(db, run.id, candidates.length, inserted.length, { maxCells });
    console.log("  dry-run: no worker started, no planner/dreamer model call");
    return;
  }
  const res = await runPlannerRound(db, run, { buildMatrix: true, maxCells, log: (l) => console.log(`  ${l}`) });
  console.log(`PLANNER ROUND ${res.roundNumber} (round #${res.roundId}, ${res.model}) run #${run.id}`);
  console.log(`  assessment: ${res.assessment}`);
  console.log(`  done: ${res.done}`);
  console.log(`  matrix: ${res.totalCells} cells, ${res.queuedCount} queued`);
  console.log(`  selected (${res.selected.length}, max 3):`);
  for (const s of res.selected) console.log(`    #${s.cell_id} ${s.cell.host} :: ${s.cell.feature} :: ${s.cell.cls} (${allowText(s.allow)}): ${s.why}`);
  if (res.needs_operator.length) console.log(`  needs_operator: ${res.needs_operator.join(" | ")}`);
  console.log(`  prompt: ${res.promptRef}`);
}

function allowText(a: Allowance): string {
  return [a.script ? "script" : "", a.blind_xss ? "blind XSS" : "", a.requests ? `${a.requests} requests` : ""].filter(Boolean).join(", ") || "single requests";
}

function dreamStatePath(runId: number): string {
  return path.join(runDirFor(runId), "dreamer-state.json");
}

export function countAnswerFiles(runId: number): number {
  const dir = path.join(runDirFor(runId), "answers");
  return fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith(".md")).length : 0;
}

function lastDreamCount(runId: number): number {
  try {
    const j = JSON.parse(fs.readFileSync(dreamStatePath(runId), "utf8")) as { lastAnswerCount?: number };
    return Number(j.lastAnswerCount) || 0;
  } catch {
    return 0;
  }
}

function markDreamed(runId: number, count = countAnswerFiles(runId)): void {
  const p = dreamStatePath(runId);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify({ lastAnswerCount: count, at: new Date().toISOString() }, null, 2) + "\n", { mode: 0o600 });
}

/** True when at least 6 new worker answers appeared since the last dreamer call. */
export function dreamDue(answerCount: number, lastCount: number): boolean {
  return answerCount - lastCount >= 6;
}

async function maybeDream(db: DatabaseSync, run: RunRow, log: (line: string) => void): Promise<(DreamResult & { inserted: number; skippedDup: number }) | null> {
  const answers = countAnswerFiles(run.id);
  const last = lastDreamCount(run.id);
  if (!dreamDue(answers, last)) return null;
  log(`dreamer: ${answers - last} new answers since last dream (>=6) — calling dreamer`);
  const res = await runDreamRound(db, run, { log });
  const ins = insertDreamCells(db, run.id, res.ideas);
  markDreamed(run.id, answers);
  log(`dreamer: ${res.ideas.length} grounded ideas, ${ins.inserted} new cells queued, ${ins.dup} duplicate-class skipped`);
  await notify(`[pi-bughunt] run #${run.id} dreamer: ${res.ideas.length} ideas, ${ins.inserted} new cells queued`);
  return { ...res, inserted: ins.inserted, skippedDup: ins.dup };
}

async function cmdDream(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const res = await runDreamRound(db, run, { log: (l) => console.log(`  ${l}`) });
  const ins = insertDreamCells(db, run.id, res.ideas);
  markDreamed(run.id);
  console.log(`DREAMER ROUND (round #${res.roundId}, ${res.model}) run #${run.id}`);
  console.log(`  read answers: ${res.readAnswers.join(", ") || "(none)"}`);
  console.log(`  ideas: ${res.ideas.length}${res.dropped ? ` (${res.dropped} dropped: quote not found in any answer)` : ""}`);
  res.ideas.forEach((idea, i) => {
    console.log(`  ${i + 1}. [${idea.kind}] ${idea.text}`);
    for (const e of idea.evidence) console.log(`     evidence ${e.test}: "${e.quote.replace(/\s+/g, " ").slice(0, 220)}"`);
  });
  console.log(`  cells queued from ideas: ${ins.inserted}${ins.dup ? ` (${ins.dup} skipped as duplicate class)` : ""}`);
  console.log(`  prompt: ${res.promptRef}`);
}

function printWorkerOutcome(outcome: Awaited<ReturnType<typeof runCellWorker>>): void {
  console.log(`  worker: state=${outcome.state} verdict=${outcome.verdict ?? "-"} session=${outcome.sessionId || "-"}${outcome.timedOut ? " TIMED_OUT" : ""}`);
  const summary = outcome.parsed.summary || outcome.answer.replace(/\s+/g, " ").trim().slice(0, 400);
  console.log(`  summary: ${summary}`);
  if (outcome.parsed.leads.length) console.log(`  leads: ${outcome.parsed.leads.join(" | ")}`);
  console.log(`  evidence: ${outcome.evidenceDir}`);
  console.log(`  answer: ${outcome.answerPath}`);
}

function clampWorkers(v: number): number {
  return Math.max(1, Math.min(12, Math.floor(v || 1)));
}

async function processCell(
  db: DatabaseSync,
  run: RunRow,
  scope: ScopeConfig,
  file: string,
  briefText: string,
  cell: CellRow,
): Promise<{ skipped?: boolean; blocked?: boolean; findingId?: number; val?: Awaited<ReturnType<typeof runValidator>> }> {
  const fresh = getCell(db, cell.id) ?? cell;
  if (fresh.state === "running" || fresh.state === "done" || fresh.state === "dup") {
    console.log(`WORKER cell #${fresh.id}: already ${fresh.state}; skipped`);
    return { skipped: true };
  }
  const decision = checkHost(fresh.host, scope);
  if (!decision.allowed) {
    finishCell(db, fresh.id, { state: "failed", verdict: "blocked" });
    console.log(`WORKER cell #${fresh.id}: BLOCKED host ${fresh.host} (${decision.reason}); not started`);
    return { blocked: true };
  }
  console.log(`WORKER cell #${fresh.id}: ${fresh.host} :: ${fresh.feature} :: ${fresh.cls}`);
  const outcome = await runCellWorker({ db, dbPath: file, run, scope, briefPath: run.brief_path, briefText }, fresh);
  printWorkerOutcome(outcome);
  if (outcome.verdict === "confirmed") {
    const title = `${CLASS_BY_ID.get(fresh.cls)?.name ?? fresh.cls} in ${fresh.feature} on ${fresh.host}`;
    const findingId = addFinding(db, {
      run_id: run.id,
      cell_id: fresh.id,
      host: fresh.host,
      title,
      severity: outcome.parsed.severity,
      summary: outcome.parsed.summary,
      evidence_path: outcome.evidenceDir,
      validator_state: "pending",
      report_state: "none",
    });
    const known = matchKnown(db, run.program, fresh.host, fresh.cls, endpointsOf(outcome.evidenceDir));
    const dup = known.find((k) => k.sure);
    if (dup) {
      const what = `same endpoint as AutoAR ${dup.row.id} (${dup.row.status}): ${dup.endpoint}`;
      updateFinding(db, findingId, { report_state: "duplicate", validator_state: "skipped", summary: `Duplicate, ${what}. ${outcome.parsed.summary}` });
      finishCell(db, fresh.id, { state: "dup" });
      console.log(`  FINDING #${findingId}: duplicate, ${what}; validator not started`);
      return { findingId };
    }
    console.log(`  FINDING #${findingId} recorded (validator=pending) — starting independent validator session`);
    const val = await runValidator(db, run, fresh, outcome.answer, { dbPath: file, scope, findingId });
    console.log(`  validator: verdict=${val.verdict} reproduced=${val.reproduced} severity=${val.severity} session=${val.sessionId || "-"}${val.timedOut ? " TIMED_OUT" : ""}`);
    console.log(`  proof check: ${val.proof}`);
    if (known.length) {
      const near = known.slice(0, 3).map((k) => `AutoAR ${k.row.id} (${k.endpoint})`).join(", ");
      updateFinding(db, findingId, { summary: `${val.summary} Possible duplicate of ${near}: compare before reporting.`.trim() });
      console.log(`  possible duplicate of ${near}`);
    }
    console.log(`  validator summary: ${val.summary}`);
    console.log(`  validator answer: ${val.answerPath}`);
    await notify(`[pi-bughunt] validator verdict=${val.verdict} reproduced=${val.reproduced} severity=${val.severity} for finding #${findingId} (run #${run.id} cell #${fresh.id})`);
    return { findingId, val };
  }
  return {};
}

/** A blind XSS payload can run days later, so every round and `pi-bughunt blind` look again. */
async function lookForBlind(db: DatabaseSync, run: RunRow): Promise<void> {
  if (!listBlind(db, run.id).length || blindMissing()) return;
  try {
    for (const hit of await pollBlind(db, run)) {
      console.log(`BLIND XSS ran: finding #${hit.findingId}, payload of cell #${hit.row.cell_id ?? "-"} in ${hit.report.uri || hit.report.origin}`);
      await notify(`[pi-bughunt] run #${run.id}: a blind XSS payload ran, look at finding #${hit.findingId}`);
    }
  } catch (e) {
    console.log(`blind XSS: AutoAR not reachable (${(e instanceof Error ? e.message : String(e)).slice(0, 120)})`);
  }
}

async function cmdBlind(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  await lookForBlind(db, run);
  const rows = listBlind(db, run.id);
  console.log(`BLIND XSS run #${run.id} (${rows.length} payloads)${blindMissing() ? `: ${blindMissing()}` : ""}`);
  for (const b of rows) console.log(`  ${b.payload_id} cell #${b.cell_id ?? "-"} ${b.host} ran ${b.hits} times; placed in ${(JSON.parse(b.places) as string[]).join("; ") || "(not noted)"}`);
}

function cmdAnswer(db: DatabaseSync, parsed: Parsed): void {
  const id = Number(parsed.positional[0]);
  const text = parsed.positional.slice(1).join(" ").trim();
  if (!(id > 0) || !text) throw new Error('usage: pi-bughunt answer NUMBER "your answer"');
  console.log(answerBlocker(db, id, text) ? `ANSWER saved for question #${id}; the planner reads it in its next round` : `question #${id} not found`);
}

function cmdConfig(parsed: Parsed): void {
  const [sub, name, ...rest] = parsed.positional;
  if (sub === "set" || sub === "unset") {
    if (!name || (sub === "set" && !rest.length)) throw new Error("usage: pi-bughunt config set NAME VALUE | config unset NAME");
    saveSetting(name, sub === "unset" ? "" : rest.join(" "));
  } else if (sub) throw new Error(`unknown: config ${sub} (use set or unset)`);
  const shown = { ...settings(), ...(settings().discord_webhook ? { discord_webhook: "(set)" } : {}) };
  console.log(`${settingsFile()}\n${JSON.stringify(shown, null, 2)}`);
  console.log(`Effort in use: ${(["chat", "planner", "dreamer", "worker", "script_worker", "validator"] as const).map((r) => `${r} ${effortFor(r) ?? "(as in Pi)"}`).join(", ")}`);
  console.log("Names: header.name, header.value, user_agent, models.worker, models.planner, models.dreamer, effort.(chat|planner|dreamer|worker|script_worker|validator), autoar.url, autoar.token_file, autoar.platform, discord_webhook, skills_dirs, state_dir, recon.ssh, recon.ssh_key, python");
}

async function runLoop(db: DatabaseSync, run: RunRow, parsed: Parsed, mode: "run" | "hunt"): Promise<void> {
  const file = dbPath();
  const scope = scopeFromRun(run);
  const briefText = run.brief_path && fs.existsSync(run.brief_path) ? fs.readFileSync(run.brief_path, "utf8") : "";
  const workers = clampWorkers(numFlag(parsed.flags, "workers", mode === "hunt" ? 4 : 1));
  const maxRounds = Math.max(1, Math.floor(numFlag(parsed.flags, "rounds", mode === "hunt" ? 10 : 1)));
  const maxCells = Math.max(1, Math.min(MAX_MATRIX_CELLS, Math.floor(numFlag(parsed.flags, "max-cells", workers > 1 ? 12 : 3))));
  let explicitCells = [...new Set(parsed.cells)].slice();
  const hadExplicitFlag = parsed.cells.length > 0;
  const totalRounds = hadExplicitFlag ? 1 : maxRounds;

  console.log(await pullKnown(db, run));
  const accountHosts = await addAccountHosts(db, run, scope);
  const withAccounts = [...new Set(loadAccounts(scope.accounts_file).map((a) => a.host))];
  if (withAccounts.length) console.log(`accounts: ${accountHosts.length} of ${withAccounts.length} hosts with our accounts answer (${accountHosts.join(", ") || "none"})`);

  if (hadExplicitFlag && ["script", "blind-xss", "requests"].some((k) => parsed.flags[k] !== undefined)) {
    // Checks the operator names himself get what he says, inside the run's own limits.
    const may = await permitted(scope);
    const allow = clampAllowance({ script: boolFlag(parsed.flags, "script"), blind_xss: boolFlag(parsed.flags, "blind-xss"), requests: numFlag(parsed.flags, "requests", 0) }, may, "chosen by the operator");
    for (const id of explicitCells) setAllowance(db, id, allow);
    console.log(`allowed for these checks: ${allowText(allow)}`);
  }

  for (let round = 1; round <= totalRounds; round++) {
    await lookForBlind(db, run);
    if (isRunStopped(db, run.id)) {
      console.log(`STOP run #${run.id}: stop file/status found before round ${round}`);
      break;
    }
    const wasExplicit = hadExplicitFlag && explicitCells.length > 0;
    let cellIds: number[] = [];
    if (wasExplicit) {
      cellIds = explicitCells.slice();
      explicitCells = [];
      console.log(`ROUND ${round}/${totalRounds} explicit cells: ${cellIds.map((id) => `#${id}`).join(", ")} workers=${workers}`);
    } else {
      const plan = await runPlannerRound(db, run, { buildMatrix: true, maxCells: MAX_MATRIX_CELLS, maxSelect: maxCells, log: (l) => console.log(`  ${l}`) });
      console.log(`PLANNER ROUND ${plan.roundNumber} (round #${plan.roundId}, ${plan.model})`);
      console.log(`  assessment: ${plan.assessment}`);
      console.log(`  done=${plan.done} queued=${plan.queuedCount} matrix=${plan.totalCells} maxSelect=${maxCells}`);
      if (plan.needs_operator.length) console.log(`  needs_operator: ${plan.needs_operator.join(" | ")}`);
      for (const q of plan.newBlockers) await notify(`[pi-bughunt] new blocker (run #${run.id}): ${q}`);
      for (const s of plan.selected) console.log(`  picked #${s.cell_id} ${s.cell.host} :: ${s.cell.feature} :: ${s.cell.cls} (${allowText(s.allow)}): ${s.why}`);
      if (plan.done) {
        console.log("PLANNER: done=true — stopping");
        break;
      }
      cellIds = plan.selected.map((s) => s.cell_id);
      if (!cellIds.length) {
        console.log("  no cells selected; nothing to run");
        break;
      }
    }
    let jobs: CellRow[] = [];
    for (const id of cellIds) {
      const cell = getCell(db, id);
      if (!cell) {
        console.log(`WORKER cell #${id}: not found in ledger; skipped`);
        continue;
      }
      if (cell.state === "running" || cell.state === "done" || cell.state === "dup") {
        console.log(`WORKER cell #${cell.id}: already ${cell.state}; skipped`);
        continue;
      }
      jobs.push(cell);
    }
    const asked = jobs.length;
    jobs = await dropSilentHosts(db, jobs);
    if (jobs.length < asked) console.log(`preflight: ${asked - jobs.length} cells parked, their host does not answer`);
    if (jobs.length) {
      console.log(`POOL round ${round}: ${jobs.length} cells, workers=${workers}, one per host`);
      const results = await runPool(
        jobs,
        async (cell: CellRow) => {
          try {
            return await processCell(db, run, scope, file, briefText, cell);
          } catch (e) {
            const msg = e instanceof Error ? e.message : String(e);
            console.log(`WORKER cell #${cell.id}: error ${msg}`);
            try {
              finishCell(db, cell.id, { state: "failed", verdict: "blocked" });
            } catch {
              /* ignore */
            }
            return { error: msg };
          }
        },
        { workers, maxPerHost: 1, hostOf: (c: CellRow) => c.host, shouldStop: () => isRunStopped(db, run.id) },
      );
      for (const r of results) {
        if (r.skipped) console.log(`WORKER cell #${(r.item as CellRow).id}: skipped (stop requested)`);
        if (r.error) console.log(`  pool error cell #${(r.item as CellRow).id}: ${r.error}`);
      }
    }
    if (!wasExplicit) {
      const dream = await maybeDream(db, run, (l) => console.log(`  ${l}`));
      if (dream) console.log(`DREAMER ROUND (round #${dream.roundId}, ${dream.model}) ideas=${dream.ideas.length} cellsQueued=${dream.inserted}`);
    } else {
      break;
    }
  }
  await lookForBlind(db, run);
  const counts: Record<string, number> = {};
  for (const c of listCells(db, run.id)) counts[c.state] = (counts[c.state] ?? 0) + 1;
  const findings = listFindings(db, run.id);
  const summary = `cells ${Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(" ")} findings=${findings.length}`;
  console.log(`${mode.toUpperCase()} finished run #${run.id}: ${summary}`);
  await notify(`[pi-bughunt] run #${run.id} (${run.target}) finished: ${summary}`);
}

/** One loop per run at a time; a run that was stopped starts again. */
async function startLoop(db: DatabaseSync, parsed: Parsed, mode: "run" | "hunt"): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const other = liveLoop(run.id);
  if (other) throw new Error(`run #${run.id} is already being worked on (process ${other}); see \`pi-bughunt status\`, or \`pi-bughunt stop\` and wait until its workers end`);
  const lock = path.join(runDirFor(run.id), "loop.pid");
  fs.mkdirSync(path.dirname(lock), { recursive: true });
  fs.writeFileSync(lock, String(process.pid));
  try {
    if (run.status === "stopped") {
      updateRunStatus(db, run.id, "active");
      console.log(`run #${run.id} was stopped; it starts again`);
    }
    await runLoop(db, run, parsed, mode);
  } finally {
    fs.rmSync(lock, { force: true });
  }
}

async function cmdDup(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const sub = (parsed.positional[0] ?? "list").toLowerCase();
  if (sub === "list") {
    const rules = listDupRules(db);
    console.log(`DUP RULES (${rules.length})`);
    for (const r of rules) console.log(`  ${formatDupRule(r)}`);
    return;
  }
  if (sub === "pull") {
    const run = resolveRun(db, parsed.flags);
    console.log(`${run.program}: ${await pullKnown(db, run)}`);
    for (const k of listKnown(db, run.program)) console.log(`  AutoAR ${k.id} (${k.status}, ${k.severity}) ${k.host}: ${k.title.slice(0, 110)} ${k.endpoints}`);
    return;
  }
  if (sub === "add") {
    const host = strFlag(parsed.flags, "host", "");
    const cls = strFlag(parsed.flags, "cls", "");
    if (!host || !cls) throw new Error("usage: pi-bughunt dup add --host '<glob>' --cls <cls|*> [--feature '<glob>'] --ref <id> --reason \"...\"");
    const id = addDupRule(db, {
      host_glob: host,
      cls,
      feature_glob: strFlag(parsed.flags, "feature", "") || null,
      report_ref: strFlag(parsed.flags, "ref", "") || null,
      reason: strFlag(parsed.flags, "reason", "") || null,
    });
    const rec = reconcileDuplicates(db);
    console.log(`DUP RULE #${id} added: host=${host} cls=${cls} feature=${strFlag(parsed.flags, "feature", "") || "*"} ref=${strFlag(parsed.flags, "ref", "") || "-"}`);
    console.log(`  reconciled: cellsMarkedDup=${rec.cellsMarkedDup} findingsMarkedDuplicate=${rec.findingsMarkedDuplicate}`);
    return;
  }
  if (sub === "rm" || sub === "remove" || sub === "delete") {
    const id = Number(parsed.positional[1] ?? strFlag(parsed.flags, "id", ""));
    if (!Number.isFinite(id) || id <= 0) throw new Error("usage: pi-bughunt dup rm <id>");
    const ok = removeDupRule(db, id);
    console.log(ok ? `DUP RULE #${id} removed` : `DUP RULE #${id} not found`);
    return;
  }
  throw new Error(`unknown dup subcommand: ${sub} (use list | pull | add | rm)`);
}

async function cmdSync(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const res = await syncRun(db, run, { log: (l) => console.log(`  ${l}`), forceOutbox: boolFlag(parsed.flags, "outbox") });
  console.log(`SYNC run #${run.id} target=${run.target}: mode=${res.mode} findings=${res.findings} coverage=${res.coverage}`);
  console.log(`  outbox: ${res.outbox}`);
  if (res.error) console.log(`  note: ${res.error}`);
}

async function cmdNotify(parsed: Parsed): Promise<void> {
  const text = parsed.positional.join(" ").trim();
  if (!text) throw new Error('usage: pi-bughunt notify "text"');
  const res = await notify(text);
  if (res.ok) console.log(`NOTIFY sent (status=${res.status ?? 200})`);
  else console.log(`NOTIFY ${res.skipped ? "skipped" : "failed"}: ${res.reason ?? "unknown"}${res.source ? ` [source: ${res.source}]` : ""}`);
}

async function cmdServe(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const port = Math.max(1, Math.min(65535, Math.floor(numFlag(parsed.flags, "port", 4790))));
  const server = createDashboardServer(db, run);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  const actual = typeof addr === "object" && addr ? addr.port : port;
  console.log(`SERVE http://127.0.0.1:${actual} (run #${run.id} target=${run.target})`);
  await new Promise<void>((resolve) => {
    const shutdown = () => {
      server.close(() => resolve());
      setTimeout(() => resolve(), 1500).unref();
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
  });
}

function cmdStatus(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  if (boolFlag(parsed.flags, "json")) {
    const out = {
      run,
      hosts: listHosts(db, run.id),
      cells: listCells(db, run.id),
      findings: listFindings(db, run.id),
    };
    console.log(JSON.stringify(out, null, 2));
    return;
  }
  console.log(renderStatus(db, run));
}

function cmdStop(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const reset = resetRunningCells(db, run.id);
  updateRunStatus(db, run.id, "stopped", true);
  console.log(`STOPPED run #${run.id} target=${run.target}; running cells reset to queued: ${reset}`);
  if (liveLoop(run.id)) console.log("workers that already started finish their check first; nothing new starts");
}

function usage(): void {
  console.log(`pi-bughunt: a bug bounty hunting team on the Pi coding agent

Usage: pi-bughunt [command] [options]      without a command: the terminal chat

A run
  init --target NAME --in-scope '*.example.com,api.example.net' [--out-of-scope a,b] [--brief FILE]
       [--goal "..."] [--test-hosts a,b] [--accounts FILE] [--scripts on|off] [--blind-xss on|off]
       make a run. The scope comes from --in-scope or from the headings "In scope" and "Out of scope" of the brief
  recon [--source auto|autoar|tools|hosts] [--hosts FILE] [--dry-run]
       find hosts and features: AutoAR's data, subfinder/httpx/katana, or one GET / per named host
  plan [--dry-run]                 build the list of checks and ask the planner; --dry-run asks no model
  hunt [--rounds 10] [--workers 4] [--max-cells 12]
       the full loop: planner, workers, validator, dreamer, until the planner is done or you stop it
  run  [--rounds 1] [--workers 1] [--max-cells 3] [--cell ID[,ID] [--script] [--blind-xss] [--requests N]]
       a small round, or only the checks you name and what they may do
  status [--json] | serve [--port 4790] | stop
       the ledger as text, as a local web page, or stop starting new checks

Your decisions
  answer NUMBER "..."              answer a question of the planner
  scope [--test-hosts a,b] [--accounts FILE] [--scripts on|off] [--blind-xss on|off]
       hosts that are test systems, our own accounts, and what the planner may hand out
  allow --host HOST --ids 1[,2] [--cell N] --reason "..." | allow | allow rm N
       your yes for up to 3 real records; without it workers use 0, -1 and our own ids
  dup list | dup pull | dup add --host GLOB --cls CLASS|'*' [--feature GLOB] --ref ID --reason "..." | dup rm N
       bugs that are known already

More
  blind                            look whether a blind XSS payload ran
  park                             take checks out of the queue that cannot be finished
  dream                            ask the dreamer for ideas from the workers' answers
  sync [--outbox] | notify "..."   send results to AutoAR, a message to Discord
  config [set NAME VALUE | unset NAME]
  selftest [--offline] [--verbose] [--only core|safety|scripts|browser|run]
       checks on this machine; --offline uses no model
  practice [TASK]                  real workers against a local server with 4 bugs and 4 fakes

Most commands take --run N; without it the newest run is used.
Environment: PI_BUGHUNT_CONFIG, PI_BUGHUNT_STATE_DIR, PI_BUGHUNT_DB, PI_BUGHUNT_NODE`);
}

async function main(argv: string[]): Promise<number> {
  // No command: the terminal chat. Options without a command (-p "...", --model ...) are Pi's own.
  const first = argv[0] ?? "";
  if (first === "chat" || !argv.length || (first.startsWith("-") && !["--help", "-h"].includes(first))) {
    return (await import("./chat.ts")).startChat(first === "chat" ? argv.slice(1) : argv);
  }
  const parsed = parseArgs(argv);
  if (!parsed.command || ["help", "-h"].includes(parsed.command) || boolFlag(parsed.flags, "help")) {
    usage();
    return 0;
  }
  if (parsed.command === "config") {
    cmdConfig(parsed);
    return 0;
  }
  if (parsed.command === "practice") return runPractice(parsed.positional[0]);
  if (parsed.command === "selftest") return (await import("./selftest.ts")).runSelftest({ offline: boolFlag(parsed.flags, "offline"), verbose: boolFlag(parsed.flags, "verbose"), only: strFlag(parsed.flags, "only", "") || undefined });
  const db = openDb(dbPath());
  try {
    switch (parsed.command) {
      case "init":
        await cmdInit(db, parsed);
        return 0;
      case "recon":
        await cmdRecon(db, parsed);
        return 0;
      case "plan":
        await cmdPlan(db, parsed);
        return 0;
      case "run":
        await startLoop(db, parsed, "run");
        return 0;
      case "hunt":
        await startLoop(db, parsed, "hunt");
        return 0;
      case "dream":
        await cmdDream(db, parsed);
        return 0;
      case "scope":
        cmdScope(db, parsed);
        return 0;
      case "allow":
        cmdAllow(db, parsed);
        return 0;
      case "answer":
        cmdAnswer(db, parsed);
        return 0;
      case "blind":
        await cmdBlind(db, parsed);
        return 0;
      case "park": {
        const run = resolveRun(db, parsed.flags);
        const r = parkHopeless(db, run, scopeFromRun(run));
        console.log(`QUEUE run #${run.id}: ${r.parked} parked, ${r.back} back in the queue`);
        return 0;
      }
      case "dup":
        await cmdDup(db, parsed);
        return 0;
      case "sync":
        await cmdSync(db, parsed);
        return 0;
      case "notify":
        await cmdNotify(parsed);
        return 0;
      case "serve":
        await cmdServe(db, parsed);
        return 0;
      case "status":
        cmdStatus(db, parsed);
        return 0;
      case "stop":
        cmdStop(db, parsed);
        return 0;
      default:
        console.error(`unknown command: ${parsed.command}`);
        usage();
        return 2;
    }
  } finally {
    try {
      db.close();
    } catch {
      /* ignore */
    }
  }
}

export async function start(argv: string[]): Promise<void> {
  try {
    process.exitCode = await main(argv);
    killBrowsers();
  } catch (e) {
    console.error(`pi-bughunt: ${e instanceof Error ? e.message : String(e)}`);
    process.exitCode = 1;
    killBrowsers();
  }
}

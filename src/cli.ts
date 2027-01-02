import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { addBlocker,
  digDeeper,
  openLeads,
  setOutcome,
  NOTHING_LEFT,
  reopenCell,
  setWhy,
  statusWord,
  usageByRole,
  usageOf,
  usageText,
  type Usage,
  addApproval,
  addFinding,
  createRun,
  deleteRun,
  setBrief,
  finishCell,
  getBlocker,
  getCell,
  getRun,
  insertDreamCells,
  latestRun,
  addForbidden,
  hostsNamed,
  listForbidden,
  removeForbidden,
  rulingsOf,
  listApprovals,
  listRuns,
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
import { readPolicy, readScope } from "./program.ts";
import { killBrowsers } from "./browser.ts";
import { blindMissing, pollBlind } from "./blind.ts";
import { exactHosts, featuresFromUrls, probeHosts, readHostsFile, reconRootsFromScope, toolInventory, toolRecon } from "./recon.ts";
import { allHunts, findHunt, withConfig } from "./hunts.ts";
import { killMcp } from "./mcp.ts";
import { smartRecon } from "./smartrecon.ts";
import { isRunStopped, liveLoop } from "./runs.ts";
import { activeProfileName, effortFor, profileNames, rawSettings, removeProfile, researchHeader, saveProfile, saveSetting, settings, settingsFile, type ProfileSpec } from "./settings.ts";
import { autoAnswer } from "./permissions.ts";
import { banText, rulingsText } from "./rulings.ts";
import { queueEscalation } from "./team.ts";
import { queueVariants } from "./variants.ts";
import { runRetest, retestable, retestsOf } from "./retest.ts";
import { chatOf, PLANNER, plannerLines, readChat, writeTo, writeToCheck, writtenTo } from "./workerchat.ts";
import { applyAsmPlan, fetchAsmCorpus, parseAsmCorpus, previewAsmApply } from "./asmrecon.ts";
import { applyMatrix, CLASS_BY_ID } from "./matrix.ts";
import { clampAllowance, permitted, runPlannerRound, reconLeads } from "./planner.ts";
import { addAppRoutes, addSignedInRoutes, isSignedIn, laneOf, signedInLeft } from "./routes.ts";
import { runDreamRound, type DreamResult } from "./dreamer.ts";
import { evidenceRootFor, runCellWorker, runDirFor, scopeFromRun, parseVerdict } from "./worker.ts";
import { runValidator, sameFinding } from "./validator.ts";
import { runPool } from "./pool.ts";
import { addDupRule, formatDupRule, listDupRules, reconcileDuplicates, removeDupRule } from "./dedup.ts";
import { notify } from "./notify.ts";
import { autoarAuth, programFindings, syncRun } from "./autoar.ts";
import { loadAccounts, sessionOver } from "./accounts.ts";
import { callbackMissing } from "./callbacks.ts";
import { DRAFTABLE, draftReport } from "./report.ts";
import { readSession, removeSession, saveSession, sessionText } from "./sessions.ts";
import { importTraffic } from "./traffic.ts";
import { emptyTrash, exportRun, findTrash, importRun, KEEP_DAYS, listTrash, restoreRun, trashRun } from "./trash.ts";
import { BROKE, checkHunts, installWatchdog, logLines, removeWatchdog, ROUNDS_USED, watchdogStatus } from "./watchdog.ts";
import { listKnown, matchKnown, saveKnown } from "./known.ts";
import { endpointsOf } from "./notes.ts";
import { appHost, appsInScope, appInfo, playFile, playSignIn, prepareApps, targetAllowed } from "./apps.ts";
import { ROLES, roleOf, roleSkills } from "./roles.ts";
import { listDevices } from "./devices.ts";
import { allowSpend, costOf, forbidSpend, listSpends, METERED_CAP } from "./spend.ts";
import { operatorContexts } from "./operator-browser.ts";
import { authzScan } from "./shared.ts";
import { addAccountHosts, dropSilentHosts, parkHopeless } from "./preflight.ts";
import { runSignup, SIGNUP, signupMissing, useRunAccounts } from "./signup.ts";
import { runFullPractice, runPractice } from "./practice.ts";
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

function applyMay(scope: ScopeConfig, flags: Parsed["flags"], signupDefault = false): void {
  const script = onOff(flags, "scripts");
  const blind = onOff(flags, "blind-xss");
  const siblings = onOff(flags, "siblings") ?? scope.may?.siblings;
  scope.may = { ...(siblings === undefined ? {} : { siblings }), script: script ?? scope.may?.script ?? true, blind_xss: blind ?? scope.may?.blind_xss ?? false, signup: onOff(flags, "signup") ?? scope.may?.signup ?? signupDefault, race: onOff(flags, "race") ?? scope.may?.race ?? false, callback: onOff(flags, "callback") ?? scope.may?.callback ?? true, raw: flags.raw === "full" ? "full" : onOff(flags, "raw") ?? scope.may?.raw ?? true, real: onOff(flags, "real") ?? scope.may?.real ?? false };
}

async function cmdInit(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const list = (key: string) => (Array.isArray(parsed.flags[key]) ? (parsed.flags[key] as string[]) : undefined);
  const rawBrief = strFlag(parsed.flags, "brief", "");
  const rawScope = strFlag(parsed.flags, "scope", "");
  if (rawScope && (rawBrief || list("in-scope"))) throw new Error("--scope replaces --in-scope and --brief; use one of them");
  const given_scope = rawScope ? readScope(rawScope) : undefined;
  const policy = readPolicy(strFlag(parsed.flags, "policy", ""));
  if (policy && rawBrief) throw new Error("the brief is the policy here; use --brief or --policy");
  const target = strFlag(parsed.flags, "target", "") || (rawBrief ? path.basename(path.dirname(path.resolve(rawBrief))) : (list("in-scope")?.[0] ?? "").replace(/^\*\./, ""));
  if (!target) throw new Error("name the program: pi-bughunt init --target NAME --in-scope '*.example.com' (or --scope FILE.csv)");
  const goal = strFlag(parsed.flags, "goal", DEFAULT_GOAL);
  const briefPath = rawBrief ? path.resolve(rawBrief) : "";
  if (briefPath && !(fs.existsSync(briefPath) && fs.statSync(briefPath).isFile())) throw new Error(`brief not found: ${briefPath}`);
  const scope: ScopeConfig = given_scope ? given_scope.scope : briefPath ? scopeFromBrief(briefPath) : { in_scope: [], out_of_scope: [], third_party: [], max_requests: 10, min_interval_ms: 2000 };
  if (list("in-scope")) scope.in_scope = list("in-scope")!;
  if (list("out-of-scope")) scope.out_of_scope = [...new Set([...(scope.out_of_scope ?? []), ...list("out-of-scope")!])];
  if (list("third-party")) scope.third_party = list("third-party")!;
  if (list("test-hosts")) scope.test_hosts = list("test-hosts")!;
  applyMay(scope, parsed.flags, Boolean(settings().signup?.email));
  const given = strFlag(parsed.flags, "accounts", "");
  const accountsFile = given ? path.resolve(given) : briefPath ? path.join(path.dirname(briefPath), "auth.json") : "";
  if (given && !loadAccounts(accountsFile).length) throw new Error(`no accounts could be read from ${accountsFile}`);
  if (accountsFile && fs.existsSync(accountsFile)) scope.accounts_file = accountsFile;
  if (!scope.in_scope.length) throw new Error(`no in-scope hosts ${briefPath ? `could be read from ${briefPath}` : "given"}; pass --in-scope a,b`);
  const program = strFlag(parsed.flags, "program", target);
  const runId = createRun(db, { target, program, goal, brief_path: briefPath, scope_json: JSON.stringify(scope) });
  if (policy || given_scope?.notes.length) {
    const file = path.join(runDirFor(runId), "POLICY.md");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, `# ${program}\n\n${given_scope?.notes.length ? `## Assets\n${given_scope.notes.join("\n")}\n\n` : ""}${policy ? `## Policy\n${policy}\n` : ""}`, { mode: 0o600 });
    setBrief(db, runId, file);
  }
  const run = getRun(db, runId)!;
  writeScopeFile(run, scope);
  console.log(`INIT run #${runId} target=${target} program=${program}`);
  console.log(`  goal: ${goal}`);
  console.log(`  policy: ${run.brief_path || "(none: the team knows only the scope)"}`);
  console.log(`  in scope: ${scope.in_scope.join(", ")}`);
  console.log(`  out of scope: ${(scope.out_of_scope ?? []).join(", ") || "(nothing named)"}`);
  if (scope.apps?.length) console.log(`  apps, fetched when the hunt starts: ${scope.apps.map(appHost).join(", ")}`);
  console.log(`  third party, never tested: ${(scope.third_party ?? []).join(", ") || "(none)"}`);
  for (const w of given_scope?.warnings ?? []) console.log(`  NOTE: ${w}`);
  printSafety(scope, run);
  console.log(`  requests: one at a time per host, ${scope.min_interval_ms} ms apart, ${scope.max_requests} per check; header ${researchHeader().name}: ${researchHeader().value}`);
  console.log(`  ledger: ${dbPath()}`);
  console.log(`Check the scope above against the program's page. Next: pi-bughunt recon`);
}

function printSafety(scope: ScopeConfig, run: RunRow): void {
  console.log(`  test hosts: ${(scope.test_hosts ?? []).join(", ") || "(none: every host is treated as production)"}`);
  const accounts = loadAccounts(scope.accounts_file);
  console.log(`  our accounts: ${accounts.map((a) => `${a.name}@${a.hosts.join("+")}${a.session ? (sessionOver(a) ? " (session over)" : " (signed in)") : ""}`).join(", ") || `(none; ${signupMissing(run, scope) ? `sign-up by a worker: no, ${signupMissing(run, scope)}` : "a worker signs up two of ours if the policy allows it"})`}`);
  console.log(`  the planner may hand out: scripts ${scope.may?.script === false ? "off" : "on"}, blind XSS ${scope.may?.blind_xss ? "on" : "off"}, race tests ${scope.may?.race ? "on" : "off"}, callbacks ${scope.may?.callback === false ? "off" : callbackMissing() ? "off (no server set)" : "on"}`);
  console.log(`  raw requests: ${scope.may?.raw === false ? "off" : scope.may?.raw === "full" ? "on, hidden requests too: one of them may reach a visitor of the site" : "timing probes and malformed requests; hidden ones only on test hosts (--raw full allows them everywhere in scope)"}`);
  console.log(`  real orders, payments and messages to people: ${scope.may?.real ? "ALLOWED" : "refused in code"}`);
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
  useRunAccounts(db, run, scope);
  writeScopeFile(run, scope);
  console.log(`SCOPE run #${run.id} target=${run.target}`);
  console.log(`  in scope: ${(scope.in_scope ?? []).join(", ")}`);
  printSafety(scope, run);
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

/** Sign apkeep in to Google Play. Typed by the operator in a terminal: no agent and no log sees the token. */
async function appsLogin(): Promise<void> {
  if (!process.stdin.isTTY) throw new Error("run this yourself in a terminal: pi-bughunt apps login");
  console.log(`Google Play sign-in for apkeep. Use a spare Google account: Google may close an account that is used like this.

1. Open this page in Chrome, open the developer tools (cmd+option+I) and their tab Application:
   https://accounts.google.com/EmbeddedSetup
2. Sign in and click "I agree". The page may keep loading; that is fine.
3. Application > Cookies > https://accounts.google.com > oauth_token: copy its value (it starts with oauth2_4/).
   It works once, for a few minutes.
`);
  const { createInterface } = await import("node:readline/promises");
  const { Writable } = await import("node:stream");
  // readline draws what is typed by itself, so turning off the terminal's echo hides nothing: its output is muted.
  let hide = false;
  const screen = Object.assign(new Writable({ write: (c, _e, done) => (hide || process.stdout.write(c), done()) }), { columns: process.stdout.columns });
  const rl = createInterface({ input: process.stdin, output: screen, terminal: true });
  try {
    let email = (await rl.question("E-mail of that account: ")).trim();
    while (/^oauth2_4\//.test(email)) email = (await rl.question("That was the cookie; it comes next. First the e-mail address: ")).trim();
    process.stdout.write("Paste the cookie (it stays invisible), then enter: ");
    hide = true;
    const token = (await rl.question("")).trim();
    hide = false;
    console.log("");
    const why = await playSignIn(email, token);
    if (why) throw new Error(why);
  } finally {
    hide = false;
    rl.close();
  }
  console.log(`Signed in. Kept in ${playFile()}, readable only by you. Next: pi-bughunt apps fetch --again`);
}

/** Apps in scope: what is here, and fetching what is not. */
async function cmdApps(db: DatabaseSync, parsed: Parsed): Promise<void> {
  if (parsed.positional[0] === "login") return appsLogin();
  const run = resolveRun(db, parsed.flags);
  const scope = scopeFromRun(run);
  const brief = run.brief_path && fs.existsSync(run.brief_path) ? fs.readFileSync(run.brief_path, "utf8") : "";
  const apps = appsInScope(scope, brief);
  console.log(`APPS run #${run.id} (${apps.length})${apps.length ? "" : ": the scope names none"}`);
  if (parsed.positional[0] === "fetch") await getApps(db, run, scope, brief, boolFlag(parsed.flags, "again"));
  else
    for (const a of apps) {
      const i = appInfo(run.id, a);
      console.log(`  ${appHost(a)}: ${i ? `version ${i.version ?? "?"}, from ${i.from}` : "not fetched yet (pi-bughunt apps fetch; a hunt does it by itself)"}`);
    }
}

/** Fetch the apps; what cannot be fetched becomes one question to the operator. */
async function getApps(db: DatabaseSync, run: RunRow, scope: ScopeConfig, brief: string, again = false): Promise<number> {
  const res = await prepareApps(db, run, scope, brief, (l) => console.log(`  ${l}`), again);
  for (const r of res.filter((x) => !x.ready)) {
    const start = `The app ${appHost(r.app)} is in scope`;
    if (listBlockers(db, run.id).some((b) => b.question.startsWith(start))) continue;
    addBlocker(db, { run_id: run.id, kind: "operator", question: `${start}, but it could not be fetched: ${r.text}. Put its file into ${path.join(path.dirname(run.brief_path || runDirFor(run.id)), "apps")}${r.app.platform === "android" ? ", or install it on a connected phone," : ""} and run: pi-bughunt apps fetch --again. Answer "skip" to leave it out.`, status: "open", answer: null });
  }
  return res.filter((x) => x.ready).length;
}

/** The specialists, their skills and models. */
function cmdAgents(): void {
  console.log(`AGENTS (${ROLES.length}); the planner picks one per check. Change one with: pi-bughunt config set agents.NAME.skills a,b (or agents.NAME.model PROVIDER/MODEL)`);
  for (const r of ROLES) console.log(`  ${r.id.padEnd(16)} ${r.name}${settings().agents?.[r.id]?.model ? ` [${settings().agents![r.id].model}]` : ""}\n${" ".repeat(19)}${r.takes}\n${" ".repeat(19)}skills: ${roleSkills(r).join(", ")}`);
}

/** What may cost money: nothing without the operator's yes. */
function cmdSpend(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const [sub, what, times] = parsed.positional;
  if (sub === "allow" || sub === "rm") {
    const m = /^([\w-]+)\.([\w.-]+|\*)$/.exec(what ?? "");
    if (!m) throw new Error("usage: pi-bughunt spend allow SERVER.TOOL [TIMES] | spend rm SERVER.TOOL");
    if (sub === "rm") console.log(forbidSpend(db, run.id, what!) ? `${what}: refused again` : `${what}: nothing was allowed`);
    else {
      if (m[2] !== "*" && costOf(m[1], m[2]) === "speaks") throw new Error(`${what} speaks in your name; no agent does that`);
      if (m[2] === "*" && costOf(m[1], "search") !== "metered") throw new Error("name one tool; a whole server can be allowed only for lookup services such as tavily.*");
      const n = Math.max(1, Math.min(500, Math.floor(Number(times ?? 1)) || 1));
      allowSpend(db, run.id, what!, n);
      console.log(`${what}: ${n} more call${n === 1 ? "" : "s"} in run #${run.id}`);
    }
  }
  const rows = listSpends(db, run.id);
  console.log(`MONEY run #${run.id}: tools that buy something or use paid credit are refused until you allow them; lookup services get ${METERED_CAP} calls per run`);
  for (const r of rows) console.log(`  ${r.what}: ${r.used} used, ${Math.max(0, r.allowed - r.used)} left`);
}

/** Addresses no check may call. Plain ones come from your answers by themselves. */
function cmdForbid(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const words = parsed.positional;
  if (words[0] === "rm") {
    const id = Number(words[1]);
    console.log(removeForbidden(db, run.id, id) ? `FORBID #${id} removed: checks may call it again. Your answer is still shown to the workers` : `FORBID #${id} not found`);
  } else if (words.length) {
    const method = /^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/i.test(words[0]) ? words.shift()!.toUpperCase() : "";
    const m = /^(?:https?:\/\/)?([^/\s]*)(\/\S*)?$/i.exec(words.join(" "));
    const host = m?.[1].toLowerCase().replace(/:\d+$/, "") || "*";
    const where = m?.[2] && m[2].length > 1 ? m[2] : "/";
    if (!m || (host === "*" && where === "/")) throw new Error("usage: pi-bughunt forbid [METHOD] [HOST]/path | forbid HOST | forbid | forbid rm N");
    if (host !== "*" && !host.includes("*") && !hostsNamed(run, host).length) throw new Error(`${host} is not in scope, so it is refused already`);
    const ban = { host, path: where, method };
    console.log(`FORBID #${addForbidden(db, run.id, ban, "you")}: ${banText(ban)}`);
  }
  const rows = listForbidden(db, run.id);
  console.log(`RULED OUT (${rows.length})${rows.length ? "; take one back with: pi-bughunt forbid rm N" : ""}`);
  for (const r of rows) console.log(`  #${r.id} ${banText(r)} — ${r.reason ?? ""}`);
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
  // A source that only names hosts (AutoAR without crawl data) leaves nothing to test: take a first look at those.
  const seen = new Set(listFeatures(db, run.id).map((f) => f.host));
  const bare = [...known].filter((h) => !seen.has(h));
  const probe = [...new Set([...[...exactHosts(scope), ...listed.hosts].filter((h) => !known.has(h)), ...bare])].filter((h) => checkHost(h, scope).allowed);
  const dropped = listed.hosts.filter((h) => !checkHost(h, scope).allowed);
  if (dropped.length) console.log(`  not in scope, left out: ${dropped.slice(0, 10).join(", ")}${dropped.length > 10 ? ` and ${dropped.length - 10} more` : ""}`);
  if (dryRun) console.log(`  would send one GET / to: ${probe.join(", ") || "(no host)"}`);
  else {
    if (probe.length) {
      const res = await probeHosts(probe, scope, { runDir: runDirFor(run.id), urls: listed.urls, log: (l) => console.log(`  ${l}`) });
      const before = new Map(listHosts(db, run.id).map((h) => [h.host, h]));
      for (const h of res.hosts) upsertHost(db, run.id, { ...h, ip: before.get(h.host)?.ip, tech: h.tech || before.get(h.host)?.tech || null });
      for (const f of res.features) upsertFeature(db, run.id, f);
    }
    for (const f of featuresFromUrls(listed.urls, scope, "your list")) upsertFeature(db, run.id, f);
  }
  const smart = boolFlag(parsed.flags, "no-agent") ? "" : "yes";
  if (dryRun && smart) console.log("  would then ask the recon agent to fill gaps and choose the pages worth a check (--no-agent leaves it out)");
  else if (smart) {
    try {
      const r = await smartRecon(db, run, scope, { runDir: runDirFor(run.id), log: (l) => console.log(`  ${l}`), over: limits(parsed.flags) });
      console.log(`  recon agent (${r.model}): ${r.kept} pages chosen, ${r.leads} leads ready for the workers, ${r.junk} left out as junk; used ${Object.entries(r.calls).map(([k, n]) => `${k} ${n}x`).join(", ") || "no tool"}`);
      console.log(`  ${r.summary.replace(/\s+/g, " ")}`);
      if (r.dropped.length) console.log(`  thrown away: ${r.dropped.slice(0, 6).join("; ")}${r.dropped.length > 6 ? ` and ${r.dropped.length - 6} more` : ""}`);
    } catch (e) {
      console.log(`  recon agent failed, the plain results stay: ${(e instanceof Error ? e.message : String(e)).slice(0, 200)}`);
    }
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
  const allowedHost = (h: string) => targetAllowed(run.id, h, scope).allowed;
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
  return [a.script ? "script" : "", a.blind_xss ? "blind XSS" : "", a.race ? "race" : "", a.callback ? "callback" : "", a.raw ? (a.raw === "full" ? "raw requests, hidden too" : "raw requests") : "", a.requests ? `${a.requests} requests` : ""].filter(Boolean).join(", ") || "single requests";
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
  const decision = targetAllowed(run.id, fresh.host, scope);
  if (!decision.allowed) {
    finishCell(db, fresh.id, { state: "failed", verdict: "blocked" });
    console.log(`WORKER cell #${fresh.id}: BLOCKED host ${fresh.host} (${decision.reason}); not started`);
    return { blocked: true };
  }
  console.log(`WORKER cell #${fresh.id}: ${fresh.host} :: ${fresh.feature} :: ${fresh.cls}`);
  if (fresh.cls === SIGNUP) {
    const s = await runSignup({ db, dbPath: file, run, scope, briefPath: run.brief_path, briefText }, fresh);
    finishCell(db, fresh.id, { state: "done", verdict: s.saved.length > 1 ? "confirmed" : s.saved.length ? "partial" : "blocked" });
    printWorkerOutcome(s.outcome);
    console.log(`  ACCOUNTS on ${fresh.host}: ${s.saved.length ? `${s.saved.join(" and ")} registered and signed in` : "none"}`);
    if (s.saved.length) await addAccountHosts(db, run, scope);
    if (s.question) await notify(`[pi-bughunt] new blocker (run #${run.id}): ${s.question}`);
    return {};
  }
  const outcome = await runCellWorker({ db, dbPath: file, run, scope, briefPath: run.brief_path, briefText }, fresh);
  printWorkerOutcome(outcome);
  if (outcome.verdict === "confirmed") {
    const title = `${CLASS_BY_ID.get(fresh.cls)?.name ?? fresh.cls} in ${fresh.feature} on ${fresh.host}`;
    // A check that went on after it had found something keeps its finding.
    const earlier = fresh.tries ? listFindings(db, run.id).find((f) => f.cell_id === fresh.id && f.report_state !== "duplicate") : undefined;
    if (earlier) updateFinding(db, earlier.id, { severity: outcome.parsed.severity, summary: outcome.parsed.summary, validator_state: "pending" });
    const findingId = earlier?.id ?? addFinding(db, {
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
    const twin = sameFinding(db, run, findingId);
    if (twin) {
      updateFinding(db, findingId, { report_state: "duplicate", summary: `The same request as finding F${twin.id}. ${val.summary}` });
      console.log(`  FINDING #${findingId}: the same request proved F${twin.id}; no report of its own`);
      return { findingId, val };
    }
    const proved = listFindings(db, run.id).find((f) => f.id === findingId);
    if (DRAFTABLE.has(String(proved?.validator_state))) {
      const more = queueEscalation(db, run, fresh, { finding: findingId, severity: val.severity, summary: val.summary }, scope);
      if (more) console.log(`  check #${more} queued for the Escalator: how far F${findingId} goes`);
      const variants = proved ? queueVariants(db, run, scope, fresh, proved) : [];
      if (variants.length) console.log(`  ${variants.length} checks queued for the same mistake elsewhere: ${variants.map((c) => `#${c.id} ${c.host} ${c.feature.replace(/^same mistake as F\d+: /, "")}`).join("; ")}`);
      await writeDraft(db, run, findingId);
    }
    await notify(`[pi-bughunt] validator verdict=${val.verdict} reproduced=${val.reproduced} severity=${val.severity} for finding #${findingId} (run #${run.id} cell #${fresh.id})`);
    return { findingId, val };
  }
  if (outcome.verdict === "partial" && /^(?:critical|high|medium)$/i.test(outcome.parsed.severity)) {
    const more = queueEscalation(db, run, fresh, { severity: outcome.parsed.severity, summary: outcome.parsed.summary }, scope);
    if (more) console.log(`  check #${more} queued for the Escalator: the sign of #${fresh.id} is strong and not finished`);
    await notify(`[pi-bughunt] lead (run #${run.id} cell #${fresh.id}, ${outcome.parsed.severity}): ${outcome.parsed.summary.slice(0, 300)}`);
  }
  return {};
}

/** A draft is a help, never a reason for a hunt to fail. */
async function writeDraft(db: DatabaseSync, run: RunRow, findingId: number): Promise<void> {
  const f = listFindings(db, run.id).find((x) => x.id === findingId);
  if (!f) return;
  try {
    const d = await draftReport(db, run, f);
    console.log(`  report draft: ${d.file}${d.warnings.length ? ` (${d.warnings.join("; ")})` : ""}`);
  } catch (e) {
    console.log(`  no report draft: ${e instanceof Error ? e.message : String(e)}`);
  }
}

/** Checks from before summaries were kept in the ledger: read them from their answer files, once. */
function backfillOutcomes(db: DatabaseSync, run: RunRow): void {
  for (const c of listCells(db, run.id, "done")) {
    if (c.leads !== null && c.leads !== undefined) continue;
    try {
      const text = fs.readFileSync(path.join(runDirFor(run.id), "answers", `cell-${c.id}.md`), "utf8");
      const p = parseVerdict(text);
      const paused = /left alone until|is paused|paused by/i.test(text) && (c.verdict === "blocked" || c.verdict === "partial");
      setOutcome(db, c.id, { summary: p.summary, severity: p.severity, leads: p.leads, stop: /^verdict: .*\(TIMED OUT\)/m.test(text) ? "timeout" : paused ? "paused" : null });
    } catch {
      setOutcome(db, c.id, { summary: "", severity: "", leads: [], stop: null });
    }
  }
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
  if (boolFlag(parsed.flags, "auto")) {
    // Sweep the open questions of the run: the ones that only ask permission are answered yes at once.
    const run = resolveRun(db, parsed.flags);
    let done = 0;
    for (const b of listBlockers(db, run.id)) {
      if (b.status === "closed" || b.status === "answered") continue;
      const a = autoAnswer(b.question);
      if (a && answerBlocker(db, b.id, a)) {
        done++;
        console.log(`ANSWERED #${b.id} automatically (${a.split(",")[0]}): ${b.question.slice(0, 100)}`);
      }
    }
    console.log(`AUTO answer: ${done} question(s) answered on run #${run.id}`);
    return;
  }
  const id = Number(parsed.positional[0]);
  const text = parsed.positional.slice(1).join(" ").trim();
  if (!(id > 0) || !text) throw new Error('usage: pi-bughunt answer NUMBER "your answer" | answer --auto');
  if (!answerBlocker(db, id, text)) return console.log(`question #${id} not found`);
  console.log(`ANSWER saved for question #${id}; the planner reads it in its next round, and every check that starts from now on`);
  const said = rulingsText(rulingsOf(db, getBlocker(db, id)!));
  if (said) console.log(said);
}

function dirSize(dir: string): number {
  let total = 0;
  try {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) total += dirSize(p);
      else if (e.isFile()) total += fs.statSync(p).size;
    }
  } catch {
    /* missing folder counts as empty */
  }
  return total;
}

function humanBytes(n: number): string {
  if (n >= 1 << 30) return `${(n / (1 << 30)).toFixed(1)} GB`;
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}

function runDisk(runId: number): number {
  return dirSize(runDirFor(runId)) + dirSize(evidenceRootFor(runId));
}

/** Every run in the ledger with what it holds and how much disk it takes. */
function cmdRuns(db: DatabaseSync): void {
  const runs = listRuns(db);
  if (!runs.length) {
    console.log("no runs in the ledger");
    return;
  }
  console.log(`#    target                       program                      status    created     cells findings disk`);
  for (const r of runs) {
    const cells = Number((db.prepare("SELECT COUNT(*) AS c FROM cells WHERE run_id = ?").get(r.id) as { c: number }).c);
    const findings = Number((db.prepare("SELECT COUNT(*) AS c FROM findings WHERE run_id = ?").get(r.id) as { c: number }).c);
    console.log(
      `${String(r.id).padEnd(4)} ${String(r.target ?? "").slice(0, 28).padEnd(28)} ${String(r.program ?? "").slice(0, 28).padEnd(28)} ${statusWord(r).padEnd(9)} ${String(r.created_at ?? "").slice(0, 10)} ${String(cells).padStart(5)} ${String(findings).padStart(8)}  ${humanBytes(runDisk(r.id))}`,
    );
  }
  console.log(`\nremove: pi-bughunt rm --run N | rm --stopped | rm --all  (add --force for an active run)`);
}

/** The hunts of every config, as the terminal's home screen numbers them. */
function printHunts(): void {
  console.log("\nall hunts (add --hunt NUMBER or --hunt NAME to any command):");
  for (const h of allHunts()) console.log(`${String(h.n).padStart(3)}  ${h.run.target.slice(0, 28).padEnd(28)} ${h.state.padEnd(9)} ${h.running} running, ${h.done} done, ${h.waiting} waiting, ${h.findings} findings, ${h.questions} questions`);
}

/** Every open question of every hunt (or of one), in full, with the command that answers it. */
function cmdQuestions(only: string | undefined): void {
  const all = allHunts();
  const one = only === undefined ? undefined : findHunt(all, only);
  let n = 0;
  for (const h of one ? [one] : all) {
    if (!h.questions) continue;
    const open = withConfig(h.config, () => {
      const db = openDb(dbPath());
      try {
        return listBlockers(db, h.run.id).filter((b) => b.status === "open");
      } finally {
        db.close();
      }
    });
    console.log(`${h.n}. ${h.run.target} waits for ${open.length} answer${open.length === 1 ? "" : "s"}:`);
    for (const b of open) {
      n++;
      console.log(`\n#${b.id}${b.cell_id ? ` (cell ${b.cell_id})` : ""}  ${b.question.replace(/\s+/g, " ").trim()}\n    pi-bughunt answer ${b.id} "..." --hunt ${h.n}`);
    }
    console.log("");
  }
  if (!n) console.log("no open questions");
}

/** Text given as a file, on standard input ("-"), or as the words of the command. */
function inputText(parsed: Parsed, from: number): string {
  const file = strFlag(parsed.flags, "file", "");
  const word = parsed.positional[from] ?? "";
  if (file === "-" || word === "-") return fs.readFileSync(0, "utf8");
  if (file) return fs.readFileSync(path.resolve(file), "utf8");
  return sessionText(parsed.positional.slice(from).join(" "));
}

async function cmdSession(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const scope = JSON.parse(run.scope_json || "{}") as ScopeConfig;
  const [sub = "list", name = ""] = parsed.positional;
  if (sub === "add") {
    const hosts = strFlag(parsed.flags, "host", "").split(",").map((h) => h.trim()).filter(Boolean);
    const text = inputText(parsed, 2).trim();
    const s = saveSession(db, run, name, text ? readSession(text, (h) => checkHost(h, scope).allowed) : undefined, hosts);
    console.log(`SESSION of ${s.name} saved for ${s.hosts.join(", ")}${text ? `: ${[...Object.keys(s.headers), ...(s.cookies ? [`${s.cookies.split(";").length} cookies`] : [])].join(", ")}` : ""}${s.expires_at ? `; it ends ${s.expires_at}` : ""}`);
    console.log("A hunt that runs uses it from its next round. Checks that were blocked for want of an account are offered again.");
    return;
  }
  if (sub === "chrome") {
    // Each Chrome profile with the Interceptor extension is one signed-in account.
    const linked = await operatorContexts();
    const taken = new Map(loadAccounts(scope.accounts_file).filter((a) => a.session?.chrome).map((a) => [a.session!.chrome!, a.name]));
    const which = strFlag(parsed.flags, "context", "") || linked.find((c) => !taken.has(c) && (taken.size || linked.length === 1 || c === settings().browser?.operator_context)) || "";
    if (!name) {
      console.log(`CHROMES linked now (${linked.length}):`);
      for (const c of linked) console.log(`  ${c}  ${taken.get(c) ?? "no account named"}`);
      return;
    }
    if (!linked.includes(which)) throw new Error(`name one with --context: ${linked.join(", ") || "no Chrome is linked; open one with the Interceptor extension"}`);
    const hosts = strFlag(parsed.flags, "host", "").split(",").map((h) => h.trim()).filter(Boolean);
    const s = saveSession(db, run, name, { hosts: [], headers: {}, cookies: "", tokens: {}, chrome: which }, hosts);
    console.log(`SESSION of ${s.name}: the Chrome ${which}, for ${s.hosts.join(", ")}. Nothing was copied out of it; all agents use it from the next round on`);
    return;
  }
  if (sub === "rm") {
    console.log(removeSession(db, run, name) ? `SESSION of ${name} removed` : `there is no session of "${name}"`);
    return;
  }
  if (sub !== "list") throw new Error("usage: pi-bughunt session [list] | add NAME [--host a,b] [--file F | - | TEXT] | chrome [NAME --host a,b] | rm NAME");
  const list = loadAccounts(scope.accounts_file);
  console.log(`ACCOUNTS run #${run.id} ${run.target} (${list.length})`);
  for (const a of list) console.log(`  ${a.name.padEnd(14)} ${a.hosts.join(", ")}  ${a.session ? (sessionOver(a) ? `session over since ${a.session.expires_at}` : `signed in${a.session.expires_at ? ` until ${a.session.expires_at}` : ""}`) : a.password ? "password" : ""}`);
}

function cmdLeads(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  backfillOutcomes(db, run);
  const list = openLeads(db, run.id);
  console.log(`LEADS run #${run.id} ${run.target} (${list.length}), the most serious first`);
  for (const l of list) console.log(`\n#${l.cell.id} ${l.cell.verdict === "partial" ? `[partial, ${l.cell.severity ?? "?"}] ` : ""}${l.cell.host} :: ${l.cell.feature} :: ${l.cell.cls}\n${l.texts.map((t, i) => `  ${i + 1}. ${t}`).join("\n")}`);
  if (list.length) console.log(`\nQueue a closer look with: pi-bughunt dig CHECK [NUMBER]`);
}

function cmdDig(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const id = Number(String(parsed.positional[0] ?? "").replace("#", ""));
  const c = getCell(db, id);
  if (!c || c.run_id !== run.id) throw new Error("usage: pi-bughunt dig CHECK [NUMBER of the lead | your own words]");
  const rest = parsed.positional.slice(1).join(" ").trim();
  const texts = openLeads(db, run.id).find((l) => l.cell.id === id)?.texts ?? [];
  const made = digDeeper(db, id, /^\d+$/.test(rest) ? texts[Number(rest) - 1] : rest || undefined);
  console.log(`QUEUED check #${made}: a closer look at #${id}`);
}

/** Routes of an app file, or of a list, as signed-in spots. */
function cmdRoutes(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const scope = scopeFromRun(run);
  const file = parsed.positional[0];
  if (file) {
    const at = path.resolve(file);
    if (!fs.existsSync(at)) throw new Error(`no such file: ${at}`);
    const added = addAppRoutes(db, run, scope, at, strFlag(parsed.flags, "host", "").split(",").map((h) => h.trim()).filter(Boolean));
    console.log(added.length ? `ADDED ${added.length} signed-in spots: ${added.join(", ")}` : "no new routes for a host with accounts of ours; name one with --host");
  }
  const rows = listFeatures(db, run.id).filter((f) => isSignedIn(f.name));
  console.log(`SIGNED-IN SPOTS (${rows.length})`);
  for (const f of rows) console.log(`  ${f.host} ${f.name}: ${(f.about ?? "").slice(0, 200)}`);
}

/** `chat 59` prints the chat of a check; `chat` alone opens the terminal. */
const READS_CHAT = /^(?:#?\d+|validate-\d+|planner)$/;

/** The chat of a check, its validator (validate-12) or the planner. */
function cmdChat(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const name = String(parsed.positional[0] ?? "").replace("#", "");
  const chat = name === PLANNER ? name : /^validate-\d+$/.test(name) ? name : /^\d+$/.test(name) ? chatOf(name) : "";
  if (!chat) throw new Error("usage: pi-bughunt chat CHECK | validate-CHECK | planner");
  const lines = chat === PLANNER ? plannerLines(db, run.id) : readChat(run.id, chat).lines;
  if (!lines.length) return console.log(`no chat of ${name} yet`);
  for (const l of lines) {
    const who = { start: "check", task: "task", say: chat === PLANNER ? "planner" : "worker", think: "thinks", tool: `-> ${l.tool}`, result: `<- ${l.tool}${l.failed ? " FAILED" : ""}`, you: "you", note: chat === PLANNER ? "asks" : "note", end: "end" }[l.kind];
    console.log(`${l.at.slice(11, 19)} ${who}: ${l.text.slice(0, l.kind === "tool" || l.kind === "result" ? 400 : 4000)}`);
  }
}

function cmdSay(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const to = String(parsed.positional[0] ?? "").replace("#", "");
  const text = parsed.positional.slice(1).join(" ").trim();
  if (!text || !(to === PLANNER || /^\d+$/.test(to))) throw new Error('usage: pi-bughunt say CHECK "..." | say planner "..."');
  if (to === PLANNER) {
    const r = writeTo(db, run.id, PLANNER, text);
    console.log(`SAID to the planner; it reads this in its next round${r.note ? `\n${r.note}` : ""}`);
    return;
  }
  const r = writeToCheck(db, run.id, Number(to), text);
  console.log(`SAID to check #${to}; ${!r.ended ? "its worker reads this at its next step" : liveLoop(run.id) ? "it is not running now: it goes on with your message in the next round" : `it is not running now. Start it with: pi-bughunt run --cell ${to}`}${r.note ? `\n${r.note}` : ""}`);
}

function cmdUsage(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const rows = usageByRole(db, run.id);
  console.log(`USAGE run #${run.id} ${run.target}: ${rows.length ? usageText(usageOf(db, run.id)) : "nothing recorded yet"}`);
  for (const r of rows) console.log(`  ${r.role.padEnd(10)} ${String(r.calls).padStart(4)}x ${String(r.model ?? "").padEnd(36)} ${usageText(r)}`);
  const l = settings().limits;
  console.log(`limit of one start: ${l?.cost ? `$${l.cost}` : "no cost limit"}, ${l?.tokens ? `${l.tokens} million tokens` : "no token limit"} (config set limits.cost 5, limits.tokens 20, or hunt --max-cost 5)`);
  console.log("Cost is the list price that Pi or Claude Code reports; a model without a price counts as $0.");
}

async function cmdReport(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const id = Number(String(parsed.positional[0] ?? "").replace(/^F#?/i, ""));
  const f = listFindings(db, run.id).find((x) => x.id === id);
  if (!f) throw new Error(`usage: pi-bughunt report FINDING. There are: ${listFindings(db, run.id).map((x) => `F${x.id} (${x.validator_state})`).join(", ") || "none"}`);
  const d = await draftReport(db, run, f, undefined, (l) => console.log(`  ${l}`), strFlag(parsed.flags, "host", "").toLowerCase());
  console.log(`DRAFT of F${id}: ${d.file}`);
  for (const w of d.warnings) console.log(`  check: ${w}`);
  console.log("Read it against the evidence before you send it. Nothing was submitted.");
}

/** Are proven bugs still there? */
async function cmdRetest(db: DatabaseSync, parsed: Parsed): Promise<void> {
  const run = resolveRun(db, parsed.flags);
  const scope = scopeFromRun(run);
  useRunAccounts(db, run, scope);
  const can = retestable(db, run.id);
  const ids = parsed.positional.map((x) => Number(x.replace(/^F#?/i, "")));
  const list = boolFlag(parsed.flags, "all") ? can : can.filter((f) => ids.includes(f.id));
  if (!list.length || list.length < ids.length) {
    const last = new Map(retestsOf(db, run.id).map((r) => [r.finding_id, r]));
    console.log(`RETEST run #${run.id}: name the findings (retest F5 F7), or --all. With a proof to send again:`);
    for (const f of can) console.log(`  F${f.id} ${f.severity}: ${f.title}${last.has(f.id) ? `\n       last retest ${last.get(f.id)!.created_at.slice(0, 16).replace("T", " ")}: ${last.get(f.id)!.verdict}. ${last.get(f.id)!.summary}` : ""}`);
    if (ids.length) process.exitCode = 1;
    return;
  }
  console.log(`RETEST of ${list.map((f) => `F${f.id}`).join(", ")} in run #${run.id}`);
  const done = await runPool(
    list,
    async (f: FindingRow) => {
      try {
        const r = await runRetest(db, run, f, { dbPath: dbPath(), scope, note: strFlag(parsed.flags, "note", "") });
        console.log(`  F${f.id} ${r.verdict}: ${r.summary}\n       proof check: ${r.proof}\n       answer: ${r.answer_path}`);
        await notify(`[pi-bughunt] retest of F${f.id} (run #${run.id}): ${r.verdict}. ${r.summary.slice(0, 300)}`);
        return { verdict: r.verdict };
      } catch (e) {
        console.log(`  F${f.id}: ${e instanceof Error ? e.message : String(e)}`);
        return { verdict: "UNCLEAR" };
      }
    },
    { workers: clampWorkers(numFlag(parsed.flags, "workers", 3)), maxPerHost: 1, hostOf: (f: FindingRow) => String(f.host), shouldStop: () => false },
  );
  console.log(`RETEST done: ${done.length} of ${list.length}`);
}

function cmdTraffic(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const scope = JSON.parse(run.scope_json || "{}") as ScopeConfig;
  const file = parsed.positional[0] ?? strFlag(parsed.flags, "file", "");
  if (!file) throw new Error("usage: pi-bughunt traffic FILE.har [--account NAME]   (HAR of a proxy or browser, or Burp's Save items)");
  const text = fs.readFileSync(path.resolve(file), "utf8");
  const r = importTraffic(db, run.id, scope, text, `recorded traffic (${path.basename(file)})`);
  console.log(`TRAFFIC ${r.requests} requests: ${r.routes} new routes on ${r.hosts.join(", ") || "no host in scope"}`);
  if (r.outside.length) console.log(`  left out, not in scope: ${r.outside.slice(0, 20).join(", ")}${r.outside.length > 20 ? ` and ${r.outside.length - 20} more` : ""}`);
  const account = strFlag(parsed.flags, "account", "");
  if (account) {
    const s = saveSession(db, run, account, readSession(text, (h) => checkHost(h, scope).allowed), []);
    console.log(`  session of ${s.name} taken from it for ${s.hosts.join(", ")}`);
  }
}

function cmdTrash(db: DatabaseSync, parsed: Parsed): void {
  const [sub = "list", what = ""] = parsed.positional;
  if (sub === "restore") {
    const t = findTrash(what);
    if (!t) throw new Error(`nothing in the trash fits "${what}"`);
    console.log(`RESTORED run #${restoreRun(db, t)} (${t.target}); it is stopped until you start it`);
  } else if (sub === "empty") {
    const gone = emptyTrash(0);
    console.log(`DELETED for good: ${gone.map((t) => `${t.target} (run #${t.run})`).join(", ") || "nothing, the trash was empty"}`);
  } else if (sub === "list") {
    emptyTrash();
    const all = listTrash();
    console.log(`TRASH (${all.length}), kept for ${KEEP_DAYS} days`);
    for (const t of all) console.log(`  ${t.id}  ${t.target}  ${humanBytes(dirSize(t.dir))}  removed ${t.removed_at.slice(0, 16).replace("T", " ")}`);
  } else throw new Error("usage: pi-bughunt trash [list] | restore ID | empty");
}

function cmdExport(db: DatabaseSync, parsed: Parsed): void {
  const run = resolveRun(db, parsed.flags);
  const name = `${run.target.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-run-${run.id}-${new Date().toISOString().slice(0, 10)}.tgz`;
  const file = exportRun(db, run, strFlag(parsed.flags, "out", "") || parsed.positional[0] || name);
  console.log(`EXPORTED run #${run.id} (${run.target}): ${file}, ${humanBytes(fs.statSync(file).size)}`);
  console.log("Passwords and sessions of your accounts are left out, but the evidence holds answers of the target as they came: keep the file private.");
}

function cmdImport(parsed: Parsed): void {
  const file = parsed.positional[0];
  if (!file) throw new Error("usage: pi-bughunt import FILE.tgz");
  const r = importRun(path.resolve(file));
  console.log(`IMPORTED ${r.target} as a hunt of its own (${r.config}). It is stopped. Check its header and limits in that file, and give accounts again before you start it.`);
}

async function cmdWatchdog(parsed: Parsed): Promise<number> {
  const sub = parsed.positional[0] ?? "status";
  if (sub === "check") {
    const done = await checkHunts();
    logLines(done);
    for (const l of done) console.log(l);
  } else if (sub === "install") console.log(`WATCHDOG on: ${installWatchdog()}\nIt looks every two minutes and at login, and starts a hunt again that lost its process or used up its rounds. Stopped and finished hunts stay as they are.`);
  else if (sub === "remove") console.log(removeWatchdog() ? "WATCHDOG off" : "there was no watchdog");
  else if (sub === "status") {
    const s = watchdogStatus();
    console.log(`WATCHDOG ${s.installed ? "on" : "off; turn it on with: pi-bughunt watchdog install"}${s.log ? `\n${s.log}` : ""}`);
  } else throw new Error("usage: pi-bughunt watchdog [status] | install | remove | check");
  return 0;
}

const IN_BACKGROUND = new Set(["hunt", "run", "recon", "plan", "practice", "dream", "serve", "retest"]);

/** Start the command as a process of its own: it goes on when the app or terminal that started it closes. */
function startInBackground(argv: string[]): void {
  const dir = path.join(stateDir(), "logs");
  fs.mkdirSync(dir, { recursive: true });
  const log = path.join(dir, `${argv[0]}-${new Date().toISOString().replace(/[:.]/g, "-")}.log`);
  const fd = fs.openSync(log, "w", 0o600);
  const child = spawn(process.execPath, ["--no-warnings", path.resolve(import.meta.dirname, "..", "bin", "pi-bughunt.mjs"), ...argv], { detached: true, stdio: ["ignore", fd, fd] });
  fs.closeSync(fd);
  child.unref();
  console.log(`STARTED in the background (process ${child.pid}): pi-bughunt ${argv.join(" ")}\n  output: ${log}`);
}

/** Remove runs: their rows in the ledger, their run folder and their evidence. */
function cmdRm(db: DatabaseSync, parsed: Parsed): void {
  const all = listRuns(db);
  const ids: number[] = [];
  const one = Number(strFlag(parsed.flags, "run", ""));
  if (Number.isFinite(one) && one > 0) {
    if (!getRun(db, one)) throw new Error(`no run #${one} in the ledger; pi-bughunt runs lists them`);
    ids.push(one);
  } else if (boolFlag(parsed.flags, "stopped")) ids.push(...all.filter((r) => r.status !== "active").map((r) => r.id));
  else if (boolFlag(parsed.flags, "all")) ids.push(...all.map((r) => r.id));
  else throw new Error("usage: pi-bughunt rm --run N [--force] | rm --stopped [--force] | rm --all [--force]");
  if (!ids.length) {
    console.log("nothing to remove");
    return;
  }
  const force = boolFlag(parsed.flags, "force") || boolFlag(parsed.flags, "yes");
  const kept: number[] = [];
  for (const id of ids) {
    const run = getRun(db, id);
    if (!run) continue;
    if (run.status === "active" && !force) {
      kept.push(id);
      continue;
    }
    const pid = liveLoop(id);
    if (pid) throw new Error(`run #${id} (${run.target}) is being worked on (process ${pid}); stop it first and wait until it ends`);
    const dirs = [runDirFor(id), evidenceRootFor(id)];
    const freed = dirs.reduce((n, d) => n + dirSize(d), 0);
    if (!boolFlag(parsed.flags, "now")) {
      const t = trashRun(db, run);
      console.log(`REMOVED run #${id} (${run.target}), ${humanBytes(freed)}: in the trash for ${KEEP_DAYS} days. Back with: pi-bughunt trash restore ${t.id}`);
      continue;
    }
    const removed = deleteRun(db, id);
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
    const counts = Object.entries(removed)
      .filter(([, n]) => n)
      .map(([k, n]) => `${k} ${n}`)
      .join(", ");
    console.log(`DELETED run #${id} (${run.target}) for good: ${counts}; folders ${humanBytes(freed)}`);
  }
  for (const t of emptyTrash()) console.log(`trash: ${t.target} (run #${t.run}) was there for ${KEEP_DAYS} days and is deleted`);
  if (kept.length) console.log(`kept, still active (add --force to remove it anyway): ${kept.map((n) => `#${n}`).join(", ")}`);
}

/** Named sets of models and effort: list, use, save, rm. */
function cmdProfile(parsed: Parsed): void {
  const [sub, name, ...rest] = parsed.positional;
  const raw = rawSettings();
  const active = activeProfileName();
  const show = (n: string): string => {
    const p = raw.profiles?.[n] ?? {};
    const m = p.models ?? {};
    const effort = p.effort && Object.keys(p.effort).length ? ` | effort ${Object.entries(p.effort).map(([k, v]) => `${k} ${v}`).join(", ")}` : "";
    return `${n === active ? "*" : " "} ${n}: worker ${m.worker ?? "-"} | planner ${(m.planner ?? []).join(" -> ") || "-"} | dreamer ${(m.dreamer ?? []).join(" -> ") || "-"}${effort}`;
  };
  if (!sub || sub === "list") {
    const names = profileNames();
    if (!names.length) console.log("no profiles saved");
    for (const n of names) console.log(show(n));
    console.log(active ? `\nin use: ${active} (PI_BUGHUNT_PROFILE or --profile wins for one command)` : "\nin use: none, the top-level models and effort are used");
    return;
  }
  if (sub === "use" || sub === "on") {
    if (!name) throw new Error("usage: pi-bughunt profile use NAME | profile use off");
    if (/^(off|none|default)$/i.test(name)) {
      saveSetting("profile", "");
      console.log("profile cleared: the top-level models and effort are used");
      return;
    }
    if (!raw.profiles?.[name]) throw new Error(`no profile "${name}"; have: ${profileNames().join(", ") || "none"}`);
    saveSetting("profile", name);
    console.log(`profile in use: ${name}`);
    console.log(show(name));
    return;
  }
  if (sub === "save") {
    if (!name) throw new Error("usage: pi-bughunt profile save NAME [worker=MODEL] [planner=M1,M2] [dreamer=M1,M2] [effort=role:level,...]");
    const spec: ProfileSpec = {};
    const effort: Record<string, string> = {};
    for (const kv of rest) {
      const i = kv.indexOf("=");
      if (i < 0) throw new Error(`"${kv}": write name=value`);
      const k = kv.slice(0, i);
      const v = kv.slice(i + 1);
      if (k === "worker") spec.worker = v;
      else if (k === "planner" || k === "dreamer") spec[k] = v.split(",").map((s) => s.trim()).filter(Boolean);
      else if (k === "effort") {
        for (const part of v.split(",")) {
          const [role, level] = part.split(":");
          if (!role || !level) throw new Error(`"${part}": write role:level, for example planner:high`);
          effort[role.trim()] = level.trim();
        }
      } else throw new Error(`unknown field ${k}: worker, planner, dreamer or effort`);
    }
    if (!rest.length) {
      // Copy what the file holds now, so a profile can be saved before changing the top-level settings.
      const models = raw.models ?? {};
      spec.worker = models.worker;
      spec.planner = models.planner;
      spec.dreamer = models.dreamer;
      if (raw.effort && Object.keys(raw.effort).length) spec.effort = raw.effort;
    }
    if (Object.keys(effort).length) spec.effort = { ...(spec.effort ?? {}), ...effort };
    saveProfile(name, spec);
    console.log(`saved profile ${name}`);
    console.log(show(name).replace(/^\*/, " "));
    return;
  }
  if (sub === "rm" || sub === "remove" || sub === "delete") {
    if (!name) throw new Error("usage: pi-bughunt profile rm NAME");
    if (!raw.profiles?.[name]) throw new Error(`no profile "${name}"; have: ${profileNames().join(", ") || "none"}`);
    removeProfile(name);
    console.log(`removed profile ${name}`);
    return;
  }
  throw new Error(`unknown: profile ${sub} (use list, use, save or rm)`);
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
  console.log("Names: header.name, header.value, user_agent, permissions.skip, limits.cost, limits.tokens, callback.url, callback.token_file, callback.wildcard, models.worker, models.planner, models.dreamer, effort.(chat|planner|dreamer|worker|script_worker|validator), profile, profiles.NAME.models.(worker|planner|dreamer), profiles.NAME.effort.ROLE, autoar.url, autoar.token_file, autoar.platform, discord_webhook, signup.email, signup.fallback_email, signup.mail_command, skills_dirs, state_dir, recon.ssh, recon.ssh_key, python, mcp.files, mcp.allow, mcp.deny, captcha.api_key, captcha.api_key_file, browser.chrome, browser.operator_context, browser.background_window");
  console.log(`Profile in use: ${activeProfileName() || "(none)"} — saved: ${profileNames().join(", ") || "none"}`);
}

async function runLoop(db: DatabaseSync, run: RunRow, parsed: Parsed, mode: "run" | "hunt"): Promise<void> {
  const file = dbPath();
  const scope = scopeFromRun(run);
  useRunAccounts(db, run, scope);
  const briefText = run.brief_path && fs.existsSync(run.brief_path) ? fs.readFileSync(run.brief_path, "utf8") : "";
  const workers = clampWorkers(numFlag(parsed.flags, "workers", mode === "hunt" ? 4 : 1));
  const maxRounds = Math.max(1, Math.floor(numFlag(parsed.flags, "rounds", mode === "hunt" ? 10 : 1)));
  const maxCells = Math.max(1, Math.min(MAX_MATRIX_CELLS, Math.floor(numFlag(parsed.flags, "max-cells", workers > 1 ? 12 : 3))));
  let explicitCells = [...new Set(parsed.cells)].slice();
  const hadExplicitFlag = parsed.cells.length > 0;
  const totalRounds = hadExplicitFlag ? 1 : maxRounds;

  console.log(await pullKnown(db, run));
  const accountHosts = await addAccountHosts(db, run, scope);
  const withAccounts = [...new Set(loadAccounts(scope.accounts_file).flatMap((a) => a.hosts))];
  if (withAccounts.length) console.log(`accounts: ${accountHosts.length} of ${withAccounts.length} hosts with our accounts answer (${accountHosts.join(", ") || "none"})`);

  if (withAccounts.length) {
    const routes = await addSignedInRoutes(db, run, scope);
    if (routes.length) console.log(`signed-in spots from the applications' scripts: ${routes.join(", ")}`);
  }

  if (hadExplicitFlag && ["script", "blind-xss", "race", "callback", "raw", "requests"].some((k) => parsed.flags[k] !== undefined)) {
    // Checks the operator names himself get what he says, inside the run's own limits.
    const may = await permitted(scope);
    const allow = clampAllowance({ script: boolFlag(parsed.flags, "script"), blind_xss: boolFlag(parsed.flags, "blind-xss"), race: boolFlag(parsed.flags, "race"), callback: boolFlag(parsed.flags, "callback"), raw: boolFlag(parsed.flags, "raw"), requests: numFlag(parsed.flags, "requests", 0) }, may, "chosen by the operator", "server-cloud");
    for (const id of explicitCells) setAllowance(db, id, allow);
    console.log(`allowed for these checks: ${allowText(allow)}`);
  }

  // Bugs that were proven before this start get their variants too; each finding gives them once.
  if (!hadExplicitFlag)
    for (const f of listFindings(db, run.id)) {
      const from = f.cell_id ? getCell(db, f.cell_id) : undefined;
      const variants = from ? queueVariants(db, run, scope, from, f) : [];
      if (variants.length) console.log(`${variants.length} checks queued for the same mistake as F${f.id} elsewhere: ${variants.map((c) => `#${c.id} ${c.host} ${c.feature.replace(/^same mistake as F\d+: /, "")}`).join("; ")}`);
    }

  // The apps come in while the first checks run.
  let appsIn = hadExplicitFlag || !appsInScope(scope, briefText).length;
  const fetching = appsIn ? undefined : getApps(db, run, scope, briefText).catch((e: Error) => (console.log(`  apps: ${e.message.slice(0, 200)}`), 0)).finally(() => (appsIn = true));
  const began = new Date().toISOString();
  const over = limitCheck(db, run.id, parsed.flags, began);
  let why = hadExplicitFlag ? "the named checks are done" : mode === "run" ? "the small round is done" : ROUNDS_USED;
  let full: string | undefined;
  /** Rounds in a row without an answer of the planner. */
  let silent = 0;
  for (let round = 1; round <= totalRounds; round++) {
    await lookForBlind(db, run);
    if (isRunStopped(db, run.id)) {
      console.log(`STOP run #${run.id}: stop file/status found before round ${round}`);
      why = "stopped by the operator";
      break;
    }
    if ((full = over())) {
      console.log(`LIMIT run #${run.id}: ${full}`);
      break;
    }
    // Accounts and sessions that came in since the last round.
    const now = getRun(db, run.id);
    const file_ = now && (JSON.parse(now.scope_json || "{}") as ScopeConfig).accounts_file;
    if (now && file_ && (file_ !== scope.accounts_file || round > 1)) {
      run.scope_json = now.scope_json;
      scope.accounts_file = file_;
      if (round > 1) await addAccountHosts(db, run, scope);
    }
    const wasExplicit = hadExplicitFlag && explicitCells.length > 0;
    let cellIds: number[] = [];
    let leads: CellRow[] = [];
    const told = wasExplicit ? [] : writtenTo(db, run.id);
    if (told.length) {
      cellIds = told;
      console.log(`ROUND ${round}/${totalRounds}: ${told.length} checks you wrote to, no planner needed`);
    } else if (wasExplicit) {
      cellIds = explicitCells.slice();
      // The operator names a check that ended: it runs again and goes on from its earlier answer.
      for (const id of cellIds) {
        const c = getCell(db, id);
        if (c?.run_id === run.id && (c.state === "done" || c.state === "failed")) reopenCell(db, id);
      }
      explicitCells = [];
      console.log(`ROUND ${round}/${totalRounds} explicit cells: ${cellIds.map((id) => `#${id}`).join(", ")} workers=${workers}`);
    } else if ((leads = reconLeads(db, run, scope, maxCells)).length) {
      cellIds = leads.map((c) => c.id);
      console.log(`ROUND ${round}/${totalRounds}: ${cellIds.length} leads, hand-overs, escalations and variants, no planner needed`);
    } else {
      let plan: Awaited<ReturnType<typeof runPlannerRound>>;
      try {
        plan = await runPlannerRound(db, run, { buildMatrix: true, maxCells: MAX_MATRIX_CELLS, maxSelect: maxCells, log: (l) => console.log(`  ${l}`) });
        silent = 0;
      } catch (e) {
        // One bad hour of a model must not end a hunt: the best checks that wait go on without it.
        const msg = e instanceof Error ? e.message : String(e);
        const own = signedInLeft(db, run, scope);
        const rest = listCells(db, run.id, "queued").filter((c) => !own.some((o) => o.id === c.id)).sort((a, b) => Number(/^\[/.test(b.hint ?? "")) - Number(/^\[/.test(a.hint ?? "")) || b.id - a.id);
        const next = [...own, ...rest].slice(0, Math.min(6, maxCells));
        console.log(`ROUND ${round}/${totalRounds}: the planner did not answer (${msg.slice(0, 200)}); ${next.length} waiting checks go on without it`);
        if (++silent >= 3 || !next.length) throw new Error(`the planner did not answer: ${msg.slice(0, 200)}`);
        for (const c of next) if (!c.allow) setAllowance(db, c.id, clampAllowance({ script: true, requests: 20 }, await permitted(scope), "chosen without the planner"));
        plan = { selected: next.map((cell) => ({ cell_id: cell.id, why: "chosen without the planner", allow: {}, cell })), done: false, roundNumber: 0, roundId: 0, model: "none", assessment: "", queuedCount: next.length, totalCells: 0, needs_operator: [], newBlockers: [], promptRef: "" };
      }
      console.log(`PLANNER ROUND ${plan.roundNumber} (round #${plan.roundId}, ${plan.model})`);
      console.log(`  assessment: ${plan.assessment}`);
      console.log(`  done=${plan.done} queued=${plan.queuedCount} matrix=${plan.totalCells} maxSelect=${maxCells}`);
      if (plan.needs_operator.length) console.log(`  needs_operator: ${plan.needs_operator.join(" | ")}`);
      for (const q of plan.newBlockers) await notify(`[pi-bughunt] new blocker (run #${run.id}): ${q}`);
      for (const s of plan.selected) console.log(`  picked #${s.cell_id} for ${roleOf(s.cell)?.name ?? "a worker"}: ${s.cell.host} :: ${s.cell.feature} :: ${s.cell.cls} (${allowText(s.allow)}): ${s.why}`);
      if ((plan.done || !plan.selected.length) && !appsIn && fetching) {
        console.log("  the apps are still being unpacked; their checks come next");
        await fetching;
        continue;
      }
      if (plan.done) {
        console.log("PLANNER: done=true — stopping");
        why = NOTHING_LEFT;
        break;
      }
      cellIds = plan.selected.map((s) => s.cell_id);
      if (!cellIds.length) {
        console.log("  no cells selected; nothing to run");
        why = "the planner picked no check; answer its questions or add accounts, then start again";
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
      console.log(`POOL round ${round}: ${jobs.length} cells, workers=${workers}, one per host, three for signed-in checks of one`);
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
        { workers, maxPerHost: 1, hostOf: laneOf, shouldStop: () => isRunStopped(db, run.id) || Boolean((full = over())) },
      );
      for (const r of results) {
        if (r.skipped) console.log(`WORKER cell #${(r.item as CellRow).id}: skipped (stop requested)`);
        if (r.error) console.log(`  pool error cell #${(r.item as CellRow).id}: ${r.error}`);
      }
    }
    if (!wasExplicit && !isRunStopped(db, run.id) && loadAccounts(scope.accounts_file).some((a) => a.session)) {
      const z = await authzScan(db, run, scope, file, { log: (l) => console.log(`  ${l}`) });
      if (z.looked) console.log(`AUTHORIZATION SCAN: ${z.looked} requests of our accounts sent again as the others, ${z.found.length} to look at${z.left ? `, ${z.left} wait for the next round` : ""}`);
    }
    // A hunt that was stopped ends now; the ideas can wait for its next start.
    if (!wasExplicit && isRunStopped(db, run.id)) continue;
    if (!wasExplicit) {
      const dream = await maybeDream(db, run, (l) => console.log(`  ${l}`));
      if (dream) console.log(`DREAMER ROUND (round #${dream.roundId}, ${dream.model}) ideas=${dream.ideas.length} cellsQueued=${dream.inserted}`);
    } else {
      break;
    }
  }
  await lookForBlind(db, run);
  if (full) why = full;
  // What ended for good must not be started again by the watchdog.
  setWhy(db, run.id, why);
  if (why !== ROUNDS_USED && !hadExplicitFlag && mode === "hunt") updateRunStatus(db, run.id, "stopped", true);
  const counts: Record<string, number> = {};
  for (const c of listCells(db, run.id)) counts[c.state] = (counts[c.state] ?? 0) + 1;
  const findings = listFindings(db, run.id);
  const used = usageOf(db, run.id, began);
  if (used.tokens_in || used.cost) console.log(`USAGE of this start: ${usageText(used)}`);
  const summary = `cells ${Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(" ")} findings=${findings.length}`;
  console.log(`${mode.toUpperCase()} finished run #${run.id}: ${summary}`);
  await notify(`[pi-bughunt] run #${run.id} (${run.target}) ended, ${why}: ${summary}`);
}

/** Says why work must stop when it has used what the operator set for one start, by option or setting. */
function limits(flags: Parsed["flags"]): (u: Usage) => string | undefined {
  const num = (flag: string, setting: number | string | undefined): number => {
    const v = Number(strFlag(flags, flag, "") || setting || 0);
    if (!Number.isFinite(v) || v < 0) throw new Error(`--${flag} must be a number`);
    return v;
  };
  const cost = num("max-cost", settings().limits?.cost);
  const tokens = num("max-tokens", settings().limits?.tokens);
  return (u) => {
    if (cost && u.cost >= cost) return `the cost limit of $${cost} is reached ($${u.cost.toFixed(2)})`;
    if (tokens && (u.tokens_in + u.tokens_cached + u.tokens_out) / 1e6 >= tokens) return `the limit of ${tokens} million tokens is reached`;
    return undefined;
  };
}

function limitCheck(db: DatabaseSync, runId: number, flags: Parsed["flags"], since: string): () => string | undefined {
  const over = limits(flags);
  return () => over(usageOf(db, runId, since));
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
    // Nothing else works on this run: a check that still says "running" lost its process.
    const lost = resetRunningCells(db, run.id);
    if (lost) console.log(`${lost} check(s) were cut off last time; they are back in the queue`);
    const before = { status: run.status, why: run.why ?? null };
    setWhy(db, run.id, null);
    run.why = null;
    backfillOutcomes(db, run);
    if (run.status === "stopped") {
      updateRunStatus(db, run.id, "active");
      console.log(`run #${run.id} was stopped; it starts again`);
    }
    await runLoop(db, run, parsed, mode);
    // A few named checks on a hunt that was over do not open it again: a watcher would go on hunting.
    if (mode === "run" && before.status === "stopped") {
      updateRunStatus(db, run.id, "stopped");
      setWhy(db, run.id, before.why);
    }
  } catch (e) {
    // The watchdog starts a hunt again that broke; without a reason it would look like one that was idle.
    if (mode === "hunt") setWhy(db, run.id, `${BROKE}${(e instanceof Error ? e.message : String(e)).slice(0, 200)}`);
    throw e;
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
  if (/^F#?\d+$/i.test(sub ?? "")) {
    const run = resolveRun(db, parsed.flags);
    const f = listFindings(db, run.id).find((x) => x.id === Number(sub!.replace(/\D/g, "")));
    if (!f) throw new Error(`run #${run.id} has no finding ${sub}`);
    const other = parsed.flags.not === true;
    if (!/^(?:none|duplicate)?$/.test(f.report_state ?? "")) throw new Error(`F${f.id} is ${f.report_state} already`);
    updateFinding(db, f.id, { report_state: other ? "none" : "duplicate", summary: (f.summary ?? "").replace(/^(?:Possible duplicate of F\d+, at another address: you decide|The same request as finding F\d+)\. ?/, "") });
    console.log(`F${f.id}: ${other ? "a bug of its own" : "duplicate, no report of its own"}`);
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
  setWhy(db, run.id, "stopped by the operator");
  console.log(`STOPPED run #${run.id} target=${run.target}; running cells reset to queued: ${reset}`);
  if (liveLoop(run.id)) console.log("workers that already started finish their check first; nothing new starts");
}

function usage(): void {
  console.log(`pi-bughunt: a bug bounty hunting team on the Pi coding agent

Usage: pi-bughunt [command] [options]      without a command: the terminal chat

A run
  init --target NAME --scope SCOPE.csv|'*.example.com api.example.net !blog.example.com' [--policy FILE|TEXT]
       [--goal "..."] [--test-hosts a,b] [--accounts FILE] [--scripts on|off] [--blind-xss on|off]
       [--signup on|off]  without accounts, a worker signs up two (needs the setting signup.email)
       make a run. The CSV is the scope export of the program's page; ! marks a host out of scope.
       Also: --in-scope a,b --out-of-scope a,b, or --brief FILE.md with the headings "In scope" and "Out of scope"
  recon [--source auto|autoar|tools|hosts] [--hosts FILE] [--no-agent] [--dry-run]
       find hosts and features: AutoAR's data, subfinder/httpx/katana, or one GET / per named host; then a model
       (models.recon, else the worker's) fills gaps and chooses the pages worth a check
  plan [--dry-run]                 build the list of checks and ask the planner; --dry-run asks no model
  hunt [--rounds 10] [--workers 4] [--max-cells 12]
       the full loop: planner, workers, validator, dreamer, until the planner is done or you stop it
  run  [--rounds 1] [--workers 1] [--max-cells 3] [--cell ID[,ID] [--script] [--blind-xss] [--requests N]]
       a small round, or only the checks you name and what they may do
  status [--json] | serve [--port 4790] | stop
       the ledger as text, as a local web page, or stop starting new checks
  runs                            every run in the ledger: cells, findings and disk it takes; then the hunts of all configs
  rm --run N [--force] [--now] | rm --stopped | rm --all
       remove a run to the trash, for 30 days; --now deletes it for good. An active run needs --force
  trash [list] | trash restore ID | trash empty
  export [FILE.tgz] | import FILE.tgz
       one file with a whole hunt, without your passwords and sessions; import makes it a hunt of its own

Your decisions
  questions                       every open question of every hunt, in full
  answer NUMBER "..."              answer a question of the planner
  chat CHECK | chat validate-CHECK | chat planner
       what a worker, a validator or the planner said and did
  say CHECK "..." | say planner "..."
       write to a worker while it works, or to the planner; a check that ended goes on with your message
  answer --auto                    answer every open question that only asks permission (needs the setting permissions.skip)
  scope [--test-hosts a,b] [--accounts FILE] [--scripts on|off] [--blind-xss on|off]
       [--race on|off] [--callback on|off] [--real on|off] [--signup on|off] [--siblings on|off]
       [--raw on|off|full]         raw requests; full also allows hidden ones, which may reach a visitor of the site
       hosts that are test systems, our own accounts, and what the planner may hand out
  allow --host HOST --ids 1[,2] [--cell N] --reason "..." | allow | allow rm N
       your yes for up to 3 real records; without it workers use 0, -1 and our own ids
  forbid [METHOD] [HOST]/path | forbid HOST | forbid | forbid rm N
       addresses no check may call, for checks that run now too; /path$ means this path only, not what is below it. An answer such as "do not call /x" adds one by itself
  dup list | dup pull | dup add --host GLOB --cls CLASS|'*' [--feature GLOB] --ref ID --reason "..." | dup rm N | dup F5 [--not]   (F5 is the same bug as an earlier one, or not)
       bugs that are known already

  session [list] | session add NAME [--host a,b] [--file F | - | TEXT] | session rm NAME
       use a session you signed in by hand: a request copied as cURL, header lines, cookies, a token or a HAR
       file. With only --host, an account you have works on these hosts too
  session chrome [NAME --host a,b [--context ID]]
       an account that is signed in in one of your Chrome profiles; each profile with Interceptor is one account
  traffic FILE.har [--account NAME]
       add the routes of recorded traffic (phone, emulator, browser, Burp) and, with --account, its session
  routes [FILE.apk|.xapk|.ipa|LIST.md] [--host H]
       what a signed-in user can do; with a file, add the routes of an app or a list. Files next to the brief or the
       accounts are found by themselves
  apps [fetch [--again]] | apps login
       the mobile and desktop apps in scope. A hunt fetches them by itself: Android from a connected phone or with
       apkeep, iPhone with ipatool (free apps only), desktop programs from the folder "apps" next to the policy file;
       login connects apkeep to Google Play, once, in your own terminal
  devices                          emulators and phones the app agents can use (settings devices.avd, devices.vphone)
  agents                           the specialists, what each takes and which skills it has
  spend | spend allow SERVER.TOOL [TIMES] | spend rm SERVER.TOOL
       tools that cost money are refused until you allow them here or answer the question with yes
  leads | dig CHECK [NUMBER | "what to look at"]
       partial results and signs nobody followed; dig queues a closer look
  report FINDING [--host H]        write a draft report with its proof files; nothing is submitted. With --host a report
                                   of its own for one of several hosts that have the same bug
  retest [F5 F7 | --all] [--note "what was fixed"]
       send the saved proof of a bug again: still there, fixed, or fixed and bypassed. The finding and its evidence stay
  usage                            tokens and cost; hunt --max-cost 5 or --max-tokens 20 (million) stops a hunt

More
  watchdog [status] | install | remove
       start hunts again that lost their process or used up their rounds, without any app, also after login
  blind                            look whether a blind XSS payload ran
  park                             take checks out of the queue that cannot be finished
  dream                            ask the dreamer for ideas from the workers' answers
  sync [--outbox] | notify "..."   send results to AutoAR, a message to Discord
  config [set NAME VALUE | unset NAME]
  profile [list] | profile use NAME|off
  profile save NAME [worker=MODEL] [planner=M1,M2] [dreamer=M1,M2] [effort=role:level,...]
       named sets of models and effort. "profile save NAME" with no field copies what the file has now
  profile rm NAME
       every command takes --profile NAME for one command (or PI_BUGHUNT_PROFILE=NAME in the environment)
  selftest [--offline] [--verbose] [--only core|safety|scripts|browser|run|signup|more]
       checks on this machine; --offline uses no model
  practice [TASK] | practice --full [--keep DIR]
       real workers against a local server with 4 bugs and 4 fakes; --full is the whole team (planner, specialists
       writing to each other, validator, escalator with a chain, then a retest of the fixed and unfixed bugs)

Most commands take --run N; without it the newest run is used. --hunt NUMBER or --hunt NAME picks a hunt of any
config (pi-bughunt runs lists them) and uses that config. --background lets hunt, run, recon, plan, practice, dream
and serve go on when this terminal or app closes, and prints where the output is.
Environment: PI_BUGHUNT_CONFIG, PI_BUGHUNT_STATE_DIR, PI_BUGHUNT_DB, PI_BUGHUNT_NODE`);
}

async function main(argv: string[]): Promise<number> {
  // --profile NAME picks the profile for this command only (the setting profile is the default).
  const argvRest: string[] = [];
  let huntName: string | undefined;
  let background = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--profile") {
      const v = argv[i + 1];
      if (!v) throw new Error("--profile needs a name; pi-bughunt profile list shows them");
      process.env.PI_BUGHUNT_PROFILE = v;
      i++;
      continue;
    }
    if (a.startsWith("--profile=")) {
      process.env.PI_BUGHUNT_PROFILE = a.slice("--profile=".length);
      continue;
    }
    if (a === "--hunt" || a.startsWith("--hunt=")) {
      huntName = a === "--hunt" ? argv[++i] : a.slice("--hunt=".length);
      if (!huntName) throw new Error("--hunt needs a number or a name; pi-bughunt runs lists them");
      continue;
    }
    if (a === "--background") {
      background = true;
      continue;
    }
    argvRest.push(a);
  }
  argv = argvRest;
  if (huntName !== undefined) {
    // The hunt's config comes with it: its ledger, header and limits.
    const hunt = findHunt(allHunts(), huntName);
    if (!hunt) throw new Error(`no hunt "${huntName}"; pi-bughunt runs lists them`);
    if (argv[0] === "init" || argv.includes("--run")) throw new Error("--hunt names an existing hunt; leave out --run, and do not use it with init");
    if (argv[0] !== "questions") process.env.PI_BUGHUNT_CONFIG = hunt.config;
    if (argv.length && (argv[0] !== "chat" || READS_CHAT.test(argv[1] ?? "")) && argv[0] !== "questions") argv.push("--run", String(hunt.run.id));
  }
  if (background) {
    if (!IN_BACKGROUND.has(argv[0])) throw new Error(`--background works with ${[...IN_BACKGROUND].join(", ")}`);
    startInBackground(argv);
    return 0;
  }
  // No command: the terminal chat. Options without a command (-p "...", --model ...) are Pi's own.
  const first = argv[0] ?? "";
  if ((first === "chat" && !READS_CHAT.test(argv[1] ?? "")) || !argv.length || (first.startsWith("-") && !["--help", "-h"].includes(first))) {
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
  if (parsed.command === "profile") {
    cmdProfile(parsed);
    return 0;
  }
  if (parsed.command === "watchdog") return cmdWatchdog(parsed);
  if (parsed.command === "questions") {
    cmdQuestions(huntName);
    return 0;
  }
  if (parsed.command === "practice") {
    if (boolFlag(parsed.flags, "full")) {
      const rounds = Math.max(1, Math.floor(numFlag(parsed.flags, "rounds", 8)));
      const workers = clampWorkers(numFlag(parsed.flags, "workers", 3));
      return runFullPractice(
        (db, run) => runLoop(db, run, { ...parsed, flags: { ...parsed.flags, run: String(run.id), rounds: String(rounds), workers: String(workers), "max-cells": "8" }, cells: [] } as Parsed, "hunt"),
        strFlag(parsed.flags, "keep", ""),
      );
    }
    return runPractice(parsed.positional[0]);
  }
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
      case "forbid":
        cmdForbid(db, parsed);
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
      case "session":
        await cmdSession(db, parsed);
        return 0;
      case "chat":
        cmdChat(db, parsed);
        return 0;
      case "routes":
        cmdRoutes(db, parsed);
        return 0;
      case "say":
        cmdSay(db, parsed);
        return 0;
      case "leads":
        cmdLeads(db, parsed);
        return 0;
      case "dig":
        cmdDig(db, parsed);
        return 0;
      case "apps":
        await cmdApps(db, parsed);
        break;
      case "devices":
        for (const l of await listDevices()) console.log(`  ${l}`);
        break;
      case "agents":
        cmdAgents();
        break;
      case "spend":
        cmdSpend(db, parsed);
        break;
      case "usage":
        cmdUsage(db, parsed);
        return 0;
      case "retest":
        await cmdRetest(db, parsed);
        return Number(process.exitCode ?? 0);
      case "report":
        await cmdReport(db, parsed);
        return 0;
      case "traffic":
        cmdTraffic(db, parsed);
        return 0;
      case "trash":
        cmdTrash(db, parsed);
        return 0;
      case "export":
        cmdExport(db, parsed);
        return 0;
      case "import":
        cmdImport(parsed);
        return 0;
      case "runs":
        cmdRuns(db);
        printHunts();
        return 0;
      case "rm":
        cmdRm(db, parsed);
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
    killMcp();
  } catch (e) {
    console.error(`pi-bughunt: ${e instanceof Error ? e.message : String(e)}`);
    process.exitCode = 1;
    killBrowsers();
    killMcp();
  }
}

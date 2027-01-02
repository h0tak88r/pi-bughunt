import { readyApps } from "./apps.ts";
import { closeOperatorTabs } from "./operator-browser.ts";
import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { listFindings, addUsage, updateFinding, type CellRow, type FindingRow, type RunRow } from "./ledger.ts";
import { loadAccounts, ownValues } from "./accounts.ts";
import { maskString } from "./mask.ts";
import { matchKnown } from "./known.ts";
import { normalEndpoint, earlierNotes, endpointsOf } from "./notes.ts";
import { closeBrowsers } from "./browser.ts";
import { effortFor } from "./settings.ts";
import { checkProof, parseProof } from "./proof.ts";
import { extraFields } from "./report.ts";
import { validatorChatOf } from "./workerchat.ts";
import { decidedLines, sessionChat, accountLines, cellScope, allowedTools, evidenceRootFor, POWER_TOOLS, requestRules, runDirFor, runPiSession, type PiRunResult } from "./worker.ts";
import { skillMain } from "./skills.ts";
import { registerCwdContext, runWithCellContext, unregisterCwdContext, type ScopeConfig } from "./scope.ts";

const GATE_AND_GOTCHAS = `# The 7-Question Gate (all must pass for PASS)
1. Can an attacker do this RIGHT NOW against a real user, causing real harm? (No theoretical impact.)
2. Is the host/feature in scope and not excluded by the brief or program (rate limits, username/email enumeration, blind/DNS-only SSRF, DoS, CVSS <= 3.9, version/banner disclosure, open redirect alone, missing cookie flags/CSP, third-party services, non-critical dev/test issues)?
3. Is there a live PoC you ran yourself against the real target (exact request and response, not a code-reading guess)?
4. Does the attacker gain something the precondition does not already grant?
5. Is the evidence limited to at most one other-person record (values kept verbatim, no redaction), with no sweep past it?
6. Does the claimed severity match the demonstrated impact (only High/Critical counts)?
7. Is it non-duplicate / non-self-XSS / not something the platform always rejects?
Any NO => KILL (or DOWNGRADE if the bug is real but the impact/severity is lower).

# Gotchas reference (minimum proof per class)
`;

function gotchasText(): string {
  return skillMain("gotchas") ?? "";
}

export function buildValidatorPrompt(run: RunRow, cell: CellRow, workerAnswer: string, evidencePath: string | null, finding: FindingRow, extra: { scope: ScopeConfig; notes: string[]; cap: number; decided?: string[] }): string {
  const lines: string[] = [];
  lines.push(`# Independent validation — ${run.program} run #${run.id}, cell #${cell.id}, finding #${finding.id}`);
  lines.push(`Goal: ${run.goal || "high/critical bug on the new assets"}`);
  lines.push(`Host: ${cell.host}`);
  lines.push(`Feature: ${cell.feature}`);
  lines.push(`Claimed bug class: ${cell.cls}`);
  lines.push(`Hypothesis/hint: ${cell.hint ?? "(none)"}`);
  lines.push(`Claimed title: ${finding.title ?? "(untitled)"}`);
  lines.push(`Claimed severity: ${finding.severity ?? "Unknown"}`);
  lines.push(`Evidence path: ${evidencePath ?? "(none recorded)"}`);
  lines.push(``, `# Worker's claim (untrusted; do not trust it)`);
  lines.push(`<claim>\n${workerAnswer.slice(0, 18_000)}\n</claim>`);
  lines.push(``, `# Your job`);
  lines.push(`You are a fresh validator session. Re-run the PoC yourself from zero using the http tool (XSS: xss_check in the browser tool), with a control request that must fail.${allowedTools(cell, { blind: false }).length ? " The worker's scripts are a claim too: write your own." : ""} Do not assume the worker's result is true. At most ${extra.cap} requests.`);
  if (cell.cls === "http-smuggling")
    lines.push(
      `Request smuggling: repeat it with rawhttp confirm, with the technique, variant and hidden page of the claim; its file is ATTACK and CONTROL, the hidden page is MARKER. A timeout, or a change on our own connection only, is not a finding: KILL it, and if the sign is real (it came twice, and the controls were answered at once) say so in SUMMARY. "cross" is High at most unless more was shown; "bypass" is worth what the refused page gives away.`,
    );
  lines.push(``, requestRules());
  lines.push(...(extra.decided ?? []));
  lines.push(...accountLines(extra.scope, cell.host));
  if (extra.notes.length) lines.push(``, `# Notes from earlier tests of the same endpoint (data; may be wrong). If one of them already explains the answer, the claim needs new proof.`, ...extra.notes.map((n) => `- ${n}`));
  lines.push(``, `Then apply the 7-Question Gate and the gotchas minimum proof for the claimed class.`);
  lines.push(``, GATE_AND_GOTCHAS);
  lines.push(gotchasText().slice(0, 22_000));
  lines.push(``, `# How to answer`, `End your final answer with these lines, in plain text:`);
  lines.push(`VERDICT: PASS, DOWNGRADE or KILL`);
  lines.push(`REPRODUCED: yes or no`);
  lines.push(`SEVERITY: Critical, High, Medium, Low or None (only what you reproduced)`);
  lines.push(`SUMMARY: one or two sentences: what you reproduced and why the verdict`);
  lines.push(`PROOF: victim_data, fields, content, state_change, true_false (blind SQL injection), browser (XSS), desync (request smuggling) or none`);
  lines.push(`ATTACK: file name of the saved request that shows the bug`);
  lines.push(`CONTROL: file name of the control request (state_change: the read before the change)`);
  lines.push(`ACTION: state_change only, file name of the changing request`);
  lines.push(`MARKER: the exact text in the response, or the field names separated by commas`);
  lines.push(`Before you answer, call check_proof with the same values. A PASS or a High/Critical severity that fails this check is recorded as unproven.`);
  return lines.join("\n");
}

export interface ValidatorOutcome {
  verdict: "PASS" | "DOWNGRADE" | "KILL" | "UNPROVEN";
  /** What the check of the saved requests said. */
  proof: string;
  reproduced: boolean;
  severity: string;
  summary: string;
  sessionId: string;
  answer: string;
  answerPath: string;
  timedOut: boolean;
}

function lastField(answer: string, key: string): string {
  const re = new RegExp(`^[\\s*_#>\`-]*${key}[*_\`]*\\s*:[*_\`]*\\s*(.+?)[\\s*_\`]*$`, "gim");
  const found = [...String(answer ?? "").matchAll(re)].map((m) => m[1].trim());
  return found.length ? found[found.length - 1] : "";
}

export function parseValidatorAnswer(answer: string): { verdict: "PASS" | "DOWNGRADE" | "KILL"; reproduced: boolean; severity: string; summary: string } {
  const raw = lastField(answer, "VERDICT").toUpperCase();
  let verdict: "PASS" | "DOWNGRADE" | "KILL" = "KILL";
  if (raw.startsWith("PASS")) verdict = "PASS";
  else if (raw.startsWith("DOWNGRADE")) verdict = "DOWNGRADE";
  const reproduced = /^y/i.test(lastField(answer, "REPRODUCED"));
  const rawSev = lastField(answer, "SEVERITY").toLowerCase();
  const severity = ["Critical", "High", "Medium", "Low", "None"].find((s) => rawSev.startsWith(s.toLowerCase())) ?? "None";
  const summary = lastField(answer, "SUMMARY").slice(0, 800);
  if (!reproduced && verdict === "PASS") verdict = "KILL";
  return { verdict, reproduced, severity, summary };
}

/** The request that proved a finding, as "METHOD host/path/{id}"; undefined without a saved proof. */
export function provenAt(runId: number, cellId: number | null): string | undefined {
  if (!cellId) return undefined;
  try {
    const answer = fs.readFileSync(path.join(runDirFor(runId), "answers", `validate-cell-${cellId}.md`), "utf8");
    const proof = parseProof(answer);
    // For a change the request that made it counts, not the look at its result.
    const file = path.basename((proof.kind === "state_change" && proof.action) || proof.attack || "none");
    const q = (JSON.parse(fs.readFileSync(path.join(evidenceRootFor(runId), `cell-${cellId}`, "validator", file), "utf8")) as { request: { method: string; url: string } }).request;
    const u = new URL(q.url);
    return `${q.method} ${u.hostname}${normalEndpoint(u.pathname)}`;
  } catch {
    return undefined;
  }
}

/** The same route, or one that lies right above or below it: a list and its entries often miss one and the same check. */
function sameRoute(a: string, b: string): boolean {
  const bare = (x: string): string => x.replace(/\/\{id\}$/, "");
  const [x, y] = [bare(a), bare(b)];
  return a === b || ((x.startsWith(`${y}/`) || y.startsWith(`${x}/`) || x === y) && Math.min(x.split("/").length, y.split("/").length) > 2);
}

/** Names of the fields that the proof of a finding shows, without where they stand. */
function shownBy(runId: number, cellId: number | null): { host: string; names: Set<string> } | undefined {
  try {
    const proof = parseProof(fs.readFileSync(path.join(runDirFor(runId), "answers", `validate-cell-${cellId}.md`), "utf8"));
    const load = (f: string): { request: { url: string }; response?: { body?: string } } => JSON.parse(fs.readFileSync(path.join(evidenceRootFor(runId), `cell-${cellId}`, "validator", path.basename(f)), "utf8"));
    const attack = load(proof.attack || "none");
    let control = "{}";
    try {
      control = load(proof.control || "none").response?.body ?? "{}";
      JSON.parse(control);
    } catch {
      control = "{}";
    }
    // An entry of a list and the thing itself have the same names at the end.
    return { host: new URL(attack.request.url).hostname, names: new Set(extraFields(attack.response?.body, control).map((x) => x.split(".").pop()!)) };
  } catch {
    return undefined;
  }
}

/** The same record of the same server, leaked through another address: perhaps one missing check. */
function sameRecord(runId: number, a: number | null, b: number | null): boolean {
  const [x, y] = [shownBy(runId, a), shownBy(runId, b)];
  if (!x || !y || x.host !== y.host) return false;
  const shared = [...x.names].filter((n) => y.names.has(n) && !/^(?:id|name|status|description|type|total|createdAt|updatedAt)$/i.test(n)).length;
  return shared >= 5 && shared >= 0.6 * Math.min(x.names.size, y.names.size);
}

/** The title names the request that proved the bug, not the feature the check began with. */
export function titleOf(title: string | null, at: string | undefined): string | undefined {
  const m = /^(\S+) ([^/\s]+)(\/\S*)$/.exec(at ?? "");
  // Two servers that read a request differently are a bug of the host, not of one address.
  return m ? `${(title ?? "Bug").replace(/ in .*$/s, "")}${m[1] === "RAW" ? "" : ` in ${m[1]} ${m[3]}`} on ${m[2]}` : (title ?? undefined);
}

/** The findings before this one that still count, each with the request that proved it. */
function before(db: DatabaseSync, run: RunRow, findingId: number): { at?: string; cell: number | null; earlier: Array<{ f: FindingRow; at?: string }> } {
  const all = listFindings(db, run.id);
  const cell = all.find((f) => f.id === findingId)?.cell_id ?? null;
  const earlier = all.filter((f) => f.id < findingId && f.report_state !== "duplicate" && f.validator_state !== "killed").map((f) => ({ f, at: provenAt(run.id, f.cell_id) }));
  return { at: provenAt(run.id, cell), cell, earlier };
}

/** An earlier finding of this run that the same request proved: the same method, host and address. */
export function sameFinding(db: DatabaseSync, run: RunRow, findingId: number): FindingRow | undefined {
  const { at, earlier } = before(db, run, findingId);
  return at ? earlier.find((e) => e.at === at)?.f : undefined;
}

/** An earlier finding that looks alike at another address. Whether it is one bug is for the operator and the program to say. */
export function alikeFinding(db: DatabaseSync, run: RunRow, findingId: number): FindingRow | undefined {
  const { at, cell, earlier } = before(db, run, findingId);
  // Only reads: a change is a bug of its own, also next to a read.
  if (!at?.startsWith("GET ")) return undefined;
  return earlier.find((e) => e.at !== at && e.at?.startsWith("GET ") && (sameRoute(e.at, at) || sameRecord(run.id, cell, e.f.cell_id)))?.f;
}

export interface FreshSession {
  answer: string;
  sessionId: string;
  timedOut: boolean;
  error?: string;
  usage?: PiRunResult["usage"];
  model: string;
  /** Ends its chat with the outcome. */
  end: (text: string) => void;
}

/** A session that knows nothing of the worker's: for the validator and for a retest. */
export async function freshSession(
  db: DatabaseSync,
  run: RunRow,
  cell: CellRow,
  o: { checkId: string; chat: string; start: string; evidenceDir: string; scope: ScopeConfig; dbPath: string; prompt: (cap: number) => string },
): Promise<FreshSession> {
  const runDir = runDirFor(run.id);
  const cwd = path.join(runDir, "work", o.checkId.replace(/^validate-/, "validate-cell-"));
  const scopeFile = path.join(runDir, "scopes", `${o.checkId}.json`);
  for (const d of [o.evidenceDir, cwd, path.dirname(scopeFile)]) fs.mkdirSync(d, { recursive: true });
  const checkScope = cellScope(db, run, o.scope, cell, o.checkId, o.evidenceDir, o.dbPath);
  fs.writeFileSync(scopeFile, JSON.stringify(checkScope, null, 2) + "\n", { mode: 0o600 });
  const out: FreshSession = { answer: "", sessionId: "", timedOut: false, model: "", end: () => {} };
  const valCtx = { scopeFile, evidenceDir: o.evidenceDir, cellId: o.checkId, dbPath: o.dbPath, worker: true };
  registerCwdContext(cwd, valCtx);
  const chat = sessionChat(db, run.id, o.chat, scopeFile);
  out.end = (text) => chat.log.end(text);
  chat.log.add("start", o.start);
  try {
    const res = await runWithCellContext(valCtx, () =>
      runPiSession({
        cwd,
        prompt: o.prompt(Number(checkScope.max_requests)),
        timeoutMs: Number(process.env.PI_BUGHUNT_VALIDATOR_TIMEOUT_MS || 10 * 60_000),
        thinkingLevel: effortFor("validator"),
        chat,
        tools: ["read", "http", "scope_check", "save_evidence", "check_proof", ...POWER_TOOLS, ...(readyApps(run.id).length ? ["app"] : []), ...allowedTools(cell, { blind: false })],
        onSession: (sid) => {
          out.sessionId = sid;
        },
      }),
    );
    Object.assign(out, { answer: res.text, usage: res.usage, model: res.model, timedOut: res.timedOut });
  } catch (e) {
    out.error = e instanceof Error ? e.message : String(e);
  } finally {
    unregisterCwdContext(cwd);
  }
  await closeBrowsers(checkScope, o.checkId);
  await closeOperatorTabs(run.id, o.checkId);
  for (const d of ["bodies", "scripts"]) fs.rmSync(path.join(cwd, d), { recursive: true, force: true });
  const accounts = loadAccounts(o.scope.accounts_file);
  out.answer = maskString(out.answer, { own: ownValues(accounts), secrets: accounts.map((a) => a.password), level: "evidence" });
  return out;
}

export async function runValidator(
  db: DatabaseSync,
  run: RunRow,
  cell: CellRow,
  workerAnswer: string,
  ctx: { dbPath: string; scope: ScopeConfig; findingId: number },
): Promise<ValidatorOutcome> {
  const finding = db.prepare("SELECT * FROM findings WHERE id = ?").get(ctx.findingId) as FindingRow;
  const runDir = runDirFor(run.id);
  const evidenceDir = path.join(evidenceRootFor(run.id), `cell-${cell.id}`, "validator");
  // A second validation starts with an empty folder, so an old file cannot prove a new answer.
  if (fs.existsSync(evidenceDir)) for (const f of fs.readdirSync(evidenceDir)) if (/^(?:http|browser|script)-\d+/.test(f)) fs.renameSync(path.join(evidenceDir, f), path.join(evidenceDir, `old-${Date.now()}-${f}`));
  const endpoints = endpointsOf(path.join(evidenceRootFor(run.id), `cell-${cell.id}`));
  const notes = earlierNotes(run.brief_path, cell.host, endpoints);
  for (const k of matchKnown(db, run.program, cell.host, cell.cls, endpoints).slice(0, 5)) notes.unshift(`AutoAR ${k.row.id} (${k.row.status}): ${k.row.title}`);
  const s = await freshSession(db, run, cell, {
    checkId: `validate-${cell.id}`,
    chat: validatorChatOf(cell.id),
    start: `Checks the claim of check #${cell.id} from zero: ${finding.title ?? cell.cls}`,
    evidenceDir,
    scope: ctx.scope,
    dbPath: ctx.dbPath,
    prompt: (cap) => buildValidatorPrompt(run, cell, workerAnswer, cell.evidence_path, finding, { scope: ctx.scope, notes, cap, decided: decidedLines(db, run, cell) }),
  });
  if (s.usage) addUsage(db, { run_id: run.id, cell_id: cell.id, role: "validator", model: s.model, ...s.usage });
  const { answer, sessionId, timedOut, error } = s;
  const accounts = loadAccounts(ctx.scope.accounts_file);
  const parsed: Pick<ValidatorOutcome, "verdict" | "reproduced" | "severity" | "summary"> = parseValidatorAnswer(answer);
  const proof = checkProof(evidenceDir, cell.cls, parseProof(answer), accounts);
  if (!/^[\s*_#>`-]*VERDICT/im.test(answer)) {
    // No verdict is not a "no": the session broke off or ran out of time.
    parsed.verdict = "UNPROVEN";
    parsed.severity = "None";
    parsed.summary = `The validator did not finish${timedOut ? " (time ran out)" : error ? ` (${error.slice(0, 200)})` : ""}; run it again.`;
  } else if (!proof.ok && (parsed.verdict === "PASS" || (parsed.verdict === "DOWNGRADE" && /critical|high/i.test(parsed.severity)))) {
    parsed.verdict = "UNPROVEN";
    parsed.severity = "None";
    parsed.summary = `Not proven: ${proof.reason}. ${parsed.summary}`.slice(0, 800);
  }
  s.end(`${parsed.verdict}${parsed.severity !== "None" ? `, ${parsed.severity}` : ""}${parsed.summary ? `: ${parsed.summary}` : ""}`);
  const outcome: ValidatorOutcome = {
    ...parsed,
    proof: `${proof.ok ? "ok" : "failed"}: ${proof.reason}`,
    sessionId,
    answer,
    timedOut,
    answerPath: "",
  };
  const answersDir = path.join(runDir, "answers");
  fs.mkdirSync(answersDir, { recursive: true });
  outcome.answerPath = path.join(answersDir, `validate-cell-${cell.id}.md`);
  fs.writeFileSync(
    outcome.answerPath,
    [
      `# Validator for cell #${cell.id} / finding #${finding.id}`,
      `session: ${sessionId || "(none)"}`,
      `at: ${new Date().toISOString()}`,
      `verdict: ${outcome.verdict} reproduced=${outcome.reproduced} severity=${outcome.severity}${timedOut ? " (TIMED OUT)" : ""}`,
      `proof check: ${outcome.proof}`,
      error ? `error: ${error}` : "",
      "",
      answer,
      "",
    ].join("\n"),
    { mode: 0o600 },
  );
  const validatorState = outcome.verdict === "PASS" ? "passed" : outcome.verdict === "DOWNGRADE" ? "downgraded" : outcome.verdict === "UNPROVEN" ? "unproven" : "killed";
  // In one write: the terminal announces a finding as soon as it is passed, and a second sight of a known bug is not news.
  const twin = validatorState === "passed" || validatorState === "downgraded" ? sameFinding(db, run, finding.id) : undefined;
  const alike = twin || (validatorState !== "passed" && validatorState !== "downgraded") ? undefined : alikeFinding(db, run, finding.id);
  if (alike) outcome.summary = `Possible duplicate of F${alike.id}, at another address: you decide. ${outcome.summary || finding.summary || ""}`.trim();
  updateFinding(db, finding.id, {
    ...(validatorState === "passed" || validatorState === "downgraded" ? { title: titleOf(finding.title, provenAt(run.id, finding.cell_id)) } : {}),
    validator_state: validatorState,
    severity: outcome.severity,
    summary: outcome.summary || finding.summary,
    report_state: twin ? "duplicate" : "none",
  });
  return outcome;
}

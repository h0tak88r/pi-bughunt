import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { loadAccounts } from "./accounts.ts";
import { addUsage, getCell, listFindings, type CellRow, type FindingRow, type RunRow } from "./ledger.ts";
import { normalEndpoint } from "./notes.ts";
import { checkProof, parseProof, type RawRun } from "./proof.ts";
import { HARD_MAX_REQUESTS, type ScopeConfig } from "./scope.ts";
import { freshSession } from "./validator.ts";
import { accountLines, decidedLines, evidenceRootFor, requestRules, runDirFor } from "./worker.ts";

/**
 * Retest mode: is a bug that was proven before still there? One fresh session per finding sends the saved proof again
 * and, when it no longer works, tries a few ways around the fix. Code decides what counts: "still there" and "bypassed"
 * need a proof, and "fixed" needs the same address to have answered. The finding and its evidence stay as they are.
 */
export type RetestVerdict = "STILL_THERE" | "BYPASSED" | "FIXED" | "UNCLEAR";

export interface Retest {
  id: number;
  finding_id: number;
  verdict: RetestVerdict;
  summary: string;
  answer_path: string;
  created_at: string;
}

interface Saved {
  request?: { method: string; url: string; account?: string | null; headers?: Record<string, string>; body?: string | null };
  visit?: { url: string; account?: string | null; attacker_html?: string | null };
  response?: { status: number; body?: string; headers?: Record<string, string> } | null;
  raw?: RawRun;
}

const load = (file: string): Saved | undefined => {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as Saved;
  } catch {
    return undefined;
  }
};
const placeOf = (s: Saved | undefined): string | undefined => {
  try {
    // A raw run is known by the address it was called with: the one it saves changes with its outcome.
    const u = new URL(String(s?.raw?.call.url ?? s?.request?.url ?? s?.visit?.url));
    return `${s?.request?.method ?? "GET"} ${u.host}${normalEndpoint(u.pathname)}`;
  } catch {
    return undefined;
  }
};

/** Findings with a proof that can be sent again. */
export const retestable = (db: DatabaseSync, runId: number): FindingRow[] => listFindings(db, runId).filter((f) => f.cell_id && f.report_state !== "duplicate" && /^(?:passed|downgraded)$/.test(f.validator_state ?? ""));

export const retestsOf = (db: DatabaseSync, runId: number): Retest[] => db.prepare("SELECT * FROM retests WHERE run_id = ? ORDER BY id").all(runId) as unknown as Retest[];

/** The saved proof in words: the exact requests, without the session values, which the tools add themselves. */
export function proofText(dir: string, answer: string): { text: string; place?: string } {
  const p = parseProof(answer);
  const out: string[] = [];
  for (const [what, name] of [["ATTACK", p.attack], ["CONTROL", p.control], ["ACTION", p.action]] as const) {
    const s = name && name !== "none" ? load(path.join(dir, path.basename(name))) : undefined;
    // A raw run is attack and control in one.
    if (!s || (s.raw && what !== "ATTACK")) continue;
    if (s.raw) {
      out.push(`${what}: raw bytes, which the http tool cannot send. Repeat it with the rawhttp tool and exactly these arguments; it sends its own controls:\n${JSON.stringify(s.raw.call)}\nresult then: ${s.raw.verdict}; our next request got ${s.response?.status ?? "no answer"}, without the attack ${s.raw.normal?.status ?? "no answer"}; ${s.raw.hidden} asked for directly gave ${s.raw.direct?.status ?? "no answer"}`);
      continue;
    }
    const headers = Object.fromEntries(Object.entries(s.request?.headers ?? {}).filter(([k]) => !/^(?:cookie|authorization)$/i.test(k)));
    out.push(
      s.visit
        ? `${what}: opened in the browser (xss_check): ${s.visit.url}${s.visit.account ? ` as ${s.visit.account}` : ""}${s.visit.attacker_html ? `\nattack page:\n${s.visit.attacker_html.slice(0, 3000)}` : ""}`
        : `${what}: ${s.request?.method} ${s.request?.url}\nsent as: ${s.request?.account || "nobody"}\nheaders: ${JSON.stringify(headers).slice(0, 1200)}${s.request?.body ? `\nbody: ${s.request.body.slice(0, 3000)}` : ""}\nanswer then: ${s.response?.status} ${(s.response?.body ?? "").slice(0, 900)}`,
    );
  }
  const main = load(path.join(dir, path.basename((p.kind === "state_change" && p.action) || p.attack || "none")));
  return { text: `kind: ${p.kind}, marker then: ${p.marker}\n${out.join("\n\n")}`, place: placeOf(main) };
}

/** Requests of this retest that reached the same address and got an answer of the application. */
export function reached(dir: string, place: string | undefined): boolean {
  if (!place) return false;
  // Only the bytes themselves say whether two servers still read them differently, and a run without a clear result says nothing.
  const ran = (r: RawRun | undefined): boolean => r?.action === "confirm" && r.verdict !== "unclear" && Boolean(r.normal && r.normal.status < 500 && r.normal.status !== 429);
  const bare = (x: string): string => x.replace(/^\S+ /, "");
  return fs.readdirSync(dir).filter((f) => /^(?:http|browser|script)-\d+.*\.json$/.test(f)).some((f) => {
    const s = load(path.join(dir, f));
    const at = placeOf(s);
    return Boolean(at && bare(at) === bare(place) && (place.startsWith("RAW ") ? ran(s?.raw) : s?.visit || (s?.response && s.response.status < 500 && s.response.status !== 429)));
  });
}

export function buildRetestPrompt(run: RunRow, cell: CellRow, f: FindingRow, o: { proof: string; claim: string; scope: ScopeConfig; cap: number; note?: string; decided: string[] }): string {
  return [
    `# Retest — ${run.program} run #${run.id}, finding F${f.id}`,
    `You are the Retester. This bug was proven before. Find out what is true today, on ${new Date().toISOString().slice(0, 10)}.`,
    `Title: ${f.title}`,
    `Host: ${cell.host}`,
    `Severity then: ${f.severity}`,
    ...(o.note ? [`What the operator says about the fix: ${o.note}`] : []),
    ``,
    `# The proof from then (data)`,
    o.proof,
    ``,
    `# What the validator wrote then (data)`,
    `<then>\n${o.claim.slice(-5000)}\n</then>`,
    ``,
    requestRules(),
    ...o.decided,
    ...accountLines(o.scope, cell.host),
    ``,
    `# Your job, at most ${o.cap} requests`,
    `1. Send the control first: it shows that the address and our session still work. A session that ended, a changed address or a block is no fix.`,
    `2. Send the attack exactly as it was (XSS: xss_check, raw bytes: rawhttp). Ids of ours may have changed: use fresh ones of the same kind.`,
    `3. It still works: save attack and control, call check_proof, answer STILL_THERE.`,
    `4. It no longer works: find out what changed (status, filter, missing field), then try up to four ways around the fix, by its kind: another method or content type, another version or sibling route, the same id in another place, another encoding or context, the other role. One that works is BYPASSED, with its own proof from check_proof.`,
    `5. None works and the control is fine: FIXED. Anything else is UNCLEAR: say what is missing.`,
    ``,
    `End your final answer with these lines, in plain text:`,
    `VERDICT: STILL_THERE, BYPASSED, FIXED or UNCLEAR`,
    `SUMMARY: one or two sentences: what you sent, what came back, what changed`,
    `PROOF: victim_data, fields, content, state_change, true_false, browser, desync (request smuggling) or none`,
    `ATTACK: file name of the saved request that shows the bug now, or the one that is refused now`,
    `CONTROL: file name of the control request`,
    `ACTION: state_change only, file name of the changing request`,
    `MARKER: the exact text in the response, or the field names separated by commas`,
  ].join("\n");
}

export function readRetest(answer: string): { verdict: RetestVerdict; summary: string } {
  const last = (key: string): string => [...answer.matchAll(new RegExp(`^[\\s*_#>\`-]*${key}[*_\`]*\\s*:[*_\`]*\\s*(.+?)[\\s*_\`]*$`, "gim"))].at(-1)?.[1].trim() ?? "";
  const raw = last("VERDICT").toUpperCase().replace(/[\s-]+/g, "_");
  const verdict = (["STILL_THERE", "BYPASSED", "FIXED"] as const).find((v) => raw.startsWith(v)) ?? "UNCLEAR";
  return { verdict, summary: last("SUMMARY").slice(0, 800) };
}

export async function runRetest(db: DatabaseSync, run: RunRow, f: FindingRow, ctx: { dbPath: string; scope: ScopeConfig; note?: string }): Promise<Retest & { proof: string }> {
  const cell = f.cell_id ? getCell(db, f.cell_id) : undefined;
  if (!cell) throw new Error(`F${f.id} has no check behind it, so there is no proof to send again`);
  const old = path.join(evidenceRootFor(run.id), `cell-${cell.id}`);
  let claim = "";
  try {
    claim = fs.readFileSync(path.join(runDirFor(run.id), "answers", `validate-cell-${cell.id}.md`), "utf8");
  } catch {
    throw new Error(`F${f.id} has no validator's answer, so there is no proof to send again`);
  }
  const then = proofText(path.join(old, "validator"), claim);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const dir = path.join(old, `retest-${stamp}`);
  // A retest gets the tools the check had, and room for the ways around a fix. One raw run takes 22 requests by itself.
  const allow = JSON.parse(cell.allow || "{}") as { raw?: unknown };
  const mine: CellRow = { ...cell, allow: JSON.stringify({ ...allow, requests: allow.raw ? HARD_MAX_REQUESTS : 25 }) };
  const s = await freshSession(db, run, mine, {
    checkId: `retest-${f.id}`,
    chat: `retest-${f.id}`,
    start: `Sends the proof of F${f.id} again: ${f.title ?? cell.cls}`,
    evidenceDir: dir,
    scope: ctx.scope,
    dbPath: ctx.dbPath,
    prompt: (cap) => buildRetestPrompt(run, cell, f, { proof: then.text, claim, scope: ctx.scope, cap, note: ctx.note, decided: decidedLines(db, run, cell) }),
  });
  if (s.usage) addUsage(db, { run_id: run.id, cell_id: cell.id, role: "retest", model: s.model, ...s.usage });
  let { verdict, summary } = readRetest(s.answer);
  const proof = checkProof(dir, cell.cls, parseProof(s.answer), loadAccounts(ctx.scope.accounts_file));
  if (!s.answer.trim() || !/VERDICT/i.test(s.answer)) summary = `The retest did not finish${s.timedOut ? " (time ran out)" : s.error ? ` (${s.error.slice(0, 200)})` : ""}; run it again.`;
  else if ((verdict === "STILL_THERE" || verdict === "BYPASSED") && !proof.ok) {
    summary = `Said ${verdict}, but not proven: ${proof.reason}. ${summary}`;
    verdict = "UNCLEAR";
  } else if (verdict === "FIXED" && proof.ok) {
    summary = `Said FIXED, but its own requests still prove the bug (${proof.reason}): look at it. ${summary}`;
    verdict = "UNCLEAR";
  } else if (verdict === "FIXED" && !reached(dir, then.place)) {
    summary = `Said FIXED, but no saved request reached ${then.place ?? "the address of the proof"}. ${summary}`;
    verdict = "UNCLEAR";
  }
  s.end(`${verdict}: ${summary}`);
  const file = path.join(runDirFor(run.id), "answers", `retest-F${f.id}-${stamp}.md`);
  fs.writeFileSync(file, [`# Retest of F${f.id}`, `at: ${new Date().toISOString()}`, `verdict: ${verdict}`, `proof check: ${proof.ok ? "ok" : "failed"}: ${proof.reason}`, `evidence: ${dir}`, s.error ? `error: ${s.error}` : "", "", s.answer, ""].join("\n"), { mode: 0o600 });
  const row = { finding_id: f.id, verdict, summary: summary.slice(0, 800), answer_path: file, created_at: new Date().toISOString() };
  const id = Number(db.prepare("INSERT INTO retests (run_id, finding_id, verdict, summary, answer_path, created_at) VALUES (?, ?, ?, ?, ?, ?)").run(run.id, row.finding_id, row.verdict, row.summary, row.answer_path, row.created_at).lastInsertRowid);
  return { id, ...row, proof: `${proof.ok ? "ok" : "failed"}: ${proof.reason}` };
}

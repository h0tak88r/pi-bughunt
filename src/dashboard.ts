import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import {
  answerBlocker,
  getBlocker,
  getCell,
  listBlockers,
  listCells,
  listFeatures,
  listFindings,
  listHosts,
  listRounds,
  rulingsOf,
  statusWord,
  type CellRow,
  type RunRow,
} from "./ledger.ts";
import { rulingsText } from "./rulings.ts";
import { spawn } from "node:child_process";
import { evidenceRootFor, runDirFor } from "./worker.ts";
import { isRunStopped, liveLoop, runDir } from "./runs.ts";
import { autoAnswer } from "./permissions.ts";

function esc(v: unknown): string {
  return String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function parseAnswer(raw: string): Record<string, unknown> {
  try {
    const j = JSON.parse(raw);
    return j && typeof j === "object" ? (j as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

export function dashboardData(db: DatabaseSync, run: RunRow, filters: { state?: string; host?: string } = {}): Record<string, unknown> {
  const allCells = listCells(db, run.id);
  const cellsByState: Record<string, number> = {};
  for (const c of allCells) cellsByState[c.state] = (cellsByState[c.state] ?? 0) + 1;
  const hosts = listHosts(db, run.id);
  const hostsByStatus: Record<string, number> = {};
  for (const h of hosts) hostsByStatus[h.status] = (hostsByStatus[h.status] ?? 0) + 1;
  const findings = listFindings(db, run.id);
  const blockers = listBlockers(db, run.id);
  const rounds = listRounds(db, run.id).map((r) => {
    const a = parseAnswer(r.answer_json);
    return {
      id: r.id,
      kind: r.kind,
      created_at: r.created_at,
      prompt_ref: r.prompt_ref,
      assessment: r.kind === "plan" ? String(a.assessment ?? "") : "",
      done: r.kind === "plan" ? Boolean(a.done) : null,
      selected: r.kind === "plan" && Array.isArray(a.cells) ? a.cells : [],
      ideas: r.kind === "dream" && Array.isArray(a.ideas) ? a.ideas : [],
      needs_operator: Array.isArray(a.needs_operator) ? a.needs_operator : [],
    };
  });
  const stateFilter = (filters.state ?? "").trim().toLowerCase();
  const hostFilter = (filters.host ?? "").trim().toLowerCase();
  const cells = allCells.filter(
    (c) => (!stateFilter || c.state.toLowerCase() === stateFilter) && (!hostFilter || c.host.toLowerCase().includes(hostFilter)),
  );
  const openBlockers = blockers.filter((b) => b.status !== "closed" && b.status !== "answered").length;
  return {
    run,
    summary: {
      run_id: run.id,
      target: run.target,
      program: run.program,
      status: run.status,
      goal: run.goal,
      hosts: hosts.length,
      features: listFeatures(db, run.id).length,
      cells: allCells.length,
      findings: findings.length,
      blockers: blockers.length,
      open_blockers: openBlockers,
      rounds: rounds.length,
    },
    counts: { cellsByState, hostsByStatus },
    hosts,
    cells,
    cellsTotal: allCells.length,
    findings,
    rounds,
    blockers,
  };
}

function renderRound(r: Record<string, unknown>): string {
  if (r.kind === "plan") {
    const selected = Array.isArray(r.selected) ? (r.selected as Array<{ cell_id?: number; why?: string }>) : [];
    const picked = selected.map((s) => `#${esc(s.cell_id)} ${esc(s.why ?? "")}`).join("; ");
    return `<div class="muted">done=${esc(r.done)}</div><div>${esc(r.assessment)}</div>${picked ? `<div class="muted">picked: ${picked}</div>` : ""}${
      Array.isArray(r.needs_operator) && r.needs_operator.length ? `<div class="warn">needs operator: ${esc((r.needs_operator as string[]).join(" | "))}</div>` : ""
    }`;
  }
  const ideas = Array.isArray(r.ideas) ? (r.ideas as Array<{ kind?: string; text?: string }>) : [];
  return ideas.length ? ideas.map((i) => `<div>• [${esc(i.kind)}] ${esc(i.text)}</div>`).join("") : `<div class="muted">(no ideas)</div>`;
}

function renderHtml(db: DatabaseSync, run: RunRow, filters: { state?: string; host?: string }): string {
  const data = dashboardData(db, run, filters) as {
    summary: Record<string, unknown>;
    counts: { cellsByState: Record<string, number>; hostsByStatus: Record<string, number> };
    cells: CellRow[];
    cellsTotal: number;
    findings: ReturnType<typeof listFindings>;
    rounds: Array<Record<string, unknown>>;
    blockers: ReturnType<typeof listBlockers>;
  };
  const stateOptions = ["", "queued", "running", "done", "failed", "dup", "parked"]
    .map((s) => `<option value="${esc(s)}"${(filters.state ?? "") === s ? " selected" : ""}>${s || "all states"}</option>`)
    .join("");
  const stateChips = Object.entries(data.counts.cellsByState)
    .map(([k, v]) => `<span class="chip">${esc(k)}=${esc(v)}</span>`)
    .join(" ");
  const rounds = data.rounds
    .map(
      (r) =>
        `<tr><td>#${esc(r.id)}</td><td>${esc(r.kind)}</td><td class="nowrap">${esc(r.created_at)}</td><td>${renderRound(r)}</td></tr>`,
    )
    .join("");
  const findings = data.findings
    .map(
      (f) =>
        `<tr><td>#${esc(f.id)}</td><td>${esc(f.severity ?? "-")}</td><td>${esc(f.title ?? "(untitled)")}</td><td>${esc(f.host ?? "-")}</td><td>${esc(f.validator_state ?? "-")}</td><td>${esc(f.report_state ?? "-")}</td><td>${
          f.cell_id ? `<a href="/evidence/cell-${esc(f.cell_id)}">evidence</a>` : esc(f.evidence_path ?? "-")
        }</td></tr>`,
    )
    .join("");
  const blockers = data.blockers
    .map(
      (b) =>
        `<div class="blocker"><div><b>B#${esc(b.id)}</b> <span class="chip">${esc(b.status ?? "open")}</span> cell=${esc(b.cell_id ?? "-")} <span class="muted">${esc(b.created_at)}</span></div>` +
        `<div class="question">${esc(b.question)}</div>` +
        (b.answer ? `<div class="answer"><b>Answer:</b> ${esc(b.answer)}</div>` : "") +
        `<form method="POST" action="/api/blockers/${esc(b.id)}/answer"><input type="text" name="answer" placeholder="Answer this blocker…" required><button type="submit">Answer</button></form></div>`,
    )
    .join("");
  const cells = data.cells
    .map(
      (c) =>
        `<tr><td>#${esc(c.id)}</td><td>${esc(c.host)}</td><td>${esc(c.feature)}</td><td>${esc(c.cls)}</td><td><span class="state state-${esc(c.state)}">${esc(c.state)}</span></td><td>${esc(c.verdict ?? "-")}</td><td class="muted">${esc(
          (c.hint ?? "").replace(/\s+/g, " ").slice(0, 140),
        )}</td><td><a href="/evidence/cell-${esc(c.id)}">evidence</a></td></tr>`,
    )
    .join("");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>pi-bughunt — run #${esc(run.id)} ${esc(run.target)}</title>
<style>
:root{color-scheme:light dark}body{font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;margin:0;padding:24px;background:#0f1115;color:#e6e8ee}
h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 10px;color:#aab2c5}h3{font-size:13px;margin:0 0 8px;color:#aab2c5}
a{color:#7fb3ff}.muted{color:#8b93a7;font-size:12px}.nowrap{white-space:nowrap}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}.card{background:#171a22;border:1px solid #262b38;border-radius:8px;padding:10px 14px;min-width:90px}
.card .n{font-size:20px;font-weight:600}.card .l{font-size:11px;color:#8b93a7;text-transform:uppercase;letter-spacing:.04em}
.chip{display:inline-block;background:#222838;border:1px solid #303850;border-radius:999px;padding:1px 8px;font-size:11px;margin:2px}
.state{padding:1px 7px;border-radius:4px;font-size:11px;background:#262b38}.state-done{background:#173a2a;color:#7ee2a8}.state-queued{background:#26324a;color:#9fc2ff}.state-failed{background:#43201f;color:#ff9c96}.state-dup{background:#3b3320;color:#e9c46a}.state-running{background:#3b2f4a;color:#d0a9ff}
table{width:100%;border-collapse:collapse;font-size:12px;background:#171a22;border:1px solid #262b38;border-radius:8px;overflow:hidden}th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #232836;vertical-align:top}th{background:#1c202b;color:#aab2c5;font-weight:600}
form.filters{display:flex;gap:8px;align-items:center;margin-bottom:10px;font-size:12px}select,input,button{background:#171a22;color:#e6e8ee;border:1px solid #303850;border-radius:6px;padding:6px 8px;font-size:12px}button{cursor:pointer;background:#2b4a85;border-color:#3a62ab}
.blocker{background:#171a22;border:1px solid #262b38;border-radius:8px;padding:10px 12px;margin-bottom:8px}.blocker .question{margin:4px 0 8px}.blocker form{display:flex;gap:6px}.blocker input{flex:1}
.answer{margin:4px 0 8px;color:#9fe0b6}.warn{color:#e9c46a;font-size:12px}pre{white-space:pre-wrap;background:#171a22;border:1px solid #262b38;border-radius:8px;padding:12px;font-size:12px}
</style></head><body>
<h1>pi-bughunt · run #${esc(run.id)} · ${esc(run.target)} <span class="muted">(${esc(statusWord(run))}${run.why ? `: ${esc(run.why)}` : ""})</span></h1>
<div class="muted">${esc(run.goal ?? "")}</div>
<div class="cards">
<div class="card"><div class="n">${esc(data.summary.cells)}</div><div class="l">cells</div></div>
<div class="card"><div class="n">${esc(data.summary.findings)}</div><div class="l">findings</div></div>
<div class="card"><div class="n">${esc(data.summary.open_blockers)}</div><div class="l">open blockers</div></div>
<div class="card"><div class="n">${esc(data.summary.rounds)}</div><div class="l">rounds</div></div>
<div class="card"><div class="n">${esc(data.summary.hosts)}</div><div class="l">hosts</div></div>
</div>
<div><b>Cells by state:</b> ${stateChips || '<span class="muted">none</span>'}</div>
<div class="muted" style="margin-top:4px">Hosts: ${Object.entries(data.counts.hostsByStatus).map(([k, v]) => `${esc(k)}=${esc(v)}`).join(" ")}</div>

<h2>Rounds</h2>
<table><thead><tr><th>#</th><th>kind</th><th>when</th><th>planner assessment / dreamer ideas</th></tr></thead><tbody>${rounds || '<tr><td colspan="4" class="muted">no rounds yet</td></tr>'}</tbody></table>

<h2>Findings</h2>
<table><thead><tr><th>#</th><th>severity</th><th>title</th><th>host</th><th>validator</th><th>report</th><th>evidence</th></tr></thead><tbody>${findings || '<tr><td colspan="7" class="muted">no findings</td></tr>'}</tbody></table>

<h2>Blockers</h2>
${blockers || '<div class="muted">no blockers</div>'}

<h2>Cells (${esc(data.cells.length)} of ${esc(data.cellsTotal)})</h2>
<form class="filters" method="GET" action="/">
<select name="state">${stateOptions}</select>
<input type="text" name="host" placeholder="filter host…" value="${esc(filters.host ?? "")}">
<button type="submit">Filter</button> <a href="/">reset</a>
</form>
<table><thead><tr><th>#</th><th>host</th><th>feature</th><th>class</th><th>state</th><th>verdict</th><th>hint</th><th>evidence</th></tr></thead><tbody>${cells || '<tr><td colspan="8" class="muted">no cells match</td></tr>'}</tbody></table>
</body></html>`;
}

function readBody(req: http.IncomingMessage, limit = 32_000): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > limit) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function evidencePage(db: DatabaseSync, run: RunRow, cellId: number): { status: number; html: string } {
  const cell = getCell(db, cellId);
  if (!cell || cell.run_id !== run.id) return { status: 404, html: "<p>cell not found</p>" };
  const answerPath = path.join(runDirFor(run.id), "answers", `cell-${cellId}.md`);
  let answer = "(no answer file yet)";
  try {
    if (fs.existsSync(answerPath)) answer = fs.readFileSync(answerPath, "utf8");
  } catch {
    /* ignore */
  }
  const evDir = cell.evidence_path || path.join(evidenceRootFor(run.id), `cell-${cellId}`);
  let files: string[] = [];
  try {
    if (fs.existsSync(evDir) && fs.statSync(evDir).isDirectory()) files = fs.readdirSync(evDir);
  } catch {
    /* ignore */
  }
  const fileLinks = files
    .map((f) => `<li><a href="/evidence/file?cell=${esc(cellId)}&name=${encodeURIComponent(f)}">${esc(f)}</a></li>`)
    .join("");
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>Evidence cell #${esc(cellId)}</title><style>body{font-family:ui-sans-serif,system-ui,sans-serif;margin:24px;background:#0f1115;color:#e6e8ee}a{color:#7fb3ff}pre{white-space:pre-wrap;background:#171a22;border:1px solid #262b38;border-radius:8px;padding:12px;font-size:12px}</style></head><body>
<p><a href="/">← dashboard</a></p>
<h1>Cell #${esc(cellId)} · ${esc(cell.host)} · ${esc(cell.feature)} · ${esc(cell.cls)}</h1>
<p>state=${esc(cell.state)} verdict=${esc(cell.verdict ?? "-")} · evidence dir: <code>${esc(evDir)}</code></p>
<h2>Evidence files</h2><ul>${fileLinks || "<li class='muted'>none</li>"}</ul>
<h2>Worker answer</h2><pre>${esc(answer.slice(0, 60_000))}</pre>
</body></html>`;
  return { status: 200, html };
}

/**
 * The dashboard has no password, so it must know who asks. Any page the operator opens can send
 * requests to 127.0.0.1, and a name that an attacker points at 127.0.0.1 makes its page the same origin.
 */
export function refuseForeign(req: Pick<http.IncomingMessage, "method" | "headers">): string | undefined {
  const own = (h: string): boolean => /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?$/i.test(h);
  const host = String(req.headers.host ?? "");
  if (!own(host)) return "this dashboard answers only on 127.0.0.1 and localhost";
  const site = String(req.headers["sec-fetch-site"] ?? "");
  const origin = req.headers.origin;
  if (origin !== undefined && String(origin).replace(/^https?:\/\//i, "") !== host) return "another page may not use this dashboard";
  // A link from elsewhere may open a page to look at, but never reach the api.
  if (site && site !== "same-origin" && site !== "none" && !(req.method === "GET" && req.headers["sec-fetch-mode"] === "navigate" && req.headers["sec-fetch-dest"] === "document")) return "another page may not use this dashboard";
  return undefined;
}

export function createDashboardServer(db: DatabaseSync, run: RunRow): http.Server {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const method = req.method || "GET";
      const send = (status: number, type: string, body: string) => {
        res.writeHead(status, { "content-type": type, "cache-control": "no-store", "x-content-type-options": "nosniff", "x-frame-options": "DENY", "content-security-policy": "frame-ancestors 'none'; form-action 'self'", "referrer-policy": "no-referrer" });
        res.end(body);
      };
      const foreign = refuseForeign(req);
      if (foreign) {
        send(403, "text/plain; charset=utf-8", foreign);
        return;
      }
      if (method === "GET" && url.pathname === "/api/status") {
        const data = dashboardData(db, run, { state: url.searchParams.get("state") ?? "", host: url.searchParams.get("host") ?? "" });
        send(200, "application/json; charset=utf-8", JSON.stringify(data, null, 2));
        return;
      }
      if (method === "GET" && url.pathname === "/") {
        const filters = { state: url.searchParams.get("state") ?? "", host: url.searchParams.get("host") ?? "" };
        send(200, "text/html; charset=utf-8", renderHtml(db, run, filters));
        return;
      }
      if (method === "POST" && url.pathname === "/api/answer-auto") {
        // Permissions skip: every open question that only asks permission is answered yes at once.
        const answered: number[] = [];
        for (const b of listBlockers(db, run.id)) {
          if (b.status === "closed" || b.status === "answered") continue;
          const a = autoAnswer(b.question);
          if (a && answerBlocker(db, b.id, a)) answered.push(b.id);
        }
        send(200, "application/json; charset=utf-8", JSON.stringify({ ok: true, answered }));
        return;
      }
      if (method === "GET" && url.pathname === "/api/health") {
        // Is anything actually working on this run? Questions alone do not show a dead loop.
        const loop = liveLoop(run.id);
        const cells = listCells(db, run.id);
        const rounds = listRounds(db, run.id);
        const times = [...cells.flatMap((c) => [c.started_at, c.ended_at]), ...rounds.map((r) => r.created_at)].filter((x): x is string => Boolean(x)).sort();
        const out = {
          now: new Date().toISOString(),
          run: { id: run.id, target: run.target, status: run.status, stopped: isRunStopped(db, run.id) },
          loop: { alive: Boolean(loop), pid: loop ?? null },
          cells: { total: cells.length, running: cells.filter((c) => c.state === "running").length, queued: cells.filter((c) => c.state === "queued").length },
          last_activity_at: times.at(-1) ?? null,
          last_round_at: rounds.at(-1)?.created_at ?? null,
          open_questions: listBlockers(db, run.id).filter((b) => b.status !== "closed" && b.status !== "answered").length,
        };
        send(200, "application/json; charset=utf-8", JSON.stringify(out, null, 2));
        return;
      }
      if (method === "POST" && url.pathname === "/api/hunt/start") {
        // Start the hunt loop again when nothing works on the run any more (the watch asks for this).
        const pid = liveLoop(run.id);
        if (pid) {
          send(200, "application/json; charset=utf-8", JSON.stringify({ ok: true, started: false, reason: "a loop is already working on this run", pid }));
          return;
        }
        if (isRunStopped(db, run.id)) {
          send(200, "application/json; charset=utf-8", JSON.stringify({ ok: false, started: false, reason: "the run is stopped; only the operator starts it again" }));
          return;
        }
        let root = path.resolve(import.meta.dirname, "..");
        if (!fs.existsSync(path.join(root, "bin", "pi-bughunt.mjs"))) {
          const entry = process.argv[1] ? path.resolve(path.dirname(process.argv[1]), "..") : "";
          if (entry && fs.existsSync(path.join(entry, "bin", "pi-bughunt.mjs"))) root = entry;
        }
        const bin = path.join(root, "bin", "pi-bughunt.mjs");
        const log = path.join(runDir(run.id), "loop.log");
        let fd: number | undefined;
        try {
          fd = fs.openSync(log, "a");
        } catch {
          fd = undefined;
        }
        const child = spawn(process.execPath, [bin, "hunt", "--run", String(run.id)], {
          cwd: root,
          detached: true,
          stdio: ["ignore", fd ?? "ignore", fd ?? "ignore"],
          env: process.env,
        });
        child.unref();
        if (fd !== undefined) try { fs.closeSync(fd); } catch { /* the child keeps its own */ }
        send(200, "application/json; charset=utf-8", JSON.stringify({ ok: true, started: true, pid: child.pid, log }));
        return;
      }
      if (method === "GET" && url.pathname === "/api/blockers") {
        const only = url.searchParams.get("open") === "1";
        const rows = listBlockers(db, run.id).filter((b) => !only || (b.status !== "closed" && b.status !== "answered"));
        send(
          200,
          "application/json; charset=utf-8",
          JSON.stringify(
            {
              run: { id: run.id, target: run.target, status: run.status },
              blockers: rows.map((b) => ({ id: b.id, cell_id: b.cell_id, kind: b.kind, status: b.status ?? "open", question: b.question, answer: b.answer ?? "", created_at: b.created_at })),
            },
            null,
            2,
          ),
        );
        return;
      }
      const m = /^\/api\/blockers\/(\d+)\/answer$/.exec(url.pathname);
      if (method === "POST" && m) {
        const id = Number(m[1]);
        const ct = String(req.headers["content-type"] ?? "");
        const raw = await readBody(req);
        let answer = "";
        let wantsJson = ct.includes("application/json") || String(req.headers.accept ?? "").includes("application/json");
        if (ct.includes("application/json")) {
          try {
            const j = JSON.parse(raw) as { answer?: unknown };
            answer = String(j.answer ?? "");
          } catch {
            send(400, "application/json", JSON.stringify({ ok: false, error: "invalid JSON" }));
            return;
          }
        } else {
          answer = new URLSearchParams(raw).get("answer") ?? raw;
        }
        if (!answer.trim()) {
          send(400, wantsJson ? "application/json" : "text/plain", wantsJson ? JSON.stringify({ ok: false, error: "answer required" }) : "answer required");
          return;
        }
        const ok = answerBlocker(db, id, answer.trim());
        if (!ok) {
          send(404, wantsJson ? "application/json" : "text/plain", wantsJson ? JSON.stringify({ ok: false, error: "blocker not found" }) : "blocker not found");
          return;
        }
        if (wantsJson) send(200, "application/json", JSON.stringify({ ok: true, id, status: "answered", note: rulingsText(rulingsOf(db, getBlocker(db, id)!)) }));
        else {
          res.writeHead(303, { location: "/" });
          res.end();
        }
        return;
      }
      const em = /^\/evidence\/cell-(\d+)$/.exec(url.pathname);
      if (method === "GET" && em) {
        const page = evidencePage(db, run, Number(em[1]));
        send(page.status, "text/html; charset=utf-8", `<!doctype html><html><body style="font-family:ui-sans-serif;margin:24px;background:#0f1115;color:#e6e8ee">${page.html}</body></html>`);
        return;
      }
      if (method === "GET" && url.pathname === "/evidence/file") {
        const cellId = Number(url.searchParams.get("cell") ?? 0);
        const name = String(url.searchParams.get("name") ?? "");
        const cell = getCell(db, cellId);
        if (!cell || cell.run_id !== run.id || !name || name.includes("/") || name.includes("\\") || name === ".." || name.includes("..")) {
          send(404, "text/plain", "not found");
          return;
        }
        const evDir = path.resolve(cell.evidence_path || path.join(evidenceRootFor(run.id), `cell-${cellId}`));
        const file = path.resolve(evDir, name);
        if (!file.startsWith(evDir + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
          send(404, "text/plain", "not found");
          return;
        }
        const type = /\.(txt|md|log|json|html?)$/i.test(name) ? "text/plain; charset=utf-8" : "application/octet-stream";
        send(200, type, fs.readFileSync(file, "utf8"));
        return;
      }
      send(404, "text/plain", "not found");
    } catch (e) {
      try {
        res.writeHead(500, { "content-type": "text/plain" });
        res.end(`dashboard error: ${e instanceof Error ? e.message : String(e)}`);
      } catch {
        /* ignore */
      }
    }
  });
}

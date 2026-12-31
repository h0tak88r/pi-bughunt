import type { DatabaseSync } from "node:sqlite";
import { autoarAuth, autoarToolCall } from "./autoar.ts";
import { addBlind, addFinding, getCell, listBlind, updateBlind, type BlindRow, type RunRow } from "./ledger.ts";

/**
 * Blind XSS through the operator's own AutoAR server. A payload belongs to one check, and it
 * reports only the address of the page it ran in: no cookies, storage, page content or picture.
 */
export type BlindCall = (args: Record<string, unknown>) => Promise<{ json: unknown }>;
const viaAutoar: BlindCall = (args) => autoarToolCall("blind_xss", args);

export interface BlindReport {
  id: string;
  uri: string;
  origin: string;
  referer: string;
  user_agent: string;
  ip: string;
  at: string;
}

export function blindMissing(): string | undefined {
  return autoarAuth() ? undefined : "blind XSS needs an AutoAR server (settings autoar.url and autoar.token_file)";
}

/** The payload of this check: made once, then used again. */
export async function blindPayload(db: DatabaseSync, at: { runId: number; cellId: number | null; host: string }, call: BlindCall = viaAutoar): Promise<{ id: string; snippets: string[]; url: string }> {
  const have = listBlind(db, at.runId).find((b) => b.cell_id === at.cellId && b.host === at.host);
  if (have) {
    const all = ((await call({ action: "list_payloads" })).json as { payloads?: any[] } | null)?.payloads ?? [];
    const p = all.find((x) => x.id === have.payload_id);
    if (p) return { id: p.id, snippets: p.snippets ?? [], url: p.script_url };
  }
  const made = (await call({ action: "create_payload", name: `pi-bughunt run ${at.runId} check ${at.cellId ?? "-"} ${at.host}`, collect_cookies: false, collect_storage: false, collect_dom: false, collect_screenshot: false, dedup_on: ["uri"] })).json as Record<string, any> | null;
  const p = made?.created ?? made?.payload ?? made;
  if (!p?.id || !Array.isArray(p.snippets)) throw new Error("AutoAR did not return a payload");
  addBlind(db, { payload_id: String(p.id), run_id: at.runId, cell_id: at.cellId, host: at.host });
  return { id: String(p.id), snippets: p.snippets, url: String(p.script_url ?? "") };
}

export async function blindReports(payloadId: string, call: BlindCall = viaAutoar): Promise<BlindReport[]> {
  const rows = ((await call({ action: "list_reports", payload_id: payloadId, limit: 50 })).json as { reports?: any[] } | null)?.reports ?? [];
  return rows.map((r) => ({ id: String(r.id), uri: String(r.uri ?? ""), origin: String(r.origin ?? ""), referer: String(r.referer ?? ""), user_agent: String(r.user_agent ?? ""), ip: String(r.ip ?? ""), at: new Date(Number(r.created_at ?? 0) * 1000).toISOString() }));
}

/** Look at every payload of the run; a payload that ran for the first time becomes a finding to look at. */
export async function pollBlind(db: DatabaseSync, run: RunRow, call: BlindCall = viaAutoar): Promise<Array<{ row: BlindRow; report: BlindReport; findingId: number }>> {
  const out: Array<{ row: BlindRow; report: BlindReport; findingId: number }> = [];
  for (const row of listBlind(db, run.id)) {
    const reports = await blindReports(row.payload_id, call);
    if (reports.length <= row.hits) continue;
    updateBlind(db, row.payload_id, { hits: reports.length });
    if (row.hits) continue;
    const r = reports[reports.length - 1];
    const places = (JSON.parse(row.places) as string[]).join("; ") || "a field not noted";
    const cell = row.cell_id ? getCell(db, row.cell_id) : undefined;
    const findingId = addFinding(db, {
      run_id: run.id,
      cell_id: row.cell_id,
      host: row.host,
      title: `Blind XSS from ${cell?.feature ?? row.host} ran in ${r.uri || r.origin || "an unknown page"}`,
      severity: "Unrated",
      summary: `The payload placed in ${places} ran at ${r.at} in ${r.uri || "(no address)"} (user agent ${r.user_agent.slice(0, 120)}, ip ${r.ip}). Check that the page belongs to the program and that the visit was not ours before reporting. AutoAR payload ${row.payload_id}, report ${r.id}.`,
      evidence_path: cell?.evidence_path ?? null,
      validator_state: "look",
      report_state: "none",
    });
    out.push({ row, report: r, findingId });
  }
  return out;
}

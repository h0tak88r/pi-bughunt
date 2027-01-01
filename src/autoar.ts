import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { isSynced, listCells, listFindings, markSynced, type RunRow } from "./ledger.ts";
import { stateDir } from "./scope.ts";
import { expandHome, settings, VERSION } from "./settings.ts";

/** The AutoAR server from the settings; without one, everything AutoAR does is skipped. */
export function autoarUrl(): string {
  return process.env.PI_BUGHUNT_AUTOAR_URL || settings().autoar?.url || "";
}

export function autoarAuth(): string | undefined {
  let token = String(process.env.PI_BUGHUNT_AUTOAR_TOKEN ?? "").trim();
  const file = settings().autoar?.token_file;
  if (!token && file) {
    try {
      token = fs.readFileSync(expandHome(file), "utf8").trim();
    } catch {
      return undefined;
    }
  }
  if (!token || !autoarUrl()) return undefined;
  return /^bearer\s/i.test(token) ? token : `Bearer ${token}`;
}

const platform = (): string => settings().autoar?.platform || "h1";

function jsonIn(text: string): unknown {
  for (const m of String(text).matchAll(/^[ \t]*[[{]/gm)) {
    try {
      return JSON.parse(text.slice(m.index as number));
    } catch {
      /* next */
    }
  }
  return null;
}

export class McpClient {
  url: string;
  auth: string;
  session: string | undefined;
  ready = false;
  n = 0;
  opening: Promise<void> | undefined;

  constructor(url: string, auth: string) {
    this.url = url;
    this.auth = auth;
  }

  async post(message: Record<string, unknown>, ms = 20_000): Promise<Record<string, unknown> | null> {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      authorization: this.auth,
      "mcp-protocol-version": "2025-06-18",
    };
    if (this.session) headers["mcp-session-id"] = this.session;
    const r = await fetch(this.url, { method: "POST", headers, body: JSON.stringify(message), signal: AbortSignal.timeout(ms) });
    this.session = r.headers.get("mcp-session-id") ?? this.session;
    const text = await r.text();
    if (!r.ok) {
      const e = new Error(`AutoAR answered ${r.status}`) as Error & { status?: number };
      e.status = r.status;
      throw e;
    }
    if (message.id === undefined) return null;
    let found: Record<string, unknown> | undefined;
    if ((r.headers.get("content-type") ?? "").includes("event-stream")) {
      for (const line of text.split(/\r?\n/)) {
        if (!line.startsWith("data:")) continue;
        try {
          const m = JSON.parse(line.slice(5)) as Record<string, unknown>;
          if (m.id === message.id) found = m;
        } catch {
          /* ignore */
        }
      }
    } else {
      found = JSON.parse(text) as Record<string, unknown>;
    }
    const err = found?.error as { message?: string } | undefined;
    if (err) throw new Error(String(err.message ?? "AutoAR error"));
    return (found?.result ?? null) as Record<string, unknown> | null;
  }

  async open(): Promise<void> {
    this.session = undefined;
    await this.post({
      jsonrpc: "2.0",
      id: ++this.n,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "pi-bughunt", version: VERSION } },
    });
    await this.post({ jsonrpc: "2.0", method: "notifications/initialized" });
    this.ready = true;
  }

  async call(name: string, args: Record<string, unknown>): Promise<{ text: string; json: unknown }> {
    if (!this.ready) await (this.opening ??= this.open().finally(() => (this.opening = undefined)));
    const go = () =>
      this.post({ jsonrpc: "2.0", id: ++this.n, method: "tools/call", params: { name, arguments: args } }) as Promise<Record<string, unknown>>;
    let r: Record<string, unknown>;
    try {
      r = await go();
    } catch (e) {
      const status = (e as { status?: number }).status;
      if (status !== 400 && status !== 404) throw e;
      await this.open();
      r = await go();
    }
    const content = Array.isArray(r?.content) ? (r.content as Array<{ type?: string; text?: string }>) : [];
    const text = content.filter((c) => c.type === "text").map((c) => String(c.text ?? "")).join("\n");
    if (r?.isError) throw new Error(text.slice(0, 300) || `${name} failed`);
    return { text, json: jsonIn(text) };
  }

  async close(): Promise<void> {
    try {
      await fetch(this.url, { method: "DELETE", headers: { authorization: this.auth, ...(this.session ? { "mcp-session-id": this.session } : {}) }, signal: AbortSignal.timeout(3000) });
    } catch {
      /* ignore */
    }
  }
}

/** Generic AutoAR MCP client (bearer token resolved/stored privately, never logged). */
export function autoarMcpClient(): McpClient {
  const auth = autoarAuth();
  if (!auth) throw new Error("AutoAR is not set up (settings autoar.url and autoar.token_file)");
  return new McpClient(autoarUrl(), auth);
}

/** Call any AutoAR MCP tool once (initialize -> tools/call -> close). */
export async function autoarToolCall(name: string, args: Record<string, unknown>, ms = 20_000): Promise<{ text: string; json: unknown }> {
  const client = autoarMcpClient();
  try {
    await client.open();
    return await client.call(name, args);
  } finally {
    await client.close();
  }
}

/** Every finding AutoAR has for a program (read only). Throws when AutoAR cannot be reached. */
export async function programFindings(program: string): Promise<Array<Record<string, unknown>>> {
  const auth = autoarAuth();
  if (!auth) throw new Error("AutoAR is not set up (settings autoar.url and autoar.token_file)");
  const client = new McpClient(autoarUrl(), auth);
  const out: Array<Record<string, unknown>> = [];
  try {
    for (let offset = 0; offset < 2000; offset += 100) {
      const { json } = await client.call("list_findings", { program, limit: 100, offset });
      const rows = Array.isArray(json) ? (json as Array<Record<string, unknown>>) : [];
      out.push(...rows);
      if (rows.length < 100) break;
    }
  } finally {
    await client.close();
  }
  return out;
}

export function outboxPath(): string {
  return path.join(stateDir(), "autoar-outbox.jsonl");
}

interface OutboxRecord {
  ts: string;
  kind: "finding" | "coverage";
  run_id: number;
  ref: string;
  payload: Record<string, unknown>;
}

function existingOutboxKeys(file: string): Set<string> {
  const keys = new Set<string>();
  try {
    if (!fs.existsSync(file)) return keys;
    for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const j = JSON.parse(line) as Partial<OutboxRecord>;
        if (j.kind && j.ref !== undefined) keys.add(`${j.kind}:${j.run_id}:${j.ref}`);
      } catch {
        /* ignore */
      }
    }
  } catch {
    /* ignore */
  }
  return keys;
}

export function appendOutbox(records: Array<Omit<OutboxRecord, "ts">>): { added: number; file: string } {
  const file = outboxPath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const seen = existingOutboxKeys(file);
  let added = 0;
  const lines: string[] = [];
  for (const rec of records) {
    const key = `${rec.kind}:${rec.run_id}:${rec.ref}`;
    if (seen.has(key)) continue;
    seen.add(key);
    lines.push(JSON.stringify({ ts: new Date().toISOString(), ...rec }));
    added++;
  }
  if (lines.length) fs.appendFileSync(file, lines.join("\n") + "\n", { mode: 0o600 });
  return { added, file };
}

function coverageResult(verdict: string | null): string {
  if (verdict === "confirmed") return "finding";
  if (verdict === "not_confirmed") return "clean";
  if (verdict === "blocked") return "blocked";
  return "partial";
}

export interface SyncResult {
  mode: "mcp" | "outbox";
  findings: number;
  coverage: number;
  outbox: string;
  error?: string;
}

/**
 * Push ledger findings and tested-cell coverage to AutoAR over its MCP HTTP API.
 * The server and token come from the settings. If they are missing or a call fails,
 * records go to ~/.local/state/pi-bughunt/autoar-outbox.jsonl and the sync is a no-op.
 */
export async function syncRun(db: DatabaseSync, run: RunRow, opts: { forceOutbox?: boolean; log?: (line: string) => void } = {}): Promise<SyncResult> {
  const log = opts.log ?? (() => {});
  const auth = autoarAuth();
  const findings = listFindings(db, run.id).filter((f) => !isSynced(db, "finding", String(f.id)) && f.report_state !== "duplicate" && (f.validator_state === "passed" || f.validator_state === "downgraded"));
  const cells = listCells(db, run.id).filter(
    (c) => !isSynced(db, "cell", String(c.id)) && c.cls !== "signup" && (c.state === "done" || c.state === "failed") && Boolean(c.verdict),
  );

  const findingPayload = (f: (typeof findings)[number]): Record<string, unknown> => {
    const evidence = [f.summary ?? "", f.evidence_path ? `evidence: ${f.evidence_path}` : ""].filter(Boolean).join("\n\n").slice(0, 20_000);
    return {
      title: f.title ?? `finding ${f.id}`,
      severity: String(f.severity ?? "high").toLowerCase(),
      host: f.host ?? "",
      program: run.program,
      platform: platform(),
      evidence,
      notes: `pi-bughunt run #${run.id} cell #${f.cell_id ?? "-"}; validator=${f.validator_state ?? "?"}; report=${f.report_state ?? "none"}`,
    };
  };
  const coverageRows = cells.map((c) => ({
    host: c.host,
    area: `${c.feature} / ${c.cls}`,
    class: c.cls,
    result: coverageResult(c.verdict),
    detail: `pi-bughunt run #${run.id} cell #${c.id}: verdict=${c.verdict ?? "-"}${c.hint ? `; ${String(c.hint).replace(/\s+/g, " ").slice(0, 400)}` : ""}`,
  }));

  const fallback = (error?: string): SyncResult => {
    const records: Array<Omit<OutboxRecord, "ts">> = [
      ...findings.map((f) => ({ kind: "finding" as const, run_id: run.id, ref: String(f.id), payload: findingPayload(f) })),
      ...cells.map((c, i) => ({ kind: "coverage" as const, run_id: run.id, ref: String(c.id), payload: { cell_id: c.id, ...coverageRows[i] } })),
    ];
    const { added, file } = appendOutbox(records);
    log(`autoar: outbox mode (${added} records queued${error ? `; ${error}` : ""})`);
    return { mode: "outbox", findings: findings.length, coverage: cells.length, outbox: file, ...(error ? { error } : {}) };
  };

  if (!auth || opts.forceOutbox) return fallback(opts.forceOutbox ? "outbox forced" : "AutoAR is not set up (settings autoar.url and autoar.token_file)");

  const client = new McpClient(autoarUrl(), auth);
  let syncedFindings = 0;
  let syncedCoverage = 0;
  try {
    await client.open();
    for (const f of findings) {
      await client.call("create_finding", findingPayload(f));
      markSynced(db, "finding", String(f.id));
      syncedFindings++;
    }
    if (cells.length) {
      const rows = cells.map((c, i) => coverageRows[i]);
      await client.call("tasks", {
        action: "record",
        id: `${platform()}|${run.program}`,
        defaults: { agent: "pi-bughunt", session: `run-${run.id}`, platform: platform(), program: run.program },
        rows,
      });
      for (const c of cells) {
        markSynced(db, "cell", String(c.id));
        syncedCoverage++;
      }
    }
    log(`autoar: synced ${syncedFindings} findings, ${syncedCoverage} coverage rows`);
    return { mode: "mcp", findings: syncedFindings, coverage: syncedCoverage, outbox: outboxPath() };
  } catch (e) {
    const message = (e instanceof Error ? e.message : String(e)).replace(/Bearer\s+\S+/gi, "Bearer <redacted>").slice(0, 200);
    // Remaining unsynced records (including the ones not yet pushed) go to the outbox.
    const remainingFindings = findings.filter((f) => !isSynced(db, "finding", String(f.id)));
    const remainingCells = cells.filter((c) => !isSynced(db, "cell", String(c.id)));
    const recs: Array<Omit<OutboxRecord, "ts">> = [
      ...remainingFindings.map((f) => ({ kind: "finding" as const, run_id: run.id, ref: String(f.id), payload: findingPayload(f) })),
      ...remainingCells.map((c) => ({
        kind: "coverage" as const,
        run_id: run.id,
        ref: String(c.id),
        payload: { cell_id: c.id, host: c.host, area: `${c.feature} / ${c.cls}`, class: c.cls, result: coverageResult(c.verdict), detail: `pi-bughunt run #${run.id} cell #${c.id}: verdict=${c.verdict ?? "-"}` },
      })),
    ];
    const { added, file } = appendOutbox(recs);
    log(`autoar: API failed (${message}); ${added} records queued to outbox`);
    return { mode: "outbox", findings: syncedFindings, coverage: syncedCoverage, outbox: file, error: message };
  } finally {
    await client.close();
  }
}

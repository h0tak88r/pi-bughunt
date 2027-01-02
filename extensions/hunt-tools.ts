import fs from "node:fs/promises";
import path from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { loadAccounts, ownValues } from "../src/accounts.ts";
import { openDb, updateCellResult } from "../src/ledger.ts";
import { maskBody } from "../src/mask.ts";
import { checkProof, type ProofKind } from "../src/proof.ts";
import { sendRequest } from "../src/request.ts";
import { checkHost, checkUrl, evidenceDirFor, loadScope, requestsUsed, withCwdCellContext } from "../src/scope.ts";

function safeFileName(raw: string): string {
  const cleaned = String(raw ?? "")
    .replace(/\\/g, "/")
    .split("/")
    .filter((seg) => seg && seg !== "." && seg !== "..")
    .map((seg) => seg.replace(/[^A-Za-z0-9._-]+/g, "_"))
    .join("/");
  return cleaned || `evidence-${Date.now()}.txt`;
}

function normalizeVerdict(v: string): "confirmed" | "not_confirmed" | "blocked" | "partial" | null {
  const s = String(v ?? "").trim().toUpperCase().replace(/[\s-]+/g, "_");
  if (s === "CONFIRMED") return "confirmed";
  if (s === "NOT_CONFIRMED") return "not_confirmed";
  if (s === "BLOCKED") return "blocked";
  if (s === "PARTIAL") return "partial";
  return null;
}

/**
 * hunt-tools: the only tools a pi-bughunt worker needs.
 *   http          scope-checked, paced, capped, research-header request; every exchange saved as evidence
 *   save_evidence write a text/JSON evidence file inside the run's evidence dir
 *   record_cell   record the verdict for this worker's ledger cell
 *   scope_check   local only, no network: is this host in scope for this run
 */
export default function huntTools(pi: ExtensionAPI) {
  pi.registerTool({
    name: "http",
    label: "HTTP request",
    description:
      "Send ONE HTTP request to an in-scope host. Adds the run's research header, keeps >=2 s between requests to a host, enforces the request cap and the production rules, never follows redirects, and saves the whole exchange (no redaction: cookies, tokens and other people's records stay verbatim for the PoC). With `account` it keeps that account's cookies between calls. Returns status, key headers, saved path and a body preview.",
    promptSnippet: "Send one in-scope HTTP request (GET/POST/...) with pacing, cap and evidence capture",
    promptGuidelines: [
      "Use http for every request; never use bash/curl for network requests.",
      "Spacing and the request cap are enforced automatically; the result shows how many requests are left.",
      "Sign in with account: \"A\" and the placeholders {{A.login}} and {{A.password}} in the body. Cookies are kept for that account. Without account, a request carries no cookies.",
      "A check may use up to 3 real ids that are not ours. A refusal is final: do not look for a way around it.",
      "Redirects are not followed: if Location points to another host, stop and note it.",
    ],
    parameters: Type.Object({
      url: Type.String({ description: "Full http(s) URL" }),
      method: Type.Optional(
        Type.Union([
          Type.Literal("GET"),
          Type.Literal("POST"),
          Type.Literal("PUT"),
          Type.Literal("PATCH"),
          Type.Literal("DELETE"),
          Type.Literal("HEAD"),
          Type.Literal("OPTIONS"),
        ]),
      ),
      headers: Type.Optional(Type.Record(Type.String(), Type.String())),
      body: Type.Optional(Type.String()),
      account: Type.Optional(Type.String({ description: "Name of our test account to send this as (its cookies are added and kept). Leave out for a request without a session; \"guest\" keeps cookies without signing in." })),
      timeout_ms: Type.Optional(Type.Number()),
      note: Type.Optional(Type.String()),
    }),
    async execute(_toolCallId, params, signal, _onUpdate, ctx) {
      return withCwdCellContext(ctx?.cwd, async () => {
        const r = await sendRequest(params, ctx?.cwd, signal);
        return {
          isError: !r.ok,
          content: [{ type: "text" as const, text: r.text }],
          details: { ok: r.ok, blocked: r.blocked, reason: r.blocked ? r.error : undefined, status: r.status, url: params.url, evidence: r.evidence, used: r.used, cap: r.cap, error: r.error },
        };
      });
    },
  });

  pi.registerTool({
    name: "save_evidence",
    label: "Save evidence",
    description: "Save text or JSON evidence under this run's evidence directory (inside the cell folder). Never write passwords, tokens or cookies into evidence.",
    promptSnippet: "Save a text/JSON evidence file under the cell evidence directory",
    parameters: Type.Object({
      filename: Type.String({ description: "File name, e.g. poc-request.txt or response.json" }),
      content: Type.String({ description: "Exact content to save" }),
    }),
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      return withCwdCellContext(ctx?.cwd, async () => {
      const scope = loadScope();
      const dir = evidenceDirFor(scope);
      const rel = safeFileName(params.filename);
      if (/(?:^|\/)(?:http|browser|script)-\d+/i.test(rel)) return { isError: true, content: [{ type: "text" as const, text: "BLOCKED: names like http-01-… are kept for exchanges the tools save themselves; choose another name" }], details: {} };
      const requested = path.resolve(dir, rel);
      const relCheck = path.relative(dir, requested);
      if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
        return { isError: true, content: [{ type: "text", text: "BLOCKED: evidence path escapes the evidence directory" }], details: {} };
      }
      await fs.mkdir(path.dirname(requested), { recursive: true });
      const accounts = loadAccounts(scope?.accounts_file);
      const content = maskBody(params.content, { own: ownValues(accounts), secrets: accounts.map((a) => a.password), level: "evidence" });
      await fs.writeFile(requested, content, { mode: 0o600 });
      return {
        content: [{ type: "text", text: `Saved evidence: ${requested} (${content.length} chars, saved verbatim)` }],
        details: { path: requested, bytes: content.length },
      };
      });
    },
  });

  pi.registerTool({
    name: "record_cell",
    label: "Record cell verdict",
    description: "Record the final verdict for this worker's ledger cell: CONFIRMED, NOT CONFIRMED, PARTIAL or BLOCKED, with the evidence path.",
    promptSnippet: "Record this test's verdict (CONFIRMED / NOT CONFIRMED / PARTIAL / BLOCKED) in the ledger",
    parameters: Type.Object({
      host: Type.String(),
      feature: Type.String(),
      class: Type.String(),
      verdict: Type.Union([
        Type.Literal("CONFIRMED"),
        Type.Literal("NOT CONFIRMED"),
        Type.Literal("NOT_CONFIRMED"),
        Type.Literal("PARTIAL"),
        Type.Literal("BLOCKED"),
      ]),
      evidence_path: Type.Optional(Type.String()),
      summary: Type.Optional(Type.String({ description: "One or two sentences: what was proven or why it is blocked" })),
    }),
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      return withCwdCellContext(ctx?.cwd, async () => {
      const verdict = normalizeVerdict(String(params.verdict));
      if (!verdict) {
        return { isError: true, content: [{ type: "text", text: `invalid verdict: ${params.verdict}` }], details: {} };
      }
      const scope = loadScope();
      const cellId = Number(scope?.cell_id ?? process.env.PI_BUGHUNT_CELL ?? 0);
      if (!cellId) {
        return { isError: true, content: [{ type: "text", text: "no PI_BUGHUNT_CELL / scope.cell_id set; cannot record cell" }], details: {} };
      }
      const dbFile = scope?.db_path || process.env.PI_BUGHUNT_DB;
      if (!dbFile) {
        return { isError: true, content: [{ type: "text", text: "no PI_BUGHUNT_DB / scope.db_path set; cannot record cell" }], details: {} };
      }
      const db = openDb(dbFile);
      try {
        updateCellResult(db, cellId, { verdict, evidence_path: params.evidence_path ?? null });
        return {
          content: [{ type: "text", text: `Recorded cell ${cellId}: ${verdict.toUpperCase()}${params.evidence_path ? ` evidence=${params.evidence_path}` : ""}` }],
          details: { cell_id: cellId, verdict, evidence_path: params.evidence_path ?? null },
        };
      } catch (e) {
        return { isError: true, content: [{ type: "text", text: `record_cell failed: ${e instanceof Error ? e.message : String(e)}` }], details: {} };
      } finally {
        try {
          db.close();
        } catch {
          /* ignore */
        }
      }
      });
    },
  });

  pi.registerTool({
    name: "check_proof",
    label: "Check proof",
    description:
      "Local only: check whether your saved requests prove the bug. The same check runs again after your answer, and a bug that fails it is recorded as unproven. kind victim_data: another of our accounts' values in the answer. fields: two or more named sensitive fields the control does not return. content: text from the server itself (SQLi, SSRF, file read). state_change: an object changed by an account that does not own it. true_false: blind SQL injection; attack holds a true comparison (7=7) and control a false one (7=8), otherwise alike, both saved with http or a script, repeated once with other numbers (31=31, 31=32); marker is text that only the true answers have. browser: XSS; attack and control are two xss_check files (browser-NN-….json), marker is the text in the payload. desync: request smuggling; attack is the file of a rawhttp confirm run (http-NN-RAW-….json), which holds its own controls, so name the same file as control; marker is the hidden page.",
    promptSnippet: "Check locally whether the saved requests prove the bug",
    parameters: Type.Object({
      kind: Type.Union([Type.Literal("victim_data"), Type.Literal("fields"), Type.Literal("content"), Type.Literal("state_change"), Type.Literal("true_false"), Type.Literal("browser"), Type.Literal("desync")]),
      attack: Type.String({ description: "Evidence file of the request that shows the bug, e.g. http-04-GET-….json" }),
      control: Type.String({ description: "Evidence file of the control request (for state_change: the read before the change)" }),
      action: Type.Optional(Type.String({ description: "state_change only: evidence file of the changing request" })),
      marker: Type.String({ description: "Exact text in the response, or field names separated by commas" }),
    }),
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      return withCwdCellContext(ctx?.cwd, async () => {
        const scope = loadScope();
        const r = checkProof(evidenceDirFor(scope), String(scope?.cls ?? ""), { ...params, kind: params.kind as ProofKind }, loadAccounts(scope?.accounts_file));
        return { content: [{ type: "text", text: `${r.ok ? "PROVEN" : "NOT PROVEN"}: ${r.reason}` }], details: r };
      });
    },
  });

  pi.registerTool({
    name: "scope_check",
    label: "Scope check",
    description: "Local only (no network): check whether a host or URL is in scope for this run. Default deny when PI_BUGHUNT_SCOPE is unset.",
    promptSnippet: "Check locally whether a host or URL is in scope for this run",
    parameters: Type.Object({
      host: Type.String({ description: "Hostname or URL" }),
    }),
    async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
      return withCwdCellContext(ctx?.cwd, async () => {
      const scope = loadScope();
      const raw = String(params.host ?? "");
      const d = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? checkUrl(raw, scope) : checkHost(raw, scope);
      const text = d.allowed ? `IN SCOPE: ${d.host} (${d.reason})` : `OUT OF SCOPE: ${d.host || raw} (${d.reason})`;
      return { content: [{ type: "text", text }], details: { ...d, requests_used: requestsUsed() } };
      });
    },
  });
}

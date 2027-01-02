import fs from "node:fs";
import path from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { evidenceDirFor, checkHost, checkUrl, isWorkerMode, loadScope, normalizeHost, withCwdCellContext } from "../src/scope.ts";

const WORKER_ALLOWED = new Set(["http", "scope_check", "save_evidence", "record_cell", "check_proof", "read", "browser", "captcha", "mcp", "files", "app", "device", "traffic", "team", "skill", "codec", "inbox", "script", "blind_xss", "race", "callback", "rawhttp", "save_account"]);
/** Local tools, and `browser` and `script`, whose requests are checked one by one (src/browser.ts, src/request.ts). */
const CHECKS_ITSELF = new Set(["scope_check", "save_evidence", "record_cell", "check_proof", "browser", "captcha", "mcp", "files", "app", "device", "traffic", "team", "skill", "codec", "inbox", "script", "blind_xss", "race", "callback", "rawhttp", "save_account"]);
const NETWORK_COMMAND = /(^|[;&|()\s])(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|telnet|ftp|lynx|links|http|httpie|openssl\s+s_client)(\s|$)/i;
const HTTP_URL = /https?:\/\/[^\s"'<>]+/gi;

function urlsIn(text: string): string[] {
  return text.match(HTTP_URL) ?? [];
}

function isInside(parent: string, child: string): boolean {
  const rel = path.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * scope-guard: the non-negotiable part.
 * - Default deny when PI_BUGHUNT_SCOPE is unset/unreadable.
 * - Denies any network tool call whose host is not in scope (in_scope minus out_of_scope).
 * - In worker mode (PI_BUGHUNT_WORKER=1) only the hunt tools + read (inside cwd) are usable.
 * - The research header, the spacing per host, the request cap and the production rules (src/safety.ts)
 *   are enforced by the `http` tool in hunt-tools.ts.
 */
export default function scopeGuard(pi: ExtensionAPI) {
  pi.on("tool_call", async (event, ctx) => withCwdCellContext(ctx.cwd, () => scopeGuardToolCall(event, ctx)));

  // Expose the normalized host helper on the shared event bus for other extensions (debug/status).
  pi.events.on("pi-bughunt:scope-check", (host: unknown) => {
    const d = checkHost(normalizeHost(String(host ?? "")));
    pi.events.emit("pi-bughunt:scope-result", d);
  });
}

async function scopeGuardToolCall(event: { toolName: string; input?: Record<string, unknown> }, ctx: { cwd: string }) {
    const tool = event.toolName;
    const input = (event.input ?? {}) as Record<string, unknown>;
    const worker = isWorkerMode();

    if (worker && !WORKER_ALLOWED.has(tool)) {
      return {
        block: true,
        reason: `scope-guard: tool "${tool}" is not allowed for a pi-bughunt worker (allowed: ${[...WORKER_ALLOWED].join(", ")})`,
      };
    }

    if (tool === "read") {
      const p = typeof input.path === "string" ? input.path : "";
      const resolved = path.resolve(ctx.cwd, p);
      // A worker builds on what the other checks of its run saved. A validator sees only its own work: it starts from zero.
      const own = evidenceDirFor();
      const shelf = path.basename(own).startsWith("cell-") ? path.dirname(own) : own;
      if (worker && !isInside(ctx.cwd, resolved) && !isInside(shelf, resolved)) {
        return { block: true, reason: `scope-guard: read outside the task workspace (${ctx.cwd}) and the evidence of this run is denied` };
      }
      if (worker && fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
        const names = fs.readdirSync(resolved).sort();
        return { block: true, reason: `${resolved} is a folder with ${names.length} entries: ${names.slice(0, 80).join(", ")}${names.length > 80 ? ", …" : ""}. Read one of them by its full path` };
      }
      return;
    }

    if (tool === "bash" || tool === "powershell") {
      const cmd = String(input.command ?? "");
      const urls = urlsIn(cmd);
      if (urls.length) {
        for (const url of urls) {
          const d = checkUrl(url);
          if (!d.allowed) return { block: true, reason: `scope-guard: ${d.reason}` };
        }
      }
      if (NETWORK_COMMAND.test(cmd)) {
        const scope = loadScope();
        if (!scope) {
          return { block: true, reason: "scope-guard: network command denied (no PI_BUGHUNT_SCOPE configured - default deny)" };
        }
        if (!urls.length) {
          return { block: true, reason: "scope-guard: network command without an in-scope URL is denied; use the http tool" };
        }
      }
      return;
    }

    if (tool === "http") {
      const url = String(input.url ?? "");
      const d = checkUrl(url);
      if (!d.allowed) return { block: true, reason: `scope-guard: ${d.reason}` };
      return;
    }

    if (CHECKS_ITSELF.has(tool)) return;

    // Any other tool that names a host/url is treated as a network call and must be in scope.
    const raw = typeof input.url === "string" ? input.url : typeof input.host === "string" ? input.host : undefined;
    if (raw !== undefined) {
      const d = input.url ? checkUrl(raw) : checkHost(raw);
      if (!d.allowed) return { block: true, reason: `scope-guard: ${d.reason}` };
      return;
    }

    if (worker) {
      return { block: true, reason: `scope-guard: tool "${tool}" is not a worker hunt tool` };
    }
}

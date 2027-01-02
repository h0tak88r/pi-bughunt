import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { type Account, cookieHeader, fillPlaceholders, loadAccounts, ownValues, seedJar, sessionFor, storeCookies } from "./accounts.ts";
import { maskBody, maskString } from "./mask.ts";
import { checkSafety, learnOwnIds, type SafetyRequest } from "./safety.ts";
import { checkHost, checkUrl, currentCheckId, evidenceDirFor, loadScope, noteHostResult, reserveRequest } from "./scope.ts";
import { pageCannotSend, requestInOperatorChrome } from "./operator-browser.ts";
import { chromeAccount, researchHeader, throughOperator, userAgent } from "./settings.ts";

const MAX_BODY = 200_000;
const MAX_SCRIPT = 8_000_000;
const DEFAULT_TIMEOUT_MS = 20_000;

function stamp(): string {
  return new Date().toISOString().replace(/[:.]/g, "-");
}

async function readLimited(res: Response, limit: number): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!res.body) return { text: "", bytes: 0, truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > limit) {
        const room = limit - (total - value.byteLength);
        if (room > 0) chunks.push(value.subarray(0, room));
        truncated = true;
        try {
          await reader.cancel();
        } catch {
          /* ignore */
        }
        break;
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
  }
  const buf = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  return { text: buf.toString("utf8"), bytes: total, truncated };
}

export interface RequestParams {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  account?: string;
  timeout_ms?: number;
  note?: string;
}

export interface Exchange {
  ok: boolean;
  /** Refused before sending. */
  blocked?: boolean;
  error?: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  /** What the model sees. */
  text: string;
  evidence?: string;
  used?: number;
  cap?: number;
}

/** A request that passed every rule and is ready to send. */
export interface Prepared {
  scope: ReturnType<typeof loadScope>;
  url: string;
  method: string;
  host: string;
  accounts: Account[];
  accountName: string;
  account: Account | undefined;
  headers: Record<string, string>;
  sendBody: string | undefined;
  checkId: string;
  ask: SafetyRequest;
  safety: ReturnType<typeof checkSafety>;
  jarKey: string;
  /** Said to the worker when its account was left out. */
  without?: string;
}

/** Scope, accounts, object ids and changes of one request. It sends nothing. */
export function prepareRequest(params: RequestParams): Prepared | { refused: string } {
  const scope = loadScope();
  let url = String(params.url ?? "");
  const method = String(params.method ?? "GET").toUpperCase();
  const refuse = (refused: string): { refused: string } => ({ refused });
  const inScope = checkUrl(url, scope);
  if (!inScope.allowed) return refuse(inScope.reason);
  const host = new URL(url).hostname.toLowerCase();
  const accounts = loadAccounts(scope?.accounts_file);
  let accountName = String(params.account ?? "").trim();
  let account = accounts.find((a) => a.name === accountName);
  // "T1@api.example.com" is how the board writes it.
  if (!account && accountName.includes("@")) account = accounts.find((a) => a.name === accountName.split("@")[0]);
  if (account) accountName = account.name;
  let without = "";
  if (accountName && accountName !== "guest" && !account) return refuse(`unknown account "${accountName}"; ours on this host: ${accounts.filter((a) => a.hosts.includes(host)).map((a) => a.name).join(", ") || "none"}`);
  if (account && !account.hosts.includes(host)) {
    // Loading a page or a script of a neighbour needs no session; sending one there would be wrong.
    if (method !== "GET" && method !== "HEAD") return refuse(`account ${account.name} belongs to ${account.hosts.join(", ")}, not ${host}`);
    without = `Sent without ${account.name}: it belongs to ${account.hosts.join(", ")}`;
    accountName = "";
    account = undefined;
  }
  const inUrl = fillPlaceholders(url, accounts, host, "form");
  if (inUrl.error) return refuse(inUrl.error);
  url = inUrl.text;

  const research = researchHeader();
  const headers: Record<string, string> = {};
  let hostHeader: string | undefined;
  for (const [k, v] of Object.entries(params.headers ?? {})) {
    if (k.toLowerCase() === research.name.toLowerCase()) continue;
    if (k.toLowerCase() === "host") hostHeader = String(v);
    const filled = fillPlaceholders(String(v), accounts, host, "plain");
    if (filled.error) return refuse(filled.error);
    headers[k] = filled.text;
  }
  // The pasted session of this account; a header the worker sets itself wins, so it can test without one.
  const given = new Set(Object.keys(headers).map((k) => k.toLowerCase()));
  for (const [k, v] of Object.entries(sessionFor(account, host)?.headers ?? {})) if (!given.has(k.toLowerCase())) headers[k] = v;
  if (hostHeader !== undefined && !checkHost(hostHeader, scope).allowed) return refuse(`Host header ${hostHeader} is not in scope`);
  headers[research.name] = research.value;
  headers["User-Agent"] = userAgent();
  headers["Accept"] = headers["Accept"] ?? "*/*";

  const rawBody = method === "GET" || method === "HEAD" ? undefined : params.body;
  const type = Object.entries(headers).find(([k]) => k.toLowerCase() === "content-type")?.[1] ?? "";
  let sendBody = rawBody;
  if (rawBody !== undefined) {
    const how = /json/i.test(type) || /^\s*[[{]/.test(rawBody) ? "json" : /multipart|xml/i.test(type) ? "plain" : "form";
    const filled = fillPlaceholders(rawBody, accounts, host, how);
    if (filled.error) return refuse(filled.error);
    sendBody = filled.text;
    if (how === "form" && !type) headers["Content-Type"] = "application/x-www-form-urlencoded";
    if (how === "json" && !type) headers["Content-Type"] = "application/json";
  }
  const checkId = currentCheckId(scope);
  const ask = { method, url, headers: params.headers ?? {}, body: sendBody ?? null, account: account?.name };
  const safety = checkSafety(ask, scope, accounts, checkId);
  if (!safety.ok) return refuse(safety.reason ?? "not allowed");

  const jarKey = account ? `${scope?.run_id ?? 0}:${account.name}` : `${scope?.run_id ?? 0}:${checkId}:guest`;
  if (accountName) {
    seedJar(jarKey, account);
    const jar = cookieHeader(jarKey, url);
    const mine = Object.keys(headers).find((k) => k.toLowerCase() === "cookie");
    if (jar) headers[mine ?? "Cookie"] = mine ? `${jar}; ${headers[mine]}` : jar;
  }

  return { scope, url, method, host, accounts, accountName, account, headers, sendBody, checkId, ask, safety, jarKey, without };
}

/**
 * The one way a request leaves this machine, for the http tool and for scripts alike: scope, object
 * ids, changes, pacing and the cap are checked here, and the whole exchange is saved.
 */
export async function sendRequest(params: RequestParams, cwd: string | undefined, signal?: AbortSignal): Promise<Exchange> {
  const refuse = (reason: string): Exchange => ({ ok: false, blocked: true, error: reason, status: 0, headers: {}, body: "", text: `BLOCKED by scope-guard: ${reason}` });
  const ready = prepareRequest(params);
  if ("refused" in ready) return refuse(ready.refused);
  const { scope, url, method, host, accounts, accountName, account, headers, sendBody, checkId, ask, safety, jarKey, without } = ready;

  // A host that only the operator's own Chrome reaches: the same checks, pace and evidence, another way out.
  const chromeOf = account?.session?.chrome;
  const inChrome = throughOperator(new URL(url).hostname) || Boolean(chromeOf);
  const cannot = inChrome ? (accountName && !chromeOf && accountName !== chromeAccount() ? `this host is reached through the operator's own Chrome, and no Chrome is signed in as ${accountName}; signed in there: ${accounts.filter((a) => a.session?.chrome).map((a) => a.name).join(", ") || chromeAccount() || "nobody"}` : pageCannotSend(params.headers, url)) : undefined;
  if (cannot) return refuse(cannot);

  const reservation = await reserveRequest(url, scope, { hold: true });
  if (!reservation.ok) return refuse(reservation.reason ?? "not allowed");
  try {

  const timeoutMs = Math.min(60_000, Math.max(1_000, Number(params.timeout_ms ?? DEFAULT_TIMEOUT_MS)));
  let maxBody = MAX_BODY;
  const evidenceDir = evidenceDirFor(scope);
  await fs.mkdir(evidenceDir, { recursive: true });
  const file = path.join(evidenceDir, `http-${String(reservation.seq ?? reservation.used).padStart(2, "0")}-${method}-${stamp()}.json`);

  let status = 0;
  let statusText = "";
  let respHeaders: Record<string, string> = {};
  let bodyText = "";
  let truncated = false;
  let error: string | undefined;
  let bytes = 0;
  let cookiesKept: string[] = [];
  const signals: AbortSignal[] = [];
  if (signal) signals.push(signal);
  signals.push(AbortSignal.timeout(timeoutMs));
  const combined = signals.length > 1 && typeof AbortSignal.any === "function" ? AbortSignal.any(signals) : signals[signals.length - 1];

  try {
    if (inChrome) {
      const r = await requestInOperatorChrome({ url, method, headers, body: sendBody, timeoutMs, dir: evidenceDir, guest: !accountName && (Boolean(chromeAccount()) || accounts.some((a) => a.session?.chrome)), context: chromeOf });
      status = r.status;
      statusText = r.redirected ? "a redirect; a page is not told its status or where it leads" : r.statusText;
      respHeaders = r.headers;
      if (/javascript|ecmascript/i.test(r.headers["content-type"] ?? "") || /\.m?js$/i.test(new URL(url).pathname)) maxBody = MAX_SCRIPT;
      // A shop page carries its settings and the addresses of its apps far down.
      else if (/html/i.test(r.headers["content-type"] ?? "")) maxBody = 3_000_000;
      bytes = Buffer.byteLength(r.body);
      truncated = r.body.length > maxBody;
      bodyText = r.body.slice(0, maxBody);
    } else {
    const res = await fetch(url, {
      method,
      headers,
      body: sendBody,
      redirect: "manual",
      signal: combined,
    });
    status = res.status;
    statusText = res.statusText;
    const hdrs: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      hdrs[k] = v;
    });
    respHeaders = hdrs;
    // An application is often one script of some megabytes; cut off, its routes and forms are missing.
    if (/javascript|ecmascript/i.test(hdrs["content-type"] ?? "") || /\.m?js$/i.test(new URL(url).pathname)) maxBody = MAX_SCRIPT;
    const read = await readLimited(res, maxBody);
    bodyText = read.text;
    bytes = read.bytes;
    if (accountName) cookiesKept = storeCookies(jarKey, url, res.headers.getSetCookie());
    truncated = read.truncated;
    }
  } catch (e) {
    error = e instanceof Error ? (e.name === "TimeoutError" ? `timeout after ${timeoutMs} ms` : e.message) : String(e);
  }

  const location = respHeaders["location"];
  let redirectNote = "";
  if (location) {
    const d = checkUrl(new URL(location, url).toString(), scope);
    redirectNote = d.allowed
      ? `\nLocation (in scope, not followed): ${location}`
      : `\nLocation (OUT OF SCOPE, not followed): ${location}`;
  }
  const paused = noteHostResult(host, !error && status !== 429 && status !== 503);
  const maskBase = { own: ownValues(accounts), secrets: accounts.map((a) => a.password) };
  const forDisk = (t: string) => maskBody(t, { ...maskBase, level: "evidence" });
  const learned = error ? { learned: [] as string[] } : learnOwnIds(host, ask, safety.foreign, bodyText, location);
  const record = {
    at: new Date().toISOString(),
    check: checkId,
    request: { method, url: maskString(url, { ...maskBase, level: "evidence" }), account: account?.name ?? null, ...(inChrome ? { through: "the operator's own Chrome" } : {}), headers: { ...headers, ...(inChrome ? { "User-Agent": "(that of the operator's Chrome)" } : {}) }, body: sendBody === undefined ? null : forDisk(sendBody) },
    reservation: { used: reservation.used, cap: reservation.cap, waited_ms: reservation.waited_ms },
    note: params.note ?? null,
    response: error
      ? null
      : {
          status,
          statusText,
          headers: { ...respHeaders },
          bytes,
          truncated: truncated || bodyText.length > MAX_BODY,
          // Fingerprint of the real bytes.
          sha256: createHash("sha256").update(bodyText).digest("hex"),
          body: forDisk(bodyText.slice(0, MAX_BODY)),
        },
    error: error ?? null,
  };
  await fs.writeFile(file, JSON.stringify(record, null, 2) + "\n", { mode: 0o600 });

  const seenBody = maskBody(bodyText, { ...maskBase, level: "worker" });
  let preview = seenBody;
  if (seenBody.length > 200) {
    const full = path.join(cwd ?? evidenceDir, "bodies", path.basename(file).replace(/\.json$/, ".txt"));
    await fs.mkdir(path.dirname(full), { recursive: true });
    await fs.writeFile(full, seenBody, { mode: 0o600 });
    if (seenBody.length > 8_000) preview = `${seenBody.slice(0, 8_000)}\n... [${seenBody.length} characters in all; open the rest with read: ${full}, or search it with files]`;
  }
  const extra = [
    accountName ? `Sent as: ${accountName}${cookiesKept.length ? `; cookies kept: ${cookiesKept.join(", ")}` : ""}` : without || "Sent without a session",
    learned.learned.length ? `Ids now known as ours: ${learned.learned.join(", ")}` : "",
    "tooMany" in learned && learned.tooMany ? `This answer names ${learned.tooMany} ids, too many to assume they are ours; none was allowed` : "",
    paused ? `${host} failed twice in a row and is now left alone for 30 minutes: record BLOCKED` : "",
  ]
    .filter(Boolean)
    .join("\n");
  const keyHeaders = ["content-type", "server", "x-powered-by", "location", "www-authenticate", "x-amzn-errortype", "x-cache", "cf-cache-status", "access-control-allow-origin", "access-control-allow-credentials", "vary"]
    .filter((h) => respHeaders[h] !== undefined)
    .map((h) => `${h}: ${respHeaders[h]}`)
    .join("\n");
  const text = error
    ? `REQUEST FAILED: ${error}\n${method} ${url}\nRequests used: ${reservation.used}/${reservation.cap}\n${extra}\nEvidence: ${file}`
    : `HTTP ${status} ${statusText}\n${method} ${url}\nRequests used: ${reservation.used}/${reservation.cap}${redirectNote}\n${extra}\n${keyHeaders}\nEvidence: ${file}\n${truncated ? "[body truncated at " + maxBody + " bytes]" : ""}\n${preview}`;
  return { ok: !error, error, status, headers: respHeaders, body: bodyText, text, evidence: file, used: reservation.used, cap: reservation.cap };
  } finally {
    reservation.release?.();
  }
}

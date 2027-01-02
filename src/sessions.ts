import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import type { AccountSession } from "./accounts.ts";
import { loadAccounts } from "./accounts.ts";
import { setRunScope, type RunRow } from "./ledger.ts";
import { checkHost, type ScopeConfig } from "./scope.ts";
import { expandHome, researchHeader } from "./settings.ts";
import { runDirFor } from "./worker.ts";

/**
 * A session of our own account that the operator signed in by hand: on a phone, behind an OTP or a
 * captcha, or in an app the workers cannot open. It is pasted in, kept in the run's private accounts
 * file, and sent only to the hosts the operator names.
 */

export interface Captured {
  /** Hosts the pasted requests went to. */
  hosts: string[];
  headers: Record<string, string>;
  cookies: string;
  tokens: Record<string, string>;
}

/** Headers every client sends; what is left carries the session or the device. */
const COMMON = /^(?:host|content-length|content-type|content-encoding|accept(?:-.*)?|user-agent|connection|origin|referer|cache-control|pragma|priority|dnt|te|trailer|upgrade.*|if-.*|range|sec-.*|cookie|:.*|proxy-.*|x-forwarded-.*|forwarded|via|date|expect|transfer-encoding|traceparent|tracestate|baggage|sentry-trace|newrelic|x-newrelic-.*)$/i;
const JWT = /\beyJ[\w-]+\.[\w-]+\.[\w-]*/;

function keep(into: Captured, name: string, value: string): void {
  const k = name.trim();
  const v = value.trim();
  if (!k || !v || /[\r\n]/.test(v)) return;
  if (/^cookie$/i.test(k)) into.cookies = [into.cookies, v.replace(/;\s*$/, "")].filter(Boolean).join("; ");
  else if (!COMMON.test(k) && k.toLowerCase() !== researchHeader().name.toLowerCase()) into.headers[k] = v;
}

/** Split a shell command as copied by "Copy as cURL": quotes, $'..' and line ends. Nothing is run. */
export function shellWords(text: string): string[] {
  const out: string[] = [];
  let cur = "";
  let open = false;
  const s = text.replace(/\\\r?\n/g, " ");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "'" || (c === "$" && s[i + 1] === "'")) {
      const ansi = c === "$";
      if (ansi) i++;
      open = true;
      for (i++; i < s.length && s[i] !== "'"; i++) {
        if (ansi && s[i] === "\\") {
          i++;
          const u = /^u([0-9a-f]{4})|^x([0-9a-f]{2})/i.exec(s.slice(i, i + 5));
          if (u) {
            cur += String.fromCharCode(parseInt(u[1] ?? u[2], 16));
            i += u[0].length - 1;
          } else cur += ({ n: "\n", r: "\r", t: "\t" } as Record<string, string>)[s[i]] ?? s[i];
        } else cur += s[i];
      }
    } else if (c === '"') {
      open = true;
      for (i++; i < s.length && s[i] !== '"'; i++) cur += s[i] === "\\" && /["\\$`]/.test(s[i + 1] ?? "") ? s[++i] : s[i];
    } else if (/\s/.test(c)) {
      if (open || cur) out.push(cur);
      cur = "";
      open = false;
    } else cur += c === "\\" ? (s[++i] ?? "") : c;
  }
  if (open || cur) out.push(cur);
  return out;
}

function fromCurl(text: string, into: Captured): void {
  const w = shellWords(text);
  for (let i = 0; i < w.length; i++) {
    const a = w[i];
    if (a === "-H" || a === "--header") {
      const h = w[++i] ?? "";
      const cut = h.indexOf(":");
      if (cut > 0) keep(into, h.slice(0, cut), h.slice(cut + 1));
    } else if (a === "-b" || a === "--cookie") keep(into, "Cookie", w[++i] ?? "");
    else if (/^https?:\/\//i.test(a)) {
      const h = hostOf(a);
      if (h && !into.hosts.includes(h)) into.hosts.push(h);
    } else if (/^(?:-X|--request|-d|--data.*|-A|--user-agent|-e|--referer|-o|--output|-u|--user|-F|--form|--resolve|-x|--proxy|-m|--max-time)$/.test(a)) i++;
  }
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

export interface HarRequest {
  method: string;
  url: string;
  headers: Array<{ name: string; value: string }>;
  status: number;
  type: string;
  body?: string;
}

/** The requests of a HAR file: from DevTools, Burp, Caido, mitmproxy or a phone's proxy. */
export function harRequests(text: string): HarRequest[] {
  const entries = (JSON.parse(text) as { log?: { entries?: any[] } }).log?.entries;
  if (!Array.isArray(entries)) throw new Error("this is not a HAR file: it has no log.entries");
  return entries
    .filter((e) => e?.request?.url)
    .map((e) => ({ method: String(e.request.method ?? "GET").toUpperCase(), url: String(e.request.url), headers: (e.request.headers ?? []).map((h: any) => ({ name: String(h.name), value: String(h.value) })), status: Number(e.response?.status ?? 0), type: String(e.response?.content?.mimeType ?? ""), body: e.request.postData?.text }));
}

/** Read what the operator pasted: a curl command, a HAR file, header lines, JSON with tokens, cookies or a bare token. */
export function readSession(text: string, inScope: (host: string) => boolean = () => true): Captured {
  const into: Captured = { hosts: [], headers: {}, cookies: "", tokens: {} };
  const t = text.trim();
  if (!t) throw new Error("nothing to read");
  let json: any;
  try {
    json = JSON.parse(t);
  } catch {
    /* not JSON */
  }
  if (json?.log?.entries) {
    // The last signed-in request to each host in scope: earlier ones may hold an old token.
    for (const r of harRequests(t)) {
      const h = hostOf(r.url);
      if (!h || !inScope(h)) continue;
      const one: Captured = { hosts: [], headers: {}, cookies: "", tokens: {} };
      for (const x of r.headers) keep(one, x.name, x.value);
      if (!one.cookies && !Object.keys(one.headers).some((k) => /auth|token|session|key/i.test(k))) continue;
      Object.assign(into.headers, one.headers);
      if (one.cookies) into.cookies = one.cookies;
      if (!into.hosts.includes(h)) into.hosts.push(h);
    }
  } else if (json && typeof json === "object") {
    const walk = (o: any, depth = 0): void => {
      if (!o || typeof o !== "object" || depth > 4) return;
      for (const [k, v] of Object.entries(o)) {
        if (typeof v === "string" && v.length >= 12 && /token|jwt|session|bearer/i.test(k)) into.tokens[k.replace(/\W+/g, "_")] = v;
        else walk(v, depth + 1);
      }
    };
    walk(json);
  } else if (/(?:^|\s)curl(?:\.exe)?\s/i.test(t)) {
    for (const part of t.split(/(?=(?:^|\n)\s*curl(?:\.exe)?\s)/i)) if (/curl/i.test(part)) fromCurl(part.trim(), into);
  } else if (/^[\w-]+:\s*\S/m.test(t) && !/^https?:/i.test(t)) {
    // Request or header lines as a proxy shows them.
    for (const line of t.split(/\r?\n/)) {
      const m = /^([\w-]+):\s*(.+)$/.exec(line);
      if (m && /^host$/i.test(m[1])) into.hosts.push(m[2].trim().toLowerCase().replace(/:\d+$/, ""));
      else if (m) keep(into, m[1], m[2]);
    }
  } else if (/^(?:bearer\s+)?[\w.~+/-]{20,}=*$/i.test(t)) into.headers.Authorization = /^bearer\s/i.test(t) ? t : `Bearer ${t}`;
  else if (/^[^\s=;]+=[^;]*(?:;\s*[^\s=;]+=[^;]*)*;?$/.test(t)) into.cookies = t;
  const bearer = Object.entries(into.tokens).find(([k]) => /access|^id_?token$|^token$|^jwt$|bearer/i.test(k));
  if (bearer && !Object.keys(into.headers).some((k) => /^authorization$/i.test(k))) into.headers.Authorization = `Bearer ${bearer[1]}`;
  if (!Object.keys(into.headers).length && !into.cookies) throw new Error("no session in this text: paste a request copied as cURL, its header lines, cookies, a token, or the path of a HAR file");
  const auth = Object.entries(into.headers).find(([k]) => /^authorization$/i.test(k))?.[1];
  const raw = auth?.replace(/^\w+\s+/, "");
  if (raw && !Object.values(into.tokens).includes(raw)) into.tokens.access_token = raw;
  return into;
}

/** When the session ends, from the JWTs in it; undefined when nothing says so. */
export function expiresAt(s: Pick<Captured, "headers" | "tokens">): string | undefined {
  const auth = Object.entries(s.headers).find(([k]) => /^authorization$/i.test(k))?.[1] ?? "";
  const jwt = JWT.exec(auth)?.[0];
  if (!jwt) return undefined;
  try {
    const exp = Number(JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString("utf8")).exp);
    return exp > 0 ? new Date(exp * 1000).toISOString() : undefined;
  } catch {
    return undefined;
  }
}

const runFile = (runId: number): string => path.join(runDirFor(runId), "accounts.json");

function readRaw(file: string): Record<string, any> {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, any>;
  } catch {
    return {};
  }
}

function point(db: DatabaseSync, run: RunRow, change: (raw: Record<string, any>) => void): string {
  const scope = JSON.parse(run.scope_json || "{}") as ScopeConfig;
  const file = runFile(run.id);
  const raw = readRaw(file);
  if (scope.accounts_file && scope.accounts_file !== file) raw.base = scope.accounts_file;
  raw.accounts ??= {};
  raw.sessions ??= {};
  change(raw);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(`${file}.new`, `${JSON.stringify(raw, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(`${file}.new`, file);
  scope.accounts_file = file;
  run.scope_json = JSON.stringify(scope);
  setRunScope(db, run.id, run.scope_json);
  return file;
}

/** Save a session for an account of ours, or only more hosts for an account we have. */
export function saveSession(db: DatabaseSync, run: RunRow, name: string, got: (Captured & { chrome?: string }) | undefined, hosts: string[]): AccountSession & { name: string } {
  const scope = JSON.parse(run.scope_json || "{}") as ScopeConfig;
  const id = name.trim().replace(/\W+/g, "_");
  if (!id || id === "guest") throw new Error("give the account a name, for example A or T1");
  const have = loadAccounts(scope.accounts_file).find((a) => a.name === id);
  const all = [...new Set([...hosts, ...(hosts.length ? [] : got?.hosts ?? [])].map((h) => h.trim().toLowerCase()).filter(Boolean))];
  const bad = all.filter((h) => !checkHost(h, scope).allowed);
  if (bad.length) throw new Error(`not in scope: ${bad.join(", ")}`);
  if (!all.length && !have) throw new Error("which host is this session for? add --host app.example.com");
  if (!got && !have) throw new Error(`there is no account "${id}" yet; give its session too`);
  const old = (readRaw(runFile(run.id)).sessions ?? {})[id] as AccountSession | undefined;
  const session: AccountSession = {
    hosts: [...new Set([...(got ? [] : old?.hosts ?? []), ...(all.length ? all : have!.hosts)])],
    headers: got?.headers ?? old?.headers ?? {},
    cookies: got?.cookies ?? old?.cookies ?? "",
    tokens: got?.tokens ?? old?.tokens ?? {},
    ...(got?.chrome ?? (got ? undefined : old?.chrome) ? { chrome: got?.chrome ?? old?.chrome } : {}),
    saved_at: new Date().toISOString(),
    ...(got ? (expiresAt(got) ? { expires_at: expiresAt(got) } : {}) : old?.expires_at ? { expires_at: old.expires_at } : {}),
  };
  point(db, run, (raw) => (raw.sessions[id] = session));
  return { ...session, name: id };
}

export function removeSession(db: DatabaseSync, run: RunRow, name: string): boolean {
  let gone = false;
  if (!readRaw(runFile(run.id)).sessions?.[name]) return false;
  point(db, run, (raw) => {
    gone = Boolean(raw.sessions[name]);
    delete raw.sessions[name];
  });
  return gone;
}

/** Text the operator typed: the content itself, or the path of a file with it. */
export function sessionText(input: string): string {
  const t = input.trim();
  const p = expandHome(t.replace(/^file:\/\//, "").replace(/^(['"])(.*)\1$/, "$2"));
  return t.length < 1000 && !/\n/.test(t) && path.isAbsolute(p) && fs.existsSync(p) ? fs.readFileSync(p, "utf8") : input;
}

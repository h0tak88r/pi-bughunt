import fs from "node:fs";
import path from "node:path";
import { NOT_A_HOST, scopeFromBrief, withThirdParty } from "./brief.ts";
import { appFromAsset, appHost } from "./apps.ts";
import type { ScopeConfig } from "./scope.ts";
import { expandHome } from "./settings.ts";

/** What the operator types or pastes about a program: its scope, its policy, our test accounts. */
export interface ProgramScope {
  scope: ScopeConfig;
  /** The assets in the program's own words, for the planner and the workers. */
  notes: string[];
  /** What the operator should look at before the first request. */
  warnings: string[];
}

/** A path as a terminal pastes it: with quotes, escaped spaces, file:// or a space at the end. */
export function cleanPath(raw: string): string {
  let p = raw.trim().replace(/^(['"])(.*)\1$/, "$2");
  if (p.startsWith("file://")) p = decodeURIComponent(p.slice(7));
  return path.resolve(expandHome(p.replace(/\\(.)/g, "$1")));
}

const isFile = (p: string): boolean => {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
};
export const looksLikePath = (s: string): boolean => !/\n/.test(s) && (/^(['"]?)(?:~?\/|\.{1,2}\/|file:\/\/)/.test(s) || /\.(?:csv|md|txt|json)['"]?$/i.test(s));

/** Rows of a CSV file; fields in quotes may hold commas, quotes and line breaks. */
export function csvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  const s = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c !== '"') field += c;
      else if (s[i + 1] === '"') field += s[++i];
      else quoted = false;
    } else if (c === '"' && !field) quoted = true;
    else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n" || c === "\r") {
      if (c === "\r" && s[i + 1] === "\n") i++;
      rows.push([...row, field]);
      row = [];
      field = "";
    } else field += c;
  }
  if (quoted) throw new Error("the CSV ends inside a quoted field; export it again");
  if (field || row.length) rows.push([...row, field]);
  return rows.filter((r) => r.some((f) => f.trim()));
}

/** "https://*.example.com/app" -> *.example.com and /app; undefined when it names no host. */
function hostRule(raw: string): { rule: string; path: string } | undefined {
  const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?((?:[a-z0-9*_-]+\.)+[a-z0-9-]+|localhost)(?::\d+)?(\/[^\s]*)?$/i.exec(raw.trim());
  if (!m) return undefined;
  const rule = m[1].toLowerCase();
  // Only a leading "*." is a wildcard we can honour exactly; a star in the last two labels would be far too wide.
  if (/\*/.test(rule.replace(/^\*\./, "")) || (rule.startsWith("*.") && rule.split(".").length < 3)) return undefined;
  if (/^[\d.]+$/.test(rule) && !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(rule)) return undefined;
  return { rule, path: (m[2] ?? "").replace(/^\/\*?$/, "") };
}

const WEB = /^(?:|url|website|web|domain|wildcard|api|ip_?address|other|other_asset)$/i;
const NO = /^(?:false|no|0|out|out of scope|ineligible)$/i;

/** A scope export: HackerOne's columns, or any table with a column for the asset. */
export function scopeFromCsv(file: string): ProgramScope {
  const rows = csvRows(fs.readFileSync(file, "utf8"));
  const head = (rows[0] ?? []).map((h) => h.trim().toLowerCase().replace(/[\s-]+/g, "_"));
  const col = (...names: string[]) => names.map((n) => head.indexOf(n)).find((i) => i >= 0) ?? -1;
  const asset = col("identifier", "asset_identifier", "asset", "target", "endpoint", "scope", "domain", "host", "url", "name");
  if (asset < 0) throw new Error(`${path.basename(file)} has no column for the asset (identifier, asset, target, domain or url)`);
  const [type, allowed, note, bounty] = [col("asset_type", "type", "category"), col("eligible_for_submission", "in_scope"), col("instruction", "description", "notes"), col("eligible_for_bounty")];
  const out: ProgramScope = { scope: { in_scope: [], out_of_scope: [], max_requests: 10, min_interval_ms: 2000 }, notes: [], warnings: [] };
  const other: string[] = [];
  for (const r of rows.slice(1)) {
    const at = (i: number) => (i < 0 ? "" : (r[i] ?? "").trim());
    const name = at(asset);
    if (!name) continue;
    const isOut = NO.test(at(allowed));
    const web = WEB.test(at(type));
    const rules = web ? name.split(/[\s,]+/).filter(Boolean).map((x) => [x, hostRule(x)] as const) : [];
    out.notes.push(`- ${isOut ? "OUT OF SCOPE: " : ""}${name.slice(0, 200)}${at(type) ? ` (${at(type)})` : ""}${!isOut && NO.test(at(bounty)) ? ", no bounty" : ""}${at(note) ? `: ${at(note).replace(/\s+/g, " ").slice(0, 400)}` : ""}`);
    const app = appFromAsset(name, at(type));
    if (app) {
      if (!isOut && !(out.scope.apps ??= []).some((a) => appHost(a) === appHost(app))) out.scope.apps.push({ ...app, ...(at(note) ? { note: at(note).replace(/\s+/g, " ").slice(0, 300) } : {}) });
      continue;
    }
    if (!web) {
      if (!isOut) other.push(name.slice(0, 80));
      continue;
    }
    for (const [raw, h] of rules) {
      if (!h) out.warnings.push(`${isOut ? "out-of-scope " : ""}asset "${raw.slice(0, 80)}" is not a host name I can check; ${isOut ? "add it with --out-of-scope" : "it is left out"}`);
      else if (isOut && h.path) out.warnings.push(`${h.rule}${h.path} is out of scope; only whole hosts can be blocked, so the workers know it from the notes only`);
      else {
        (isOut ? out.scope.out_of_scope! : out.scope.in_scope).push(h.rule);
        if (h.path) out.warnings.push(`only ${h.rule}${h.path} is listed, but the whole host ${h.rule} is allowed; the workers know the path from the notes`);
      }
    }
  }
  if (other.length) out.warnings.push(`neither a web host nor an app this tool can fetch, so nobody tests it: ${other.join(", ")}`);
  out.scope.in_scope = [...new Set(out.scope.in_scope)];
  out.scope.out_of_scope = [...new Set(out.scope.out_of_scope)];
  return out;
}

/** The answer to "what is in scope": the path of a CSV or Markdown file, or hosts. */
export function readScope(raw: string): ProgramScope {
  const text = raw.trim();
  let out: ProgramScope;
  if (looksLikePath(text)) {
    const file = cleanPath(text);
    if (!isFile(file)) throw new Error(`there is no file ${file}`);
    out = /\.csv$/i.test(file) ? scopeFromCsv(file) : { scope: scopeFromBrief(file), notes: [], warnings: [] };
  } else {
    out = { scope: { in_scope: [], out_of_scope: [], max_requests: 10, min_interval_ms: 2000 }, notes: [], warnings: [] };
    for (const word of text.split(/[\s,;]+/).filter(Boolean)) {
      const no = /^[!-]/.test(word);
      const h = hostRule(word.replace(/^[!-]/, ""));
      if (!h || NOT_A_HOST.test(h.rule)) throw new Error(`"${word.slice(0, 80)}" is not a host name`);
      (no ? out.scope.out_of_scope! : out.scope.in_scope).push(h.rule);
      if (h.path) out.warnings.push(`the whole host ${h.rule} is ${no ? "blocked" : "allowed"}, not only ${h.path}`);
    }
  }
  if (!out.scope.in_scope.length) throw new Error("no web host in scope was found there");
  out.scope = withThirdParty(out.scope);
  return out;
}

/** The answer to "what is the policy": its text, or the path of a file with it. */
export function readPolicy(raw: string): string {
  const text = raw.trim();
  if (/^https?:\/\/\S+$/i.test(text)) throw new Error("a link is not read; paste the policy's text or give a file");
  if (!looksLikePath(text)) return text;
  const file = cleanPath(text);
  if (!isFile(file)) throw new Error(`there is no file ${file}`);
  return fs.readFileSync(file, "utf8").trim();
}

/** One account per line: login and password, with the address of the application in front when it is not `portal`. */
export function accountsFromText(raw: string, portal: string): string {
  const accounts: Record<string, { portal: string; login: string; password: string }> = {};
  for (const line of raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)) {
    const m = /^(?:(https?:\/\/\S+)\s+)?([^\s:]+)(?:\s*:\s*|\s+)(\S.*)$/.exec(line);
    if (!m) throw new Error("write one account per line: login password");
    if (!m[1] && !portal) throw new Error("the scope has only wildcards, so put the address in front: https://app.example.com login password");
    const n = Object.keys(accounts).length;
    if (n >= 26) throw new Error("that is more than 26 accounts");
    accounts[String.fromCharCode(65 + n)] = { portal: m[1] ?? portal, login: m[2], password: m[3] };
  }
  return `${JSON.stringify({ accounts }, null, 2)}\n`;
}

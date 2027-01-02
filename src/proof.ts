import fs from "node:fs";
import path from "node:path";
import type { Account } from "./accounts.ts";

/**
 * Checks a claimed proof against the saved requests, in code. A model that calls a 14-byte reply
 * "a stored record" does not get past this.
 */
export type ProofKind = "victim_data" | "fields" | "content" | "state_change" | "true_false" | "browser" | "desync" | "none";

export interface ProofClaim {
  kind: ProofKind;
  /** File names inside the evidence folder. */
  attack: string;
  control: string;
  /** state_change only: the request that made the change. */
  action?: string;
  /** The exact text that proves it, or the field names separated by commas. */
  marker: string;
}

export interface ProofResult {
  ok: boolean;
  reason: string;
}

interface Exchange {
  request: { method: string; url: string; body: string | null; account?: string | null };
  response: { status: number; body?: string } | null;
  raw?: RawRun;
}

/** What rawhttp.ts saves about a run with raw bytes, as far as the proof, the report and a retest read it. */
export interface RawRun {
  action: string;
  technique?: string | null;
  variant?: string | null;
  verdict: string;
  hidden?: string | null;
  call: { url: string } & Record<string, unknown>;
  /** The bytes, one character for each. */
  sent: string;
  steps: Array<{ what: string; status: number; took?: string }>;
  over?: string;
  next?: string;
  control?: string;
  normal?: { status: number } | null;
  direct?: { status: number } | null;
}

/** Classes where text from the server itself (a file, a query result, command output) is the proof. */
const SERVER_CLASSES = new Set(["sqli", "ssti", "ssrf", "xxe", "rce", "file-upload", "cloud-misconfig", "graphql"]);
const SENSITIVE = /mail|phone|mobile|imei|name|address|birth|dob|ssn|message|body|subject|sender|recipient|^from$|^to$|password|passwd|secret|token|key|salary|account|card|iban|role|permission|company|customer|user|device|content/i;
const MIN_BODY = 40;

function read(dir: string, name: string): Exchange | string {
  const file = path.basename(String(name ?? "").trim());
  if (!/^http-\d+-.*\.json$/.test(file)) return `"${name}" is not a saved request file (http-NN-….json)`;
  try {
    const x = JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")) as Exchange;
    // A raw run tells its story in its steps, also when our next request got nothing.
    if (!x.response && !x.raw) return `${file} has no answer from the server`;
    if (x.response && typeof x.response.body !== "string") return `${file} has no saved response body`;
    return x;
  } catch {
    return `${file} does not exist in this check's evidence`;
  }
}

/** Place in the check: http-07-… is 7. */
function order(name: string): number {
  return Number(/-(\d+)-/.exec(path.basename(name))?.[1] ?? 0);
}

/** Named fields with a value, at any depth, also inside JSON that is packed in a string. */
export function namedFields(body: string): Map<string, string> {
  const out = new Map<string, string>();
  const walk = (key: string, v: unknown, depth: number): void => {
    if (depth > 40 || v === null || v === undefined) return;
    if (Array.isArray(v)) return v.forEach((x) => walk(key, x, depth + 1));
    if (typeof v === "object") return Object.entries(v).forEach(([k, x]) => walk(k, x, depth + 1));
    const s = String(v).trim();
    if (typeof v === "string" && /^[[{]/.test(s)) {
      try {
        return walk(key, JSON.parse(s), depth + 1);
      } catch {
        /* text */
      }
    }
    if (key && s && !out.has(key.toLowerCase())) out.set(key.toLowerCase(), s);
  };
  try {
    walk("", JSON.parse(body), 0);
  } catch {
    for (const m of body.matchAll(/<(?:th|label|dt)[^>]*>\s*([^<]{2,40}?)\s*:?\s*<\/(?:th|label|dt)>\s*<(?:td|dd|span)[^>]*>\s*([^<]+?)\s*</gi)) out.set(m[1].toLowerCase(), m[2]);
    for (const m of body.matchAll(/<([A-Za-z][\w:.-]*)>([^<]+)<\/\1>/g)) if (!/^(title|h\d|p|a|b|li|div|span|td|th|label|option|button|script|style)$/i.test(m[1])) out.set(m[1].toLowerCase(), m[2].trim());
  }
  return out;
}

function sent(x: Exchange, text: string): boolean {
  let url = x.request.url;
  try {
    url = decodeURIComponent(url);
  } catch {
    /* keep */
  }
  const t = text.toLowerCase();
  return url.toLowerCase().includes(t) || String(x.request.body ?? "").toLowerCase().includes(t);
}

function has(x: Exchange, text: string): boolean {
  const b = (x.response?.body ?? "").toLowerCase();
  const t = text.toLowerCase();
  return b.includes(t) || b.includes(JSON.stringify(t).slice(1, -1));
}

/** Text that belongs to one of our accounts: a profile value, or something that account sent earlier. */
function ownerOf(text: string, dir: string, accounts: Account[]): string | undefined {
  const t = text.toLowerCase();
  if (t.length < 5) return undefined;
  for (const a of accounts) if (Object.values(a.fields).some((v) => v.toLowerCase() === t)) return a.name;
  for (const f of fs.readdirSync(dir).filter((n) => /^http-\d+-.*\.json$/.test(n)).sort()) {
    const x = read(dir, f);
    if (typeof x !== "string" && x.request.account && x.request.method !== "GET" && sent(x, text) && t.length >= 8) return x.request.account;
  }
  return undefined;
}

interface Visit {
  at: string;
  visit: { url: string; account: string | null; attacker_html: string | null; script_used_before: boolean };
  marker: string;
  fired: Array<{ type: string; url: string; in_scope: boolean }>;
  requests: string[];
}

function readVisit(dir: string, name: string): Visit | string {
  const file = path.basename(String(name ?? "").trim());
  if (!/^browser-\d+-.*\.json$/.test(file)) return `"${name}" is not a file of xss_check (browser-NN-….json)`;
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, file), "utf8")) as Visit;
  } catch {
    return `${file} does not exist in this check's evidence`;
  }
}

/**
 * Did script of ours run, when only the page itself can be asked (the operator's own Chrome)? A page that repeats our
 * text is no proof, so only two things count: a global variable with the marker's name that holds the page's origin, or
 * a title that is exactly the marker while the address and the page as it was sent have it nowhere but inside a script.
 */
export function ranInPage(marker: string, url: string, html: string, live: { title?: string; global?: unknown; origin?: string }): "global" | "title" | "" {
  if (typeof live.global === "string" && live.origin && live.global === live.origin) return "global";
  let address = url;
  try {
    address = `${url} ${decodeURIComponent(url)}`;
  } catch {
    /* keep */
  }
  if (live.title !== marker || address.includes(marker) || !html.includes(marker)) return "";
  const outside = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "");
  return outside.includes(marker) ? "" : "title";
}

/** Script of ours ran in a page of the target, and somebody else than the victim put it there. */
function checkBrowser(dir: string, claim: ProofClaim): ProofResult {
  const no = (reason: string): ProofResult => ({ ok: false, reason });
  const a = readVisit(dir, claim.attack);
  if (typeof a === "string") return no(`attack: ${a}`);
  const c = readVisit(dir, claim.control);
  if (typeof c === "string") return no(`control: ${c}`);
  const m = a.marker;
  if (claim.marker && claim.marker !== m) return no("the marker is not the one of the attack visit");
  if (!a.fired.some((f) => f.in_scope)) return no("the marker did not run in a page of the target");
  if (a.visit.script_used_before) return no("script was run by hand in that browser before the visit; open the page in a browser where it was not");
  if (c.marker !== m) return no("the control must look for the same marker");
  if (!c.requests.length) return no("the control page was not loaded");
  if (c.fired.length) return no("the marker also runs in the control visit");
  let url = a.visit.url;
  try {
    url = decodeURIComponent(url);
  } catch {
    /* keep */
  }
  if (url.includes(m) || a.visit.url.includes(m)) return { ok: true, reason: "a link with the payload runs script in the target's page" };
  if (a.visit.attacker_html?.includes(m)) return { ok: true, reason: "an attack page makes the target's page run our script" };
  // The link names a source of ours, and the page loads the script from there: the same page without that part runs nothing.
  if (URL.canParse(a.visit.url) && URL.canParse(c.visit.url) && !a.visit.attacker_html) {
    const [x, y] = [new URL(a.visit.url), new URL(c.visit.url)];
    if (x.origin === y.origin && x.pathname === y.pathname && [...x.searchParams].some(([k, v]) => y.searchParams.get(k) !== v)) return { ok: true, reason: "a link makes the target's page load script of ours from elsewhere and run it" };
  }
  // Stored: who sent the payload, and who saw it?
  for (const f of fs.readdirSync(dir).filter((n) => /^http-\d+-.*\.json$/.test(n)).sort()) {
    const x = read(dir, f);
    const at = (() => {
      try {
        return String(JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")).at ?? "");
      } catch {
        return "";
      }
    })();
    // Raw bytes name no account, so they do not say who sent the payload.
    if (typeof x === "string" || x.raw || at > a.at || !sent(x, m)) continue;
    const from = x.request.account ?? null;
    if (from !== a.visit.account) return { ok: true, reason: `a payload sent by ${from ?? "a visitor without an account"} runs for ${a.visit.account ?? "a visitor without an account"}` };
  }
  return no("the payload was sent by the same account that saw it, or its origin was not saved: that is self-XSS");
}

/** Does a saved run of rawhttp show that two servers read one request differently? The steps decide, not the word of the run. */
function checkDesync(raw: RawRun | undefined): ProofResult {
  const no = (reason: string): ProofResult => ({ ok: false, reason });
  if (!raw) return no("attack is not a file of rawhttp confirm (http-NN-RAW-….json)");
  if (raw.action === "send") return no("bytes of your own (send) have no controls and no repeats: show it with rawhttp confirm");
  if (raw.action !== "confirm" || raw.verdict === "timing") return no("a probe asks only for timing, which is a sign and no proof. Missing: what our next request gets. Run rawhttp confirm with the same technique and variant");
  if (raw.verdict === "own") return no("only our own connection is changed, and one server that reads leftovers as the next request looks the same. Missing: another connection of ours that gets the hidden answer, or a hidden page that is refused when asked for directly");
  if (raw.verdict === "none") return no("our next request got its own page: nothing was shown");
  if (raw.verdict !== "cross" && raw.verdict !== "bypass") return no("the run has no clear result: the page changes by itself, or the site no longer answers us as it did at first. Missing: a run with a steady page as follow");
  // Both cross and bypass are proven only on ANOTHER connection: a change on our own connection alone is pipelining.
  const tries = (raw.steps ?? []).filter((s) => s.took && s.what.includes("another connection"));
  const hits = tries.filter((s) => s.took === "bypass" || s.took === "hidden").length;
  if (hits < 2) return no(`the run says ${raw.verdict}, but its steps show it ${hits} of ${tries.length} times; it takes two`);
  // A server that ignores bodies reads the control's body as the start of our next request. Then every intact answer looks like a hit.
  const normal = raw.normal?.status ?? 400;
  if ([400, 405, 501].includes(normal)) return no(`the control breaks our next request too (${normal} without the attack), so an answer that differs from it says nothing. Missing: a run where our next request gets its own page after the control`);
  if (raw.verdict === "cross") return { ok: true, reason: `another connection of ours got the answer of our hidden ${raw.hidden}, ${hits} of ${tries.length} times. Not shown: that data or a session of a visitor can be taken` };
  // Only an access rule (401/403) is a front rule. A 404, a busy 429/5xx or a 408 is not, and proves no bypass.
  const direct = raw.direct?.status ?? 0;
  if (direct !== 401 && direct !== 403) return no(`${raw.hidden} answered ${direct || "nothing"} when asked for directly: that is no access rule, so nothing was bypassed`);
  return { ok: true, reason: `a request on another connection reached ${raw.hidden}, which is refused (${direct}) directly, ${hits} of ${tries.length} times, so the front's access rule is bypassed. Not shown: what the forbidden page reveals` };
}

/** The request with its first comparison of two constants (7=7, '7'='8) taken out, and what that comparison says. */
function comparison(x: Exchange): { rest: string; pair: string; holds: boolean } | undefined {
  let text = `${x.request.method} ${x.request.url}\n${x.request.body ?? ""}`;
  try {
    text = decodeURIComponent(text.replace(/\+/g, " "));
  } catch {
    /* not encoded cleanly: read it as it is */
  }
  const m = /(?<![\w])(['"]?)(\d{1,9})\1\s*=\s*['"]?(\d{1,9})(?!\d)/.exec(text);
  return m ? { rest: `${text.slice(0, m.index)}<>${text.slice(m.index + m[0].length)}`.trim(), pair: `${m[2]}=${m[3]}`, holds: Number(m[2]) === Number(m[3]) } : undefined;
}

/**
 * Blind injection: the server works out our comparison. Two true and two false requests, alike in
 * everything but the two numbers, and the marker follows the truth each time.
 */
function checkTrueFalse(dir: string, attack: Exchange, control: Exchange, marker: string): ProofResult {
  const no = (reason: string): ProofResult => ({ ok: false, reason });
  const [a, c] = [comparison(attack), comparison(control)];
  if (!a || !c) return no("attack and control must each hold a comparison of two numbers, such as 7=7 and 7=8");
  if (!a.holds || c.holds) return no("the attack's comparison must be true (7=7) and the control's false (7=8)");
  if (a.rest !== c.rest) return no("attack and control may differ only in the two compared numbers");
  if (sent(attack, marker) || sent(control, marker)) return no("the marker was part of the request itself; the server may only be echoing it");
  const seen = { yes: new Set<string>(), no: new Set<string>() };
  for (const f of fs.readdirSync(dir)) {
    if (!/^http-\d+-.*\.json$/.test(f)) continue;
    const x = read(dir, f);
    const k = typeof x === "string" ? undefined : comparison(x);
    if (typeof x === "string" || !k || k.rest !== a.rest) continue;
    if ([403, 406, 429, 503].includes(x.response!.status)) return no(`${f} was blocked (${x.response!.status}); a filter may explain the difference`);
    if (has(x, marker) !== k.holds) return no(`${f} (${k.pair}) does not fit: the marker must be there for every true comparison and for no false one`);
    seen[k.holds ? "yes" : "no"].add(k.pair);
  }
  if (seen.yes.size < 2 || seen.no.size < 2) return no("repeat it with other numbers: at least two different true and two different false comparisons (31=31, 31=32)");
  return { ok: true, reason: `the server works out our comparison: ${[...seen.yes].join(", ")} against ${[...seen.no].join(", ")}` };
}

export function checkProof(dir: string, cls: string, claim: ProofClaim, accounts: Account[]): ProofResult {
  const no = (reason: string): ProofResult => ({ ok: false, reason });
  if (!claim.kind || claim.kind === "none") return no("no proof was named");
  if (claim.kind === "browser") return cls === "xss" || cls === "escalation" ? checkBrowser(dir, claim) : no(`"browser" proves XSS only, not ${cls}`);
  if (claim.kind === "desync") {
    if (cls !== "http-smuggling" && cls !== "escalation") return no(`"desync" proves request smuggling only, not ${cls}`);
    const run = read(dir, claim.attack);
    return typeof run === "string" ? no(`attack: ${run}`) : checkDesync(run.raw);
  }
  if (cls === "xss") return no('XSS needs a run in the browser: use xss_check and the proof kind "browser"');
  const attack = read(dir, claim.attack);
  if (typeof attack === "string") return no(`attack: ${attack}`);
  const control = read(dir, claim.control);
  if (typeof control === "string") return no(`control: ${control}`);
  if (path.basename(claim.attack) === path.basename(claim.control)) return no("attack and control are the same request");
  const action = claim.kind === "state_change" ? read(dir, claim.action ?? "") : undefined;
  // Raw bytes name no account and may hold several requests, so what one of them shows says little by itself.
  if (control.raw || (typeof action === "object" && action.raw) || (attack.raw && claim.kind !== "fields")) return no(`a file of rawhttp does not prove ${claim.kind}: use the kind "desync" with a confirm run as attack${claim.kind === "fields" ? ", or as control the hidden page asked for directly with http" : ""}`);
  if (attack.raw) {
    const shown = checkDesync(attack.raw);
    if (!shown.ok || !attack.response) return no(`attack: ${shown.ok ? "it has no saved answer" : shown.reason}`);
    if (control.request.method !== "GET" || new URL(control.request.url).href !== new URL(new URL(attack.raw.call.url).origin + attack.raw.hidden).href) return no(`the control must ask for the same hidden page directly: http GET ${attack.raw.hidden}`);
  }
  const marker = String(claim.marker ?? "").trim();
  if (!marker) return no("no marker was named");
  const ok2xx = (x: Exchange) => x.response!.status >= 200 && x.response!.status < 300;
  const who = attack.request.account || "nobody";

  if (claim.kind === "true_false") return cls === "sqli" || cls === "escalation" ? checkTrueFalse(dir, attack, control, marker) : no(`"true_false" proves blind injection only, not ${cls}`);

  if (claim.kind === "victim_data") {
    if (!ok2xx(attack)) return no(`the attack answered ${attack.response!.status}`);
    const owner = ownerOf(marker, dir, accounts);
    if (!owner) return no(`"${marker.slice(0, 60)}" is not a value of one of our accounts, so nothing shows whose data it is`);
    if (owner === who) return no(`the marker belongs to account ${owner}, which also sent the request; that is its own data`);
    if (sent(attack, marker)) return no("the marker was part of the request itself; the server may only be echoing it");
    if (!has(attack, marker)) return no("the marker is not in the attack's saved response");
    if (has(control, marker)) return no("the control request returns the same marker, so the check does not separate the two");
    return { ok: true, reason: `${who} received data of our account ${owner}` };
  }

  if (claim.kind === "fields") {
    if (!ok2xx(attack)) return no(`the attack answered ${attack.response!.status}`);
    const body = attack.response!.body!;
    if (body.length < MIN_BODY) return no(`the response is ${body.length} characters: a placeholder, not a record`);
    const got = namedFields(body);
    const ctl = namedFields(control.response!.body!);
    const names = [...new Set(marker.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean))];
    const good = names.filter((n) => SENSITIVE.test(n) && got.get(n) && got.get(n) !== ctl.get(n));
    if (good.length < 2) return no(`needs at least two named sensitive fields with a value that the control does not return; found ${good.length} of ${names.length}`);
    return { ok: true, reason: `the response holds ${good.join(", ")}, and the control does not` };
  }

  if (claim.kind === "content") {
    if (!SERVER_CLASSES.has(cls) && cls !== "escalation") return no(`"content" does not prove ${cls}; use victim_data, fields or state_change`);
    if (marker.length < 8) return no("the marker is shorter than 8 characters");
    if (sent(attack, marker)) return no("the marker was part of the request itself; the server may only be echoing it");
    if (!has(attack, marker)) return no("the marker is not in the attack's saved response");
    if (has(control, marker)) return no("the control request returns the same text");
    return { ok: true, reason: "the server returned internal content that the control does not" };
  }

  if (claim.kind === "state_change") {
    if (typeof action !== "object") return no(`action: ${action}`);
    const victim = attack.request.account;
    if (!victim || victim !== control.request.account) return no("read the object before and after with the account that owns it");
    if (attack.request.url !== control.request.url) return no("before and after must be the same request");
    if (action.request.account === victim) return no("the change was made by the owner's own account");
    if (marker.length < 5 || !sent(action, marker)) return no("the marker was not sent by the changing request");
    if (has(control, marker) || !has(attack, marker)) return no("the marker must be missing before and present after the change");
    if (!(order(claim.control) < order(claim.action!) && order(claim.action!) < order(claim.attack))) return no("the order must be: control (before), action, attack (after)");
    return { ok: true, reason: `${action.request.account || "nobody"} changed an object of our account ${victim}` };
  }
  return no(`unknown proof kind "${claim.kind}"`);
}

/** One proof per finding: read from the PROOF lines of the validator's answer. */
export function parseProof(answer: string): ProofClaim {
  const last = (key: string): string => {
    const re = new RegExp(`^[\\s*_#>\`-]*${key}[*_\`]*\\s*:[*_\`]*\\s*(.+?)[\\s*_\`]*$`, "gim");
    const found = [...String(answer ?? "").matchAll(re)].map((m) => m[1].trim());
    return found.length ? found[found.length - 1] : "";
  };
  const kind = last("PROOF").toLowerCase().match(/victim_data|fields|content|state_change|true_false|browser|desync/)?.[0] as ProofKind | undefined;
  return { kind: kind ?? "none", attack: last("ATTACK"), control: last("CONTROL"), action: last("ACTION") || undefined, marker: last("MARKER").replace(/^["'`]|["'`]$/g, "") };
}

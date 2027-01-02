import type { Account } from "./accounts.ts";
import { isOwnMail } from "./settings.ts";
import { bannedBy, hostMatches, type ScopeConfig } from "./scope.ts";

/**
 * What a request may do, decided in code and not in a prompt.
 *
 * A host is production unless the run lists it in test_hosts (`production` is reported for the
 * ledger only; it no longer blocks anything). On every host: nothing that is not ours is changed,
 * no email address or phone number of a stranger is sent, and at most three foreign ids are tried
 * per check. The operator may pre-approve ids (`pi-bughunt allow`); those do not count against the 3.
 */
export interface Ref {
  key: string;
  value: string;
}

export interface SafetyRequest {
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string | null;
  /** Name of our account this request is signed in with. */
  account?: string;
}

export interface SafetyDecision {
  ok: boolean;
  reason?: string;
  production: boolean;
  foreign: string[];
}

export const MAX_FOREIGN_IDS = 3;
const HARMLESS = /^(?:0|-1|null|undefined|0{8}-0{4}-0{4}-0{4}-0{12})?['"\\)]{0,3}$/i;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ID_KEY = /(?:^|[_\-.[])(?:[iI][dD]s?|[gG][uU][iI][dD]|[uU][uU]?[iI][dD]|[pP][kK])\]?$|[a-z0-9](?:Id|ID|Ids|IDs|Guid|GUID|Uuid|UUID)$/;
const THING = /(?:user|account|acct|customer|cust|company|org|organi[sz]ation|tenant|domain|message|msg|report|order|invoice|employee|emp|device|file|doc|document|record|item|object|group|team|project|case|ticket|export|queue|member|profile)(?:id|ids|guid|no|num|number|key)?$/i;
/** Names that belong to a sign-in or a form, not to an object: tab_id, execution and session_code are Keycloak's. */
const NOT_AN_OBJECT = /client_?id|^tab_?id$|^flow_?id$|^interaction_?id$|^execution$|session|request_?id|trace|correlation|csrf|nonce|requestverification|^__|^x-(?:hackerone|bug-?bounty|bugcrowd|intigriti|yeswehack)/i;
/** What a shop sells is nobody's object: putting it in our own cart or on our own bill changes only ours. */
const CATALOGUE = /(?:^|[_\-.])(?:products?|stores?|skus?|variants?|categor(?:y|ies)|branch(?:es)?|famil(?:y|ies))(?:[_-]?ids?|[_-]?uuids?)?$|^(?:product|store|sku|variant|category|branch|family)(?:Id|ID|Ids|IDs|Uuid|UUID|UUIDs)$/;
const OWN_BASKET = /\/(?:carts?|cart[_-]?items?|baskets?|checkout|wish-?_?lists?|favou?rites?|orders?(?:\/v\d+)?\/(?:review|preview|estimate)|coupons?(?:\/v\d+)?\/validate)(?:\/|$)/i;
const ENDS_SESSION = /(?:^|[/_-])(?:log[_-]?(?:out|off)|sign[_-]?(?:out|off)|refresh[_-]?tokens?|revoke\w*|deactivate\w*)(?=$|[/_-])/i;
/** Costs money or goods, or lands on somebody's desk. The last word of the address, ids and versions left out. */
const SPENDS = /^(?:orders?|place-?_?orders?|confirm-?_?orders?|create-?_?orders?|checkout|pay|pay[_-][\w-]+|payments?|purchases?|buy|subscribe|renew|withdraw\w*|transfers?|top-?_?ups?|recharge|charge|donate|tips?|book|bookings?|reservations?)$/i;
const REACHES_PEOPLE = /^(?:tickets?|contact(?:-?us)?|support|complaints?|feedbacks?|(?:customer[_-])?suggestions?|enquir(?:y|ies)|inquir(?:y|ies)|applications?|apply|call-?me|callbacks?)$|(?:tickets?|chats?|conversations?)\/(?:batch|create|new|start|messages?)$/i;
const CHANGE_WORD = /^(?:delete|remove|save|submit|send|resend|release|execute|create|update|insert|add|set|reset|purge|approve|reject|disable|enable|invite|assign|import|upload|move|merge|cancel|revoke)/i;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;
const SAFE_EMAIL = /@(?:example\.(?:com|org|net)|[\w.-]+\.(?:invalid|test|example))$/i;
const STATIC_FILE = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp)$/i;

function decode(s: string): string {
  let out = s;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out);
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

function walk(key: string, v: unknown, out: Ref[], depth = 0): void {
  if (depth > 20 || v === null || v === undefined) return;
  if (Array.isArray(v)) {
    for (const x of v) walk(key, x, out, depth + 1);
    return;
  }
  if (typeof v === "object") {
    for (const [k, x] of Object.entries(v)) walk(k, x, out, depth + 1);
    return;
  }
  const s = String(v);
  if (typeof v === "string" && /^\s*[[{]/.test(v)) {
    try {
      walk(key, JSON.parse(v), out, depth + 1);
      return;
    } catch {
      /* plain text */
    }
  }
  out.push({ key, value: s });
  // GraphQL arguments written inside the query text.
  if (typeof v === "string" && /[{(]/.test(s)) for (const m of s.matchAll(/(\w+)\s*:\s*"?([\w.@+-]+)"?/g)) out.push({ key: m[1], value: m[2] });
}

/** Every named value in a request: path, query, headers and body. */
export function valuesIn(req: SafetyRequest): Ref[] {
  const out: Ref[] = [];
  const u = new URL(req.url);
  if (!STATIC_FILE.test(u.pathname)) {
    const segs = u.pathname.split("/").filter(Boolean).map(decode);
    segs.forEach((s, i) => {
      if (/^-?\d+$/.test(s) || UUID.test(s)) out.push({ key: `${segs[i - 1] ?? "path"}_id`, value: s });
    });
  }
  for (const [k, v] of u.searchParams) walk(k, decode(v), out);
  for (const [k, v] of Object.entries(req.headers ?? {})) if (/id$|tenant|company|account|user/i.test(k) && !/agent/i.test(k)) out.push({ key: k, value: v });
  const body = String(req.body ?? "");
  if (body) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      parsed = undefined;
    }
    if (parsed !== undefined) walk("", parsed, out);
    else if (/name="[^"]+"/.test(body)) for (const m of body.matchAll(/name="([^"]+)"[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n([^\r\n]*)/g)) out.push({ key: m[1], value: m[2] });
    else if (/^\s*</.test(body)) for (const m of body.matchAll(/<([\w:.-]+)[^>]*>([^<]+)</g)) out.push({ key: m[1], value: m[2] });
    else for (const [k, v] of new URLSearchParams(body)) walk(k, v, out);
  }
  return out;
}

export function objectRefs(req: SafetyRequest): Ref[] {
  return valuesIn(req).filter((r) => {
    if (NOT_AN_OBJECT.test(r.key)) return false;
    if (ID_KEY.test(r.key)) return true;
    return THING.test(r.key) && (/^-?\d+\b/.test(r.value.trim()) || UUID.test(r.value.trim()));
  });
}

export function isTestHost(host: string, scope: ScopeConfig | null): boolean {
  return (scope?.test_hosts ?? []).some((r) => hostMatches(host, r));
}

function changes(req: SafetyRequest): boolean {
  const m = req.method.toUpperCase();
  if (m === "PUT" || m === "PATCH" || m === "DELETE") return true;
  if (String(req.body ?? "").includes("mutation") && /"query"\s*:\s*"\s*mutation|^\s*mutation/.test(String(req.body))) return true;
  const last = decode(new URL(req.url).pathname).split("/").filter(Boolean).pop() ?? "";
  // "create-4f2a.js" is a part of the page, not an order to create something.
  if (/^(?:GET|HEAD)$/.test(m) && STATIC_FILE.test(last)) return false;
  return CHANGE_WORD.test(last);
}

const ACTION = /^(?:delete|remove|save|submit|send|resend|release|execute|create|update|insert|add|set|reset|purge|approve|reject|disable|enable|invite|assign|import|upload|move|merge|cancel|revoke|logout|logoff|signout|signoff|unsubscribe|subscribe|buy|pay|checkout|order|book|transfer|withdraw|confirm|accept|redeem|deactivate|activate|close|destroy|drop|vote|follow|unfollow|ban|block|verify|run|exec|trigger|start|stop|restart|apply)$/i;

/** Does a GET for this address sound as if it does something? For a request that may run with the session of a stranger. */
export function actsOnGet(url: URL): boolean {
  const path_ = decode(url.pathname);
  if (ENDS_SESSION.test(path_)) return true;
  const words = [path_, ...[...url.searchParams].flat().map(decode)].flatMap((x) => x.split(/[^A-Za-z]+|(?<=[a-z])(?=[A-Z])/));
  return words.some((w) => ACTION.test(w));
}

// ---- ids we have seen to be ours -------------------------------------------------------------

const MAX_LEARN = 5;
const g = globalThis as typeof globalThis & { __PI_BUGHUNT_OWN_IDS__?: Map<string, Set<string>>; __PI_BUGHUNT_TRIED__?: Map<string, Set<string>> };
const ownIds: Map<string, Set<string>> = (g.__PI_BUGHUNT_OWN_IDS__ ??= new Map());
const tried: Map<string, Set<string>> = (g.__PI_BUGHUNT_TRIED__ ??= new Map());

export function resetSafety(): void {
  ownIds.clear();
  tried.clear();
}

/**
 * Learn which objects are ours from an answer to our own signed-in request. A long list is not
 * trusted: a broken list page shows other customers' rows, and those must not become "ours".
 */
export function learnOwnIds(host: string, req: SafetyRequest, foreign: string[], body: string, location?: string): { learned: string[]; tooMany?: number } {
  if (!req.account || foreign.length) return { learned: [] };
  const found = new Set<string>();
  const add = (r: Ref[]) => {
    for (const x of r) if (ID_KEY.test(x.key) && !NOT_AN_OBJECT.test(x.key) && !HARMLESS.test(x.value) && /^[\w-]{1,64}$/.test(x.value)) found.add(x.value);
  };
  try {
    const refs: Ref[] = [];
    walk("", JSON.parse(body), refs);
    add(refs);
  } catch {
    for (const m of body.matchAll(/(?:\/id\/|[?&](?:\w*id)=|data-id=")(\d+|[0-9a-f-]{36})/gi)) found.add(m[1]);
  }
  if (location) add(objectRefs({ method: "GET", url: new URL(location, req.url).toString() }));
  if (found.size > MAX_LEARN) return { learned: [], tooMany: found.size };
  const set = ownIds.get(host) ?? new Set<string>();
  for (const v of found) set.add(v);
  ownIds.set(host, set);
  return { learned: [...found] };
}

function isOurs(ref: Ref, host: string, accounts: Account[]): boolean {
  const v = ref.value.trim();
  if (ownIds.get(host)?.has(v)) return true;
  for (const a of accounts) {
    for (const [field, own] of Object.entries(a.fields)) {
      if (own.toLowerCase() !== v.toLowerCase()) continue;
      if (own.length >= 6 || /\D/.test(own)) return true;
      // Short numbers are only ours for the kind of object they name.
      if (a.host === host && field === "company_id" && /company|domain|org|tenant|customer/i.test(ref.key)) return true;
      if (a.host === host && field === "employee_id" && /emp|user/i.test(ref.key)) return true;
    }
  }
  return false;
}

export function checkSafety(req: SafetyRequest, scope: ScopeConfig | null, accounts: Account[], checkId: string): SafetyDecision {
  const host = new URL(req.url).hostname.toLowerCase();
  const production = !isTestHost(host, scope);
  const refs = objectRefs(req).filter((r) => !HARMLESS.test(r.value.trim()));
  const basket = Boolean(req.account) && OWN_BASKET.test(new URL(req.url).pathname);
  const foreignRefs = refs.filter((r) => !isOurs(r, host, accounts) && !(basket && CATALOGUE.test(r.key)));
  const foreign = [...new Set(foreignRefs.map((r) => r.value.trim()))];
  const deny = (reason: string): SafetyDecision => ({ ok: false, reason, production, foreign });

  // What the operator ruled out, also when another header names the address or the method.
  const header = (name: RegExp): string[] => Object.entries(req.headers ?? {}).filter(([k]) => name.test(k)).map(([, v]) => String(v).trim());
  const methods = [req.method, ...header(/^x-(?:http-)?method(?:-override)?$/i)].map((m) => m.toUpperCase());
  const urls = [new URL(req.url)];
  for (const p of header(/^x-(?:original|rewrite)-url$/i)) if (URL.canParse(p, req.url)) urls.push(new URL(p, req.url));
  for (const h of header(/^host$/i)) for (const u of [...urls]) if (URL.canParse(`${u.protocol}//${h}${u.pathname}${u.search}`)) urls.push(new URL(`${u.protocol}//${h}${u.pathname}${u.search}`));
  for (const u of urls) {
    for (const m of methods) {
      const banned = bannedBy(u, scope, m);
      if (banned) return deny(banned);
    }
  }

  const own = new Set(accounts.flatMap((a) => Object.values(a.fields)).map((v) => v.toLowerCase()));
  let namesUs = false;
  for (const r of valuesIn(req)) {
    if (own.has(r.value.trim().toLowerCase()) && r.value.trim().length >= 5) namesUs = true;
    for (const mail of r.value.match(EMAIL) ?? []) {
      if (isOwnMail(mail)) namesUs = true;
      else if (!own.has(mail.toLowerCase()) && !SAFE_EMAIL.test(mail)) return deny(`the email address in "${r.key}" is not one of our accounts or mailboxes; use {{A.login}}, our own mailbox with a +tag, or an example.com address`);
    }
    // Our own number is ours with and without its country code.
    const digits = r.value.replace(/\D/g, "");
    if (/phone|mobile|msisdn|imei/i.test(r.key) && digits.length >= 7 && !own.has(r.value.trim().toLowerCase()) && !(digits.length >= 9 && [...own].some((o) => /^\+?[\d ()-]{9,20}$/.test(o) && o.replace(/\D/g, "").endsWith(digits.slice(-9))))) {
      return deny(`the number in "${r.key}" is not one of our test numbers`);
    }
  }

  // Every check uses the same pasted sessions: a logout or a fresh token ends them for all.
  const path_ = decode(new URL(req.url).pathname);
  if (accounts.find((a) => a.name === req.account)?.session) {
    if (ENDS_SESSION.test(path_)) return deny("this ends or renews the session that all checks share; test it only with a session made for it");
    if (req.method.toUpperCase() === "DELETE" && /\/(?:users?|accounts?|profiles?|customers?)\/(?:me|self|[\w-]+)\/?$/i.test(path_) && !refs.some((r) => !isOurs(r, host, accounts))) return deny("this would delete our own account");
  }

  // Signed in at a production host, an order is delivered and a ticket is read by somebody.
  if (req.account && production && scope?.may?.real !== true && !/^(?:GET|HEAD|OPTIONS|DELETE)$/i.test(req.method)) {
    const words = path_.split("/").filter((s) => s && !/^(?:v\d+|-?\d+|[0-9a-f-]{24,})$/i.test(s));
    if (SPENDS.test(words.at(-1) ?? "") || REACHES_PEOPLE.test(words.at(-1) ?? "") || REACHES_PEOPLE.test(words.slice(-2).join("/"))) return deny("this can place a real order, spend money or reach a person; only the operator allows that. A preview, a review or a validation of it is fine");
  }

  const approved = new Set((scope?.approved ?? []).filter((a) => hostMatches(host, a.host)).flatMap((a) => a.ids.map(String)));
  if (changes(req)) {
    if (foreign.length) return deny(`this request can change an object (${foreignRefs[0].key}=${foreign[0]}) that is not ours`);
    const onlyHarmless = objectRefs(req).length > 0 && refs.length === 0;
    if (!req.account && !namesUs && !onlyHarmless) return deny("this request can change data and is not signed in as one of our accounts; use an id of 0 or -1, or our own object");
  }
  // (operator, 2026-12-31) No production-only block. A real record id on any host is allowed up to
  // MAX_FOREIGN_IDS per check; only a sweep, or a change to someone else's object, is refused.
  if (foreign.length) {
    const key = `${checkId}|${host}`;
    const seen = tried.get(key) ?? new Set<string>();
    for (const v of foreign) if (!approved.has(v)) seen.add(v);
    if (seen.size > MAX_FOREIGN_IDS) return deny(`more than ${MAX_FOREIGN_IDS} foreign ids in one check is a sweep; stop and record what you have`);
    tried.set(key, seen);
  }
  return { ok: true, production, foreign };
}

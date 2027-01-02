import fs from "node:fs";

/**
 * Our own test accounts. The file holds passwords, so it is read only by the driver and by the `http`
 * tool at the moment of a request. The model never sees a password: it writes {{A.password}} and the
 * tool fills it in, and only on the hosts that the operator named for that account.
 */
export interface AccountSession {
  hosts: string[];
  headers: Record<string, string>;
  cookies: string;
  /** Reached as {{A.access_token}} and so on. */
  tokens: Record<string, string>;
  saved_at?: string;
  expires_at?: string;
  /** Signed in in this Chrome of the operator (Interceptor context): its requests go out from there, and no cookie is copied. */
  chrome?: string;
}

export interface Account {
  name: string;
  /** Where it was made; `hosts` are all hosts that take its sign-in: "also" in the file, or those of its session. */
  host: string;
  hosts: string[];
  session?: AccountSession;
  login: string;
  password: string;
  fields: Record<string, string>;
}

const FIELDS = ["login", "alt_login", "client_email", "company_id", "company_domain", "phone", "imei", "device_id", "employee_id", "name", "username"];

export function loadAccounts(file?: string): Account[] {
  if (!file) return [];
  let raw: Record<string, any>;
  try {
    raw = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return [];
  }
  // A run's own file adds to the operator's file.
  const out: Account[] = typeof raw.base === "string" && raw.base !== file ? loadAccounts(raw.base) : [];
  const push = (name: string, e: any) => {
    if (!e || typeof e !== "object" || !e.portal || !e.login || !e.password) return;
    const also = (Array.isArray(e.also) ? e.also : []).map((x: unknown) => hostName(String(x))).filter(Boolean);
    let host = "";
    try {
      host = new URL(e.portal).hostname.toLowerCase();
    } catch {
      return;
    }
    const fields: Record<string, string> = {};
    for (const k of FIELDS) if (e[k] !== undefined && e[k] !== null && String(e[k]).trim()) fields[k] = String(e[k]).trim();
    out.push({ name: name.replace(/\W+/g, "_"), host, hosts: [...new Set([host, ...also])], login: String(e.login), password: String(e.password), fields });
  };
  for (const [k, v] of Object.entries((raw.accounts as Record<string, unknown>) ?? {})) push(k, v);
  for (const [k, v] of Object.entries(raw)) if (k !== "accounts" && k !== "note" && k !== "sessions") push(k, v);
  for (const [name, s] of Object.entries((raw.sessions as Record<string, AccountSession>) ?? {})) {
    if (!Array.isArray(s?.hosts) || !s.hosts.length) continue;
    const session: AccountSession = { ...s, headers: s.headers ?? {}, cookies: s.cookies ?? "", tokens: s.tokens ?? {} };
    const have = out.find((a) => a.name === name);
    if (have) {
      have.hosts = [...new Set([...have.hosts, ...s.hosts])];
      if (Object.keys(session.headers).length || session.cookies || session.chrome) have.session = session;
    } else if (Object.keys(session.headers).length || session.cookies || session.chrome) out.push({ name, host: s.hosts[0], hosts: [...s.hosts], login: "", password: "", fields: {}, session });
  }
  return out;
}

function hostName(v: string): string {
  try {
    return new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`).hostname.toLowerCase();
  } catch {
    return "";
  }
}

export function sessionOver(a: Pick<Account, "session">): boolean {
  return Boolean(a.session?.expires_at && Date.parse(a.session.expires_at) < Date.now());
}

/** The session to send to a host, if this account has a running one for it. */
export function sessionFor(a: Account | undefined, host: string): AccountSession | undefined {
  return a?.session && !sessionOver(a) && a.session.hosts.includes(host.toLowerCase()) ? a.session : undefined;
}

/** Put the cookies of a pasted session into the account's jar, once. */
export function seedJar(jarKey: string, a: Account | undefined): void {
  const s = a?.session;
  if (!s?.cookies || sessionOver(a!)) return;
  const mark = `${jarKey}#${s.saved_at ?? ""}`;
  if (seeded.has(mark)) return;
  seeded.add(mark);
  const jar = (jars.get(jarKey) ?? []).slice();
  for (const host of s.hosts)
    for (const pair of s.cookies.split(/;\s*/)) {
      const eq = pair.indexOf("=");
      if (eq < 1) continue;
      const c: Cookie = { name: pair.slice(0, eq).trim(), value: pair.slice(eq + 1).trim(), domain: host, hostOnly: true, path: "/" };
      const i = jar.findIndex((x) => x.name === c.name && x.domain === c.domain && x.path === c.path);
      if (i >= 0) jar[i] = c;
      else jar.push(c);
    }
  jars.set(jarKey, jar);
}

export function accountsForHost(file: string | undefined, host: string): Account[] {
  const want = String(host).toLowerCase();
  return loadAccounts(file).filter((a) => a.hosts.includes(want) && (a.password || sessionFor(a, want)));
}

/** Values that belong to us and may stay readable in evidence. Short numbers are left out: they collide. */
export function ownValues(accounts: Account[]): string[] {
  const out = new Set<string>();
  for (const a of accounts) for (const v of Object.values(a.fields)) if (v.length >= 5) out.add(v.toLowerCase());
  return [...out];
}

/** Replace {{A.password}} style placeholders, escaped for the kind of body they are put in. */
export function fillPlaceholders(text: string, accounts: Account[], host: string, how: "form" | "json" | "plain"): { text: string; error?: string } {
  let error: string | undefined;
  const filled = String(text).replace(/\{\{\s*(\w+)\.(\w+)\s*\}\}/g, (all, name: string, field: string) => {
    const a = accounts.find((x) => x.name === name);
    if (!a) return all;
    if (!a.hosts.includes(host.toLowerCase())) {
      error = `account ${name} belongs to ${a.hosts.join(", ")}; its details are never sent to ${host}`;
      return all;
    }
    const v = (field === "password" ? a.password : a.fields[field]) || sessionFor(a, host)?.tokens[field];
    if (v === undefined) {
      error = `account ${name} has no field "${field}"`;
      return all;
    }
    if (how === "form") return encodeURIComponent(v);
    if (how === "json") return JSON.stringify(v).slice(1, -1);
    return v;
  });
  return { text: filled, error };
}

export interface Cookie {
  name: string;
  value: string;
  domain: string;
  hostOnly: boolean;
  path: string;
}

const g = globalThis as typeof globalThis & { __PI_BUGHUNT_JARS__?: Map<string, Cookie[]>; __PI_BUGHUNT_SEEDED__?: Set<string> };
const jars: Map<string, Cookie[]> = (g.__PI_BUGHUNT_JARS__ ??= new Map<string, Cookie[]>());
const seeded: Set<string> = (g.__PI_BUGHUNT_SEEDED__ ??= new Set<string>());

export function storeCookies(jarKey: string, url: string, setCookie: string[]): string[] {
  const u = new URL(url);
  const jar = jars.get(jarKey) ?? [];
  const names: string[] = [];
  for (const line of setCookie) {
    const [pair, ...attrs] = line.split(";");
    const eq = pair.indexOf("=");
    if (eq < 1) continue;
    const c: Cookie = { name: pair.slice(0, eq).trim(), value: pair.slice(eq + 1).trim(), domain: u.hostname, hostOnly: true, path: "/" };
    let gone = c.value === "";
    for (const at of attrs) {
      const [k, ...rest] = at.trim().split("=");
      const v = rest.join("=").trim();
      const key = k.toLowerCase();
      if (key === "domain" && v) {
        const d = v.replace(/^\./, "").toLowerCase();
        if (u.hostname === d || u.hostname.endsWith(`.${d}`)) {
          c.domain = d;
          c.hostOnly = false;
        }
      } else if (key === "path" && v.startsWith("/")) c.path = v;
      else if (key === "max-age" && Number(v) <= 0) gone = true;
      else if (key === "expires" && Date.parse(v) < Date.now()) gone = true;
    }
    const i = jar.findIndex((x) => x.name === c.name && x.domain === c.domain && x.path === c.path);
    if (i >= 0) jar.splice(i, 1);
    if (!gone) {
      jar.push(c);
      names.push(c.name);
    }
  }
  jars.set(jarKey, jar);
  return names;
}

export function cookieHeader(jarKey: string, url: string): string {
  const u = new URL(url);
  return (jars.get(jarKey) ?? [])
    .filter((c) => (c.hostOnly ? u.hostname === c.domain : u.hostname === c.domain || u.hostname.endsWith(`.${c.domain}`)) && u.pathname.startsWith(c.path))
    .map((c) => `${c.name}=${c.value}`)
    .join("; ");
}

/** The cookies kept for an account, to hand them to its browser. */
export function jarCookies(jarKey: string): Cookie[] {
  return [...(jars.get(jarKey) ?? [])];
}

/** Take over the cookies of an account's browser: it also knows those set by scripts. */
export function setJar(jarKey: string, cookies: Cookie[]): void {
  jars.set(jarKey, cookies);
}

export function clearJars(): void {
  jars.clear();
  seeded.clear();
}

import type { DatabaseSync } from "node:sqlite";
import { isStaticFile, SIGNED_PREFIX } from "./routes.ts";
import { insertCells, listCells, listFeatures, listHosts, type FeatureRow, type HostRow } from "./ledger.ts";

export interface BugClass {
  id: string;
  name: string;
  skill: string;
  /** Base weight for matrix ranking (0-100). */
  weight: number;
}

/**
 * Bug classes above Low only. Rate limits, username/email enumeration,
 * blind/DNS-only SSRF, DoS, CVSS <= 3.9, version/banner disclosure, open redirect alone,
 * missing cookie flags/CSP, third-party services and non-critical dev/test issues are
 * never dispatched.
 */
export const BUG_CLASSES: BugClass[] = [
  { id: "idor", name: "IDOR/BOLA", skill: "hunt-idor", weight: 100 },
  { id: "bfla", name: "BFLA", skill: "hunt-idor", weight: 92 },
  { id: "auth-bypass", name: "auth bypass", skill: "hunt-auth-bypass", weight: 96 },
  { id: "ato", name: "ATO", skill: "hunt-ato", weight: 94 },
  { id: "business-logic", name: "business logic", skill: "hunt-business-logic", weight: 88 },
  { id: "race-condition", name: "race conditions", skill: "hunt-race-condition", weight: 84 },
  { id: "ssrf", name: "SSRF", skill: "hunt-ssrf", weight: 86 },
  { id: "sqli", name: "SQLi/NoSQLi", skill: "hunt-sqli", weight: 90 },
  { id: "xss", name: "XSS", skill: "hunt-client-side", weight: 66 },
  { id: "file-upload", name: "file upload", skill: "hunt-file-upload", weight: 70 },
  { id: "oauth", name: "OAuth/OIDC", skill: "hunt-oauth", weight: 88 },
  { id: "jwt", name: "JWT", skill: "hunt-auth-bypass", weight: 78 },
  { id: "saml", name: "SAML", skill: "hunt-saml", weight: 82 },
  { id: "graphql", name: "GraphQL", skill: "hunt-graphql", weight: 74 },
  { id: "web-cache", name: "web cache deception/poisoning", skill: "hunt-web-cache", weight: 72 },
  { id: "http-smuggling", name: "HTTP request smuggling", skill: "hunt-http-smuggling", weight: 64 },
  { id: "ssti", name: "SSTI", skill: "hunt-ssti", weight: 76 },
  { id: "cloud-misconfig", name: "cloud/infra misconfig", skill: "hunt-cloud-misconfig", weight: 90 },
  { id: "mobile-app", name: "mobile app", skill: "hunt-android", weight: 68 },
  { id: "desktop-app", name: "desktop program", skill: "hunt-thick-client", weight: 66 },
  { id: "llm-ai", name: "LLM/AI", skill: "hunt-llm-ai", weight: 62 },
];

export const CLASS_BY_ID = new Map(BUG_CLASSES.map((c) => [c.id, c]));

export const NEVER_DISPATCH = [
  "rate limits / throttle bypass",
  "username or email enumeration",
  "blind or DNS-only SSRF",
  "DoS",
  "CVSS <= 3.9",
  "version/banner disclosure",
  "open redirect alone",
  "missing cookie flags / CSP",
  "third-party services",
  "non-critical issues on dev/test instances",
];

export const SKILL_ALIASES: Record<string, string> = {
  idor: "hunt-idor",
  bola: "hunt-idor",
  bfla: "hunt-idor",
  "auth-bypass": "hunt-auth-bypass",
  ato: "hunt-ato",
  "business-logic": "hunt-business-logic",
  "race-condition": "hunt-race-condition",
  race: "hunt-race-condition",
  ssrf: "hunt-ssrf",
  sqli: "hunt-sqli",
  nosqli: "hunt-sqli",
  xss: "hunt-client-side",
  "file-upload": "hunt-file-upload",
  upload: "hunt-file-upload",
  oauth: "hunt-oauth",
  oidc: "hunt-oauth",
  jwt: "hunt-auth-bypass",
  saml: "hunt-saml",
  graphql: "hunt-graphql",
  "web-cache": "hunt-web-cache",
  "cache-poisoning": "hunt-web-cache",
  "cache-deception": "hunt-web-cache",
  "http-smuggling": "hunt-http-smuggling",
  smuggling: "hunt-http-smuggling",
  ssti: "hunt-ssti",
  "cloud-misconfig": "hunt-cloud-misconfig",
  "mobile-app": "hunt-android",
  "llm-ai": "hunt-llm-ai",
};

export function skillForClass(cls: string): string | undefined {
  const key = String(cls ?? "").trim().toLowerCase();
  if (CLASS_BY_ID.has(key)) return CLASS_BY_ID.get(key)!.skill;
  return SKILL_ALIASES[key];
}

type Kind = "signed-in" | "login" | "sso" | "kube-api" | "aws-api-gateway" | "json-api" | "graphql" | "app" | "empty-404" | "no-backend" | "parking" | "unknown";

/** What inferTech() in recon.ts calls a host, or a word in its notes, and the plan that fits it. */
const KIND_RULES: Array<{ kind: Kind; re: RegExp }> = [
  { kind: "kube-api", re: /kubernetes|kube-?api|kind:?\s*"?Status"?.*apiVersion/i },
  { kind: "aws-api-gateway", re: /aws-api-gateway|x-amzn-errortype|forbiddenexception|api gateway/i },
  { kind: "graphql", re: /graphql/i },
  { kind: "parking", re: /parking|parked|godaddy|site not configured/i },
  { kind: "no-backend", re: /aws-elb|awselb|no such service/i },
  { kind: "sso", re: /\b(okta|auth0|onelogin|ping ?identity|entra|adfs|keycloak|saml|openid|single sign-on|sso)\b/i },
  { kind: "login", re: /login|log in|sign ?in|password/i },
  { kind: "json-api", re: /json-api|express-node|swagger|openapi|application\/json|cannot get \/|\bapi\b/i },
  { kind: "empty-404", re: /ms-httpsys|microsoft-httpapi/i },
];
const KINDS = new Set<string>(["login", "sso", "kube-api", "aws-api-gateway", "json-api", "graphql", "app"]);

export function featureKind(f: Pick<FeatureRow, "name" | "about"> & { tech?: string | null; notes?: string | null }): Kind {
  const name = String(f.name ?? "").trim().toLowerCase();
  if (name === "signed-in-app") return "signed-in";
  if (KINDS.has(name)) return name as Kind;
  const text = `${name} ${f.about ?? ""} ${f.tech ?? ""} ${f.notes ?? ""}`;
  for (const r of KIND_RULES) if (r.re.test(text)) return r.kind;
  return name.startsWith("url /") || name.startsWith("js ") ? "app" : "unknown";
}

interface ClassPlan {
  cls: string;
  weight: number;
  hint: (host: string, feature: FeatureRow) => string;
}

/** First step per bug class; the skill of the class has the rest. */
const HINTS: Record<string, string> = {
  idor: "Find a route that takes an object id. As one account of ours, note the id of an object it owns; ask for it as the other account through read, edit, export and download routes. Proof is the first account's value in the second account's answer.",
  bfla: "Read the scripts and API description for administrator routes and call the read-only ones as a normal user or without login. Proof is data or an action that role must not have.",
  "auth-bypass": "Look for pages and API routes that answer without a session, or that trust a header, path form, method or parameter from the client. Compare with a control request. Proof is an answer only a signed-in user should get.",
  ato: "Check password reset, email or phone change, session handling and account linking between our own accounts: a token that leaks, can be guessed, is not bound to its user, or follows the Host header. Proof is one account of ours taking over the other.",
  sqli: "Send a quote, a true/false pair and arithmetic in each parameter and compare with a control. Stop at evidence of the injection and one harmless value such as the database version; do not dump data.",
  xss: "Send a harmless mark, see where it lands, then prove execution with xss_check. Stored script that another user or an administrator sees counts; script in one's own page does not.",
  "business-logic": "Map the steps of invite, role, plan, order or payment and try them out of order, twice, or with changed values on our own objects. Proof is a role, company boundary or amount that must not be possible.",
  "race-condition": "Find a one-time action (code, invite, coupon, limit) on our own objects and check whether the check and the use are separate steps.",
  "file-upload": "Upload harmless files with script types, double endings and path parts in the name. Proof is content that runs on the site's own origin or lands outside its folder.",
  oauth: "Read the authorization request (client_id, redirect_uri, state, nonce, PKCE). Test the redirect_uri allowlist, a missing state and a PKCE downgrade. Send nothing to an identity provider outside the scope.",
  saml: "Check how the service provider treats a changed response: signature removed or moved, a comment inside NameID, wrong audience, replay.",
  jwt: "Decode our own token and test alg none, key confusion, kid and jku, and missing exp or aud checks. Proof is a changed claim that the server accepts.",
  graphql: "List operations from the schema or the scripts, then test each one that takes an id as another account of ours, and mutations as a lower role.",
  ssrf: "Look for parameters that make the server fetch an address (import, webhook, preview, picture, PDF). Proof is an answer from an internal service; a DNS lookup alone does not count.",
  "web-cache": "Ask for a signed-in page with a static-looking ending and read it back without a session; look for unkeyed headers that change a cached answer. Use a cache buster of our own.",
  "http-smuggling": "Only where a front proxy exists: look for a difference in how lengths are read, with the timing probe of rawhttp (HTTP/1.1, then HTTP/2). Proof is a request on another connection of ours that gets the hidden page, or a page the front refuses.",
  ssti: "Send arithmetic in template syntax where text comes back in a page, mail or document. Proof is the computed result, then one harmless property of the engine.",
  "cloud-misconfig": "Look for storage, dashboards, health and configuration pages that answer without login. Proof is content a stranger must not see, one record at most.",
  "llm-ai": "Put an instruction in content another user of ours makes the assistant read. Proof is data or an action of that user reached without their doing.",
};

const hintFor = (cls: string, where: string): string => `${where} ${HINTS[cls] ?? `Test ${cls}.`}`;

const signedInHint = (cls: string, f: FeatureRow): string => {
  const who = f.auth ?? "our accounts";
  switch (cls) {
    case "idor":
      return `Signed-in application on ${f.host} (${who}). As one account, create or find an object of its own (report, export, saved search, message rule) and note its id. As the other account, request the same id through read, edit, export and download routes. Proof is a value of the first account in the second account's answer. With one account only, record BLOCKED: second account.`;
    case "bfla":
      return `Signed-in application on ${f.host} (${who}). Read the menu and scripts for administrator routes and page methods that this role is not shown, and call the read-only ones directly with ids 0, -1 or our own. Proof is data or an action the role must not have.`;
    case "ato":
      return `Signed-in application on ${f.host} (${who}). Check password change, email or phone change, reset links and session handling between our own accounts only. Proof is one account of ours taking over the other.`;
    case "xss":
      return `Signed-in application on ${f.host} (${who}). Look for stored script that crosses accounts: text saved by one account, or sent in without a login, that another account or a company admin sees unescaped. Proof is xss_check as the account that sees it. Script in one's own page only is not a bug.`;
    case "business-logic":
      return `Signed-in application on ${f.host} (${who}). Check invites, role changes and company boundaries with our own accounts: can a member raise its own role, or join or act for the other company?`;
    default:
      return `Signed-in application on ${f.host} (${who}). Test ${cls} on parameters of our own objects.`;
  }
};

const KIND_PLANS: Record<Kind, ClassPlan[]> = {
  "signed-in": ["idor", "bfla", "ato", "business-logic", "sqli", "xss"].map((cls, i) => ({ cls, weight: 100 - i * 3, hint: (_h: string, f: FeatureRow) => signedInHint(cls, f) })),
  "kube-api": plans(["cloud-misconfig", "auth-bypass", "bfla"], (h) => `Kubernetes API server on ${h}. Read only: /version, /api, /apis, /healthz, /metrics once each without login, then what system:anonymous may read. Never change the cluster.`),
  "aws-api-gateway": plans(["auth-bypass", "idor", "bfla", "cloud-misconfig"], (h) => `AWS API Gateway on ${h}. A 403 at / is normal: take routes and stages from scripts and archives, not from guessing.`),
  "json-api": plans(["idor", "bfla", "auth-bypass", "business-logic", "sqli", "ssrf", "jwt", "race-condition"], (h, f) => `API on ${h} (${f.method ?? "GET"} ${f.endpoint ?? "/"}). Take the routes from the client scripts or an API description.`),
  graphql: plans(["graphql", "idor", "bfla", "auth-bypass"], (h, f) => `GraphQL on ${h} (${f.endpoint ?? "/graphql"}).`),
  sso: plans(["oauth", "ato", "auth-bypass", "saml", "jwt"], (h) => `Single sign-on of ${h}.`),
  login: plans(["auth-bypass", "ato", "sqli", "business-logic", "xss"], (h) => `Login page on ${h}.`),
  app: plans(["idor", "auth-bypass", "xss", "sqli", "ssrf", "file-upload"], (h, f) => `${f.method ?? "GET"} ${f.endpoint ?? "/"} on ${h}.`),
  "empty-404": plans(["cloud-misconfig"], (h) => `HTTP.sys 404 on ${h}: one look whether another name or path answers, nothing more.`, 30),
  "no-backend": plans(["cloud-misconfig"], (h) => `Load balancer without a backend on ${h}: one request to see whether that changed, otherwise BLOCKED.`, 25),
  parking: [],
  unknown: plans(["auth-bypass", "cloud-misconfig"], (h) => `Live host ${h}, software not known. Load / once and its scripts, then test what is there.`, 45),
};

function plans(classes: string[], where: (host: string, f: FeatureRow) => string, top = 100): ClassPlan[] {
  return classes.map((cls, i) => ({ cls, weight: top - i * 5, hint: (h, f) => hintFor(cls, where(h, f)) }));
}

function chosenClasses(f: FeatureRow): string[] {
  try {
    const v = JSON.parse(f.classes || "[]") as unknown;
    return Array.isArray(v) ? v.map(String).filter((c) => CLASS_BY_ID.has(c)) : [];
  } catch {
    return [];
  }
}

export interface CellCandidate {
  host: string;
  feature: string;
  cls: string;
  hint: string;
  score: number;
  kind: Kind;
  chosen?: boolean;
}

function hostPriority(h: HostRow): number {
  const text = `${h.host} ${h.tech ?? ""} ${h.notes ?? ""}`.toLowerCase();
  let p = 60;
  if (/kubernetes|kube-api/.test(text)) p = 100;
  else if (/graphql|json-api|express-node|swagger|openapi/.test(text)) p = 94;
  else if (/\b(api|admin|portal|app|account|billing|internal)\b/.test(h.host.replace(/[-.]/g, " "))) p = 88;
  else if (/okta|sso|login|sign ?in/.test(text)) p = 80;
  else if (/ms-httpsys|httpapi/.test(text)) p = 30;
  else if (/awselb|aws-elb|no such service/.test(text)) p = 25;
  else if (/parking|parked|godaddy|site not configured/.test(text)) p = 12;
  // QA/test/stage/dev names count less: programs often pay little for them.
  if (/(^|\.|[-\s])(qa|test\d*|dev|stage|staging|uat|pentest|perftest|lab)([-\s.]|$)/.test(h.host.toLowerCase())) p = Math.round(p * 0.78);
  return p;
}

/** Build ranked cells from live hosts and features; never dispatches excluded classes; caps at maxCells (default 40). */
export function buildMatrix(hosts: HostRow[], features: FeatureRow[], opts: { maxCells?: number; maxPerHost?: number; allowedHost?: (h: string) => boolean; have?: Set<string> } = {}): CellCandidate[] {
  const maxCells = Math.max(1, Math.min(40, opts.maxCells ?? 40));
  const maxPerHost = opts.maxPerHost ?? 8;
  const live = new Map(hosts.filter((h) => h.status === "live").map((h) => [h.host, h]));
  const byHost = new Map<string, FeatureRow[]>();
  for (const f of features) {
    // A file that is only handed out has nothing to test, unless the recon agent saw a reason.
    if (!live.has(f.host) || f.skip || (isStaticFile(f) && !chosenClasses(f).length)) continue;
    if (opts.allowedHost && !opts.allowedHost(f.host)) continue;
    const list = byHost.get(f.host) ?? [];
    list.push(f);
    byHost.set(f.host, list);
  }
  const candidates: CellCandidate[] = [];
  for (const [host, feats] of byHost) {
    const h = live.get(host)!;
    const hp = hostPriority(h);
    const seen = new Set<string>();
    for (const f of feats) {
      const kind = featureKind({ ...f, tech: h.tech, notes: h.notes });
      // Pages the recon agent chose come with the classes that fit them.
      const chosen = chosenClasses(f);
      const list = chosen.length ? plans(chosen, (hst) => `${f.method ?? "GET"} ${f.endpoint ?? "/"} on ${hst}. ${f.about ?? ""}`.trim()) : KIND_PLANS[kind];
      for (const plan of list) {
        if (!CLASS_BY_ID.has(plan.cls)) continue;
        const key = `${host}|${f.name}|${plan.cls}`;
        if (seen.has(key)) continue;
        seen.add(key);
        if (opts.have?.has(key)) continue;
        const score = chosen.length ? Math.round(108 - Math.min(40, f.rank ?? 40) / 2 - (100 - plan.weight)) : Math.round(((kind === "signed-in" ? 110 : hp) * plan.weight) / 100);
        candidates.push({ host, feature: f.name, cls: plan.cls, hint: plan.hint(host, f), score, kind, chosen: chosen.length > 0 });
      }
    }
  }
  candidates.sort((a, b) => b.score - a.score || a.host.localeCompare(b.host) || a.cls.localeCompare(b.cls));
  const out: CellCandidate[] = [];
  const perHost = new Map<string, number>();
  const perHostClass = new Set<string>();
  // First pass: spread across hosts by taking the best remaining cell per host.
  const done = new Set<CellCandidate>();
  while (out.length < maxCells) {
    let picked: CellCandidate | undefined;
    for (const c of candidates) {
      if (done.has(c)) continue;
      if ((perHost.get(c.host) ?? 0) >= maxPerHost) continue;
      // Two chosen pages of a host may get the same class; guessed ones may not.
      if (!c.chosen && perHostClass.has(`${c.host}|${c.cls}`)) continue;
      picked = c;
      break;
    }
    if (!picked) break;
    done.add(picked);
    perHostClass.add(`${picked.host}|${picked.cls}`);
    perHost.set(picked.host, (perHost.get(picked.host) ?? 0) + 1);
    out.push(picked);
    // After picking one for a host, prefer other hosts first so the matrix stays broad.
    const reordered = candidates.filter((c) => !done.has(c) && c.host !== picked!.host);
    const sameHost = candidates.filter((c) => !done.has(c) && c.host === picked!.host);
    // Rotate the same-host candidates to the back for the next picks, preserving score order inside groups.
    reordered.push(...sameHost);
    candidates.length = 0;
    candidates.push(...reordered);
  }
  return out;
}

/** Checks for the signed-in spots that have none yet, the most promising first. */
export function applySignedIn(db: DatabaseSync, runId: number, allowedHost?: (h: string) => boolean): number {
  const have = new Set(listCells(db, runId).map((c) => `${c.host}|${c.feature}|${c.cls}`));
  const spots = listFeatures(db, runId).filter((f) => f.name.startsWith(SIGNED_PREFIX) && chosenClasses(f).length > 0);
  const list = buildMatrix(listHosts(db, runId), spots, { allowedHost, have, maxPerHost: 40 });
  return insertCells(db, runId, list.map((c) => ({ host: c.host, feature: c.feature, cls: c.cls, hint: c.hint }))).length;
}

/** Build the matrix from the ledger and insert queued cells; returns inserted row ids and candidates. */
export function applyMatrix(
  db: DatabaseSync,
  runId: number,
  opts: { maxCells?: number; maxPerHost?: number; allowedHost?: (h: string) => boolean; dryRun?: boolean } = {},
): { inserted: number[]; candidates: CellCandidate[] } {
  const hosts = listHosts(db, runId);
  const features = listFeatures(db, runId);
  const have = new Set(listCells(db, runId).map((c) => `${c.host}|${c.feature}|${c.cls}`));
  const candidates = buildMatrix(hosts, features, { ...opts, have });
  if (opts.dryRun) return { inserted: [], candidates };
  const ids = insertCells(
    db,
    runId,
    candidates.map((c) => ({ host: c.host, feature: c.feature, cls: c.cls, hint: c.hint })),
  );
  return { inserted: ids, candidates };
}

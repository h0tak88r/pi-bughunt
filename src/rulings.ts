/**
 * What the operator decided: the addresses they ruled out, read from their answers, and the answers a
 * worker needs. Only an address that is ruled out without any condition becomes a block in code; the
 * rest is shown to the workers and named to the operator, who can add it with `pi-bughunt forbid`.
 */

export interface Ban {
  /** A host, or * for every host of the run. */
  host: string;
  /** A path and everything below it; / is the whole host. {id}, <id> and * stand for one part. */
  path: string;
  /** Empty: every method. */
  method: string;
}

export interface Rulings {
  bans: Ban[];
  /** Sentences that rule something out under a condition, so code cannot decide. */
  unclear: string[];
}

const METHODS = "GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS";
const NEGATION = /\b(?:do\s+not|don['’]?t|never|must\s+not|mustn['’]?t|should\s+not|shouldn['’]?t|may\s+not|not\s+allowed\s+to|no\s+(?:more\s+|further\s+)?(?:requests?|calls?)\s+to|nothing\s+(?:more\s+|else\s+)?to|(?:stay|keep)\s+away\s+from)\b/gi;
const VERB = "call|request|send|hit|open|visit|touch|use|load|fetch|query|submit|invoke|probe|test|try|run|access|contact|scan|trigger|navigate|go|post|put|get|delete|patch";
const FILLER = `${VERB}|the|any|anything|nothing|a|an|one|single|more|further|requests?|calls?|traffic|endpoints?|urls?|paths?|routes?|pages?|hosts?|apis?|to|on|at|against|again|ever|even|or|and|nor`;
const HOST = "(?:[a-z0-9*](?:[a-z0-9-]*\\.)+[a-z]{2,}|\\d{1,3}(?:\\.\\d{1,3}){3}|localhost)(?::\\d+)?";
const PATH = "\\/(?:<[\\w-]+>|\\{[\\w-]+\\}|[^\\s\"'`,;()<>\\[\\]{}])*";
const TARGET = new RegExp(`^["'\`(<]*((?:https?:\\/\\/)?(${HOST}))?(?:\\s+(?=\\/))?(${PATH})?["'\`)>]*`, "i");
const WORD = new RegExp(`^(?:${FILLER})(?![\\w./-])[\\s,:]*`, "i");
const JOIN = /^\s*(?:,\s*(?:and|or|nor)?|and|or|nor|&)\s+/i;
/** After the address only these may follow before the sentence part ends. */
const TAIL = /^\s*(?:(?:again|ever|at\s+all|any\s?more|please|endpoint|url|path|route|page|host|api)\s*)*(?=$|[.!?;:,\n)]|[-–—]\s|and\s|or\s)/i;
const CONDITION = /\b(?:if|unless|until|except|without|but|only|when|while|once|before|after|other\s+than|more\s+than|instead|for\s+now|yet)\b/i;
const LOCAL_FILE = /^\/(?:Users|home|tmp|private|var|etc|opt)\//;

/** The part of the text a position belongs to: a sentence or a part between semicolons. */
function partAround(text: string, at: number): { start: number; end: number } {
  let start = 0;
  for (const m of text.matchAll(/[.!?](?=\s)|[;\n]/g)) {
    if (m.index < at) start = m.index + 1;
    else return { start, end: m.index };
  }
  return { start, end: text.length };
}

/** Read the addresses an answer rules out. `named` is the host it is about, when that is clear. */
export function readRulings(answer: string, opts: { named?: string; inScope?: (host: string) => boolean } = {}): Rulings {
  const text = String(answer ?? "");
  const out: Rulings = { bans: [], unclear: [] };
  const inScope = opts.inScope ?? (() => true);
  for (const m of text.matchAll(NEGATION)) {
    const { start, end } = partAround(text, m.index);
    const before = text.slice(start, m.index);
    let rest = text.slice(m.index + m[0].length, end).replace(/^[\s,:]+/, "");
    const direct = /\bto$|\bfrom$/i.test(m[0].trim()) && !/allowed/i.test(m[0]);
    let verb = direct;
    let method = "";
    const found: Ban[] = [];
    for (let last = false; ; ) {
      // Only filler words may stand between the verb and the address: "do not test XSS on /x" is about XSS.
      for (let w = WORD.exec(rest); w; w = WORD.exec(rest)) {
        const word = w[0].replace(/[\s,:]+$/, "");
        if (new RegExp(`^(?:${VERB})$`, "i").test(word)) verb = true;
        if (new RegExp(`^(?:${METHODS})$`, "i").test(word)) method = word.toUpperCase();
        rest = rest.slice(w[0].length);
      }
      const t = TARGET.exec(rest);
      const host = t?.[2]?.toLowerCase().replace(/:\d+$/, "");
      const raw = (t?.[3] ?? "").replace(/[.!?:]+$/, "");
      if (!verb || !t || (!host && raw.length < 2) || LOCAL_FILE.test(raw)) {
        last = true;
      } else {
        if (!host || inScope(host)) found.push({ host: host ?? opts.named ?? "*", path: raw.length > 1 ? raw : "/", method });
        rest = rest.slice(t[0].length - ((t[3] ?? "").length - raw.length));
        const j = JOIN.exec(rest);
        // "..., and test /b" may be a new wish, not one more address that is ruled out.
        const wish = j && !/\b(?:or|nor)\b/i.test(j[0]) && new RegExp(`^(?:${VERB})(?![\\w./-])`, "i").test(rest.slice(j[0].length));
        if (!j || wish || !TARGET.exec(rest.slice(j[0].length).replace(WORD, ""))?.[0].match(/[/.]/)) last = true;
        else rest = rest.slice(j[0].length);
      }
      if (last) break;
    }
    if (found.length && TAIL.test(rest) && !CONDITION.test(before) && !CONDITION.test(rest)) {
      for (const b of found) if (!out.bans.some((x) => x.host === b.host && x.path === b.path && x.method === b.method)) out.bans.push(b);
    } else {
      // Something with an address is ruled out, but not plainly.
      const part = text.slice(m.index, end);
      const names = new RegExp(`(?:^|[\\s"'\`(])${PATH}`, "i").exec(part)?.[0].trim() ?? "";
      const host = [...part.matchAll(new RegExp(HOST, "gi"))].some((h) => inScope(h[0].toLowerCase().replace(/:\d+$/, "")));
      const sentence = text.slice(start, end).replace(/\s+/g, " ").trim();
      if (((names.length > 1 && !LOCAL_FILE.test(names)) || host) && !out.unclear.includes(sentence)) out.unclear.push(sentence);
    }
  }
  // "Never send POST /orders; use /orders/review": what the same text works with below it stays open.
  for (const b of out.bans) {
    if (b.path === "/" || b.path.endsWith("$")) continue;
    const below = [...text.matchAll(new RegExp(`${escape(b.path.replace(/\/$/, ""))}\\/[\\w{<-]`, "gi"))];
    if (below.length && !out.bans.some((x) => x !== b && x.path.startsWith(`${b.path.replace(/\/$/, "")}/`))) b.path = `${b.path.replace(/\/$/, "")}$`;
  }
  return out;
}

export function banText(b: Ban): string {
  return `${b.method ? `${b.method} ` : ""}${b.host === "*" ? "" : b.host}${b.path === "/" ? (b.host === "*" ? "every host" : " (the whole host)") : b.path}${b.host === "*" && b.path !== "/" ? " on every host" : ""}`;
}

/** One path the way a server reads it: decoded, without dot parts, double slashes, parameters and case. */
export function plainPath(raw: string): string {
  let p = String(raw ?? "");
  for (let i = 0; i < 4; i++) {
    let next = p;
    try {
      next = decodeURIComponent(p);
    } catch {
      next = p.replace(/%([2-7][0-9a-f])/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
    }
    if (next === p) break;
    p = next;
  }
  const parts: string[] = [];
  for (const s of p.replace(/\\/g, "/").split(/[?#]/)[0].split("/")) {
    const part = s.split(";")[0].trim();
    if (!part || part === ".") continue;
    if (part === "..") parts.pop();
    else parts.push(part.toLowerCase());
  }
  return `/${parts.join("/")}`;
}

const escape = (s: string): string => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&");

/** The source of a pattern for a banned path and everything below it; with a $ at the end only for the path itself. */
export function banPattern(path: string): string {
  const exact = /\$$/.test(path.split(/[?#]/)[0]);
  const p = path.split(/[?#]/)[0].replace(/\$$/, "");
  const parts = p.split("/").filter(Boolean).map((s) => (/^(?:<[\w-]+>|\{[\w-]+\}|:[\w-]+)$/.test(s) ? "[^/]+" : plainPath(s).slice(1).split("*").map(escape).join("[^/]*")));
  return parts.length ? `/${parts.join("/")}${exact ? "$" : "(?:/|$)"}` : "/";
}

/** Does this address fall under the ban? Without a method only a ban on every method counts. */
export function isBanned(b: Ban, url: URL, hostMatches: (host: string, rule: string) => boolean, method?: string): boolean {
  if (b.host !== "*" && !hostMatches(url.hostname, b.host)) return false;
  if (b.method && (!method || (b.method !== method && !(b.method === "GET" && method === "HEAD")))) return false;
  if (!new RegExp(`^${banPattern(b.path)}`, "i").test(plainPath(url.pathname))) return false;
  const query = b.path.includes("?") ? new URLSearchParams(b.path.slice(b.path.indexOf("?") + 1)) : undefined;
  return !query || [...query].every(([k, v]) => url.searchParams.getAll(k).some((x) => !v || x.toLowerCase() === v.toLowerCase()));
}

/** What the operator is told after an answer. */
export function rulingsText(r: Rulings): string {
  return [
    r.bans.length ? `Blocked from now on for every check: ${r.bans.map(banText).join("; ")}. To take it back: pi-bughunt forbid` : "",
    ...r.unclear.map((u) => `Shown to the workers, but not blocked in code because it has a condition or no plain address: "${u.slice(0, 200)}". To block an address: pi-bughunt forbid [HOST]/path`),
  ]
    .filter(Boolean)
    .join("\n");
}

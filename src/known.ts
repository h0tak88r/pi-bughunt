import type { DatabaseSync } from "node:sqlite";
import { endpointsIn, normalEndpoint } from "./notes.ts";

/** Bugs that AutoAR already has for the program, with the endpoints they are about. */
export interface KnownRow {
  id: number;
  program: string;
  host: string;
  cls: string;
  title: string;
  status: string;
  severity: string;
  endpoints: string;
  mentions: string;
}

export interface KnownMatch {
  row: KnownRow;
  endpoint: string;
  /** false: the endpoint is only mentioned in the notes, or the bug class differs. */
  sure: boolean;
}

const FAMILY: Array<[string, RegExp]> = [
  ["access", /idor|bola|bfla|auth|access|privilege|disclosure|exposure|missing|bypass|ato|takeover|session|jwt|oauth|saml|enum/i],
  ["injection", /sqli|sql|nosql|ssti|rce|command|xxe|template/i],
  ["ssrf", /ssrf/i],
  ["xss", /xss|cross-site scripting|html injection/i],
  ["cache", /cache|smuggl/i],
];

export function family(cls: string): string {
  const s = String(cls ?? "");
  for (const [name, re] of FAMILY.slice(1)) if (re.test(s)) return name;
  return FAMILY[0][1].test(s) ? "access" : "";
}

export function saveKnown(db: DatabaseSync, program: string, items: Array<Record<string, any>>): number {
  const put = db.prepare(
    "INSERT INTO known_findings (id, program, host, cls, title, status, severity, endpoints, mentions) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET host=excluded.host, cls=excluded.cls, title=excluded.title, status=excluded.status, severity=excluded.severity, endpoints=excluded.endpoints, mentions=excluded.mentions",
  );
  let n = 0;
  for (const f of items) {
    const id = Number(f.id);
    if (!id || /pi-bughunt run #/.test(String(f.notes ?? ""))) continue;
    const main = new Set(endpointsIn(String(f.title ?? "")));
    try {
      const p = normalEndpoint(new URL(String(f.matched_at ?? "")).pathname);
      if (p !== "/") main.add(p);
    } catch {
      /* no url */
    }
    const mentions = endpointsIn(String(f.notes ?? ""), 30).filter((e) => !main.has(e));
    put.run(id, program, String(f.host ?? "").toLowerCase(), String(f.template_id || f.title || "").slice(0, 200), String(f.title ?? "").slice(0, 300), String(f.status ?? ""), String(f.severity ?? ""), JSON.stringify([...main]), JSON.stringify(mentions));
    n++;
  }
  return n;
}

export function listKnown(db: DatabaseSync, program: string): KnownRow[] {
  return db.prepare("SELECT * FROM known_findings WHERE program = ? ORDER BY id DESC").all(program) as unknown as KnownRow[];
}

function apex(host: string): string {
  return host.split(".").slice(-2).join(".");
}

function list(json: string): string[] {
  try {
    return JSON.parse(json) as string[];
  } catch {
    return [];
  }
}

/** Known bugs on the same endpoint. Hosts of one domain run the same code, so the domain is enough. */
export function matchKnown(db: DatabaseSync, program: string, host: string, cls: string, endpoints: string[]): KnownMatch[] {
  const out: KnownMatch[] = [];
  const mine = family(cls);
  for (const row of listKnown(db, program)) {
    if (apex(row.host) !== apex(host)) continue;
    const main = list(row.endpoints);
    const hit = endpoints.find((e) => main.includes(e));
    const theirs = family(`${row.cls} ${row.title}`);
    const same = !mine || !theirs || mine === theirs;
    if (hit) out.push({ row, endpoint: hit, sure: same });
    else {
      const m = endpoints.find((e) => list(row.mentions).includes(e));
      if (m) out.push({ row, endpoint: m, sure: false });
    }
  }
  return out.sort((a, b) => Number(b.sure) - Number(a.sure));
}

/** Lines for a prompt: what is already known on this domain. */
export function knownLines(db: DatabaseSync, program: string, host: string, max = 20): string[] {
  return listKnown(db, program)
    .filter((r) => !host || apex(r.host) === apex(host))
    .slice(0, max)
    .map((r) => `- AutoAR ${r.id} (${r.status}) ${r.host}: ${r.title.slice(0, 180)}${list(r.endpoints).length ? ` [${list(r.endpoints).slice(0, 4).join(", ")}]` : ""}`);
}

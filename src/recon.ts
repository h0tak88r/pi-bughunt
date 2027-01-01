import { banPattern } from "./rulings.ts";
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { sendRequest } from "./request.ts";
import { checkHost, runWithCellContext, type ScopeConfig } from "./scope.ts";
import { expandHome, researchHeader, settings } from "./settings.ts";

export interface FoundHost {
  host: string;
  ip?: string | null;
  status: "live" | "blocked" | "dead";
  tech: string;
  notes: string;
}

export interface FoundFeature {
  host: string;
  name: string;
  endpoint: string;
  method: string;
  auth: string;
  about: string;
}

/** One word for what a host runs, from its headers, title and first page. matrix.ts plans by it. */
export function inferTech(text: string): string {
  const t = text.toLowerCase();
  if (/kubernetes|kube-|"kind":\s*"status"/.test(t)) return "kubernetes-api";
  if (/x-amzn-errortype|x-amz-apigw-id|api gateway/.test(t)) return "aws-api-gateway";
  if (/no such service|awselb\/.*404/.test(t)) return "aws-elb";
  if (/microsoft-httpapi/.test(t)) return "ms-httpsys";
  if (/domain is parked|parking|godaddy|site not configured/.test(t)) return "parking";
  if (/graphql|graphiql/.test(t)) return "graphql";
  if (/okta|auth0|onelogin|keycloak|adfs|samlrequest|openid-connect/.test(t)) return "sso";
  if (/type="?password|<title>[^<]*(?:log ?in|sign ?in)/.test(t)) return "login";
  if (/swagger|openapi|cannot get \/|content-type: application\/json/.test(t)) return "json-api";
  if (/wp-content|wordpress/.test(t)) return "wordpress";
  if (/nginx/.test(t)) return "nginx";
  return "";
}

/** Domains to look below: `*.example.com` -> `example.com`, exact hosts stay exact. */
export function reconRootsFromScope(scope: ScopeConfig | null): string[] {
  const roots: string[] = [];
  for (const raw of scope?.in_scope ?? []) {
    let r = String(raw ?? "").trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split("/")[0];
    if (r.startsWith("*.")) r = r.slice(2);
    if (!r || r.includes("*")) continue;
    if (!roots.includes(r)) roots.push(r);
  }
  return roots;
}

/** Hosts or addresses, one per line; # starts a comment. */
export function readHostsFile(file: string): { hosts: string[]; urls: string[] } {
  const hosts = new Set<string>();
  const urls: string[] = [];
  for (const raw of fs.readFileSync(expandHome(file), "utf8").split(/\r?\n/)) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) continue;
    if (/^https?:\/\//i.test(line)) {
      try {
        hosts.add(new URL(line).hostname.toLowerCase());
        urls.push(line);
      } catch {
        /* not an address */
      }
    } else if (/^[a-z0-9.-]+$/i.test(line)) hosts.add(line.toLowerCase());
  }
  return { hosts: [...hosts], urls };
}

/** Hosts the scope names one by one, without a wildcard. */
export function exactHosts(scope: ScopeConfig): string[] {
  return (scope.in_scope ?? []).filter((r) => !r.includes("*")).map((r) => r.replace(/^https?:\/\//, "").split("/")[0].toLowerCase());
}

/** One GET / per host (at the address you listed, if it has a port of its own), through the same checks and spacing as every other request. */
async function runInTurns<T>(items: T[], width: number, job: (item: T) => Promise<unknown>): Promise<void> {
  const queue = [...items];
  await Promise.all(Array.from({ length: width }, async () => {
    for (let item = queue.shift(); item !== undefined; item = queue.shift()) await job(item);
  }));
}

export async function probeHosts(hosts: string[], scope: ScopeConfig, o: { runDir: string; urls?: string[]; log?: (line: string) => void }): Promise<{ hosts: FoundHost[]; features: FoundFeature[] }> {
  const out: FoundHost[] = [];
  const features: FoundFeature[] = [];
  const evidenceDir = path.join(o.runDir, "recon");
  fs.mkdirSync(evidenceDir, { recursive: true });
  const scopeFile = path.join(evidenceDir, "scope.json");
  fs.writeFileSync(scopeFile, JSON.stringify({ ...scope, max_requests: 2 }), { mode: 0o600 });
  const todo = hosts.filter((h) => checkHost(h, scope).allowed);
  // Five hosts at a time: a whole program at once looks like an attack.
  await runInTurns(todo, 5, (host) =>
      runWithCellContext({ scopeFile, evidenceDir, cellId: `recon-${host}`, worker: true }, async () => {
        const listed = (o.urls ?? []).map((u) => new URL(u)).find((u) => u.hostname.toLowerCase() === host && u.port);
        let base = listed?.origin ?? `https://${host}`;
        let r = await sendRequest({ url: `${base}/`, timeout_ms: 10_000 }, evidenceDir);
        if (!r.ok && !listed) r = await sendRequest({ url: `${(base = `http://${host}`)}/`, timeout_ms: 10_000 }, evidenceDir);
        if (!r.ok) {
          out.push({ host, status: "blocked", tech: "", notes: `no answer: ${r.error}` });
          return;
        }
        const head = Object.entries(r.headers).filter(([k]) => /^(server|x-|location|www-auth|content-type)/.test(k)).map(([k, v]) => `${k}: ${v}`).join("\n");
        const title = /<title[^>]*>([^<]{0,120})/i.exec(r.body)?.[1]?.trim() ?? "";
        const tech = inferTech(`${head}\n${r.body.slice(0, 60_000)}`);
        const notes = `${listed ? base : base.split(":")[0]} GET / = ${r.status}${title ? `, title "${title}"` : ""}${r.headers.server ? `, server ${r.headers.server}` : ""}${r.headers.location ? `, to ${r.headers.location.slice(0, 120)}` : ""}`;
        out.push({ host, status: "live", tech, notes });
        features.push({ host, name: "root", endpoint: "/", method: "GET", auth: "anonymous", about: `${tech ? `${tech}; ` : ""}${notes}` });
        const links = [...r.body.matchAll(/(?:href|src|action)=["']?([^"'#\s>]+)/gi)].flatMap((m) => {
          try {
            return [new URL(m[1], `${base}/`).href];
          } catch {
            return [];
          }
        });
        features.push(...featuresFromUrls(links.filter((u) => !/\.(?:css|png|jpe?g|svg|ico|woff2?|gif|webp)(?:\?|$)/i.test(u)), scope, "the first page"));
      }),
  );
  o.log?.(`probe: ${out.filter((h) => h.status === "live").length} of ${out.length} hosts answer`);
  return { hosts: out, features };
}

/** Runs on this machine, or over ssh when the settings name another one (recon.ssh). */
export function shell(command: string, timeoutMs: number): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  const { ssh, ssh_key } = settings().recon ?? {};
  const [bin, args] = ssh
    ? ["ssh", [...(ssh_key ? ["-i", expandHome(ssh_key)] : []), "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "--", ssh, command]]
    : ["/bin/sh", ["-c", command]];
  return new Promise((resolve) => {
    execFile(bin as string, args as string[], { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => resolve({ ok: !err, stdout: String(stdout ?? ""), stderr: String(stderr || err?.message || "") }));
  });
}

export const sq = (s: string): string => `'${s.replace(/'/g, "'\\''")}'`;
export const HOSTNAME = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/;

/** Which recon tools are there. httpx is also the name of a Python program, so look closer. */
export async function toolInventory(): Promise<{ reachable: boolean; tools: Record<string, boolean>; error?: string }> {
  const r = await shell(`for t in subfinder katana waybackurls; do command -v $t >/dev/null 2>&1 && echo $t=yes || echo $t=no; done; httpx -version 2>&1 | grep -qi "current version" && echo httpx=yes || echo httpx=no`, 20_000);
  const tools: Record<string, boolean> = {};
  for (const m of r.stdout.matchAll(/^(\w+)=(yes|no)$/gm)) tools[m[1]] = m[2] === "yes";
  return { reachable: r.ok, tools, error: r.ok ? undefined : r.stderr.trim().slice(0, 200) };
}

export function featuresFromUrls(urls: string[], scope: ScopeConfig | null | undefined, source: string): FoundFeature[] {
  const features: FoundFeature[] = [];
  const seen = new Set<string>();
  const perHost = new Map<string, number>();
  for (const raw of urls) {
    let u: URL;
    try {
      u = new URL(String(raw ?? "").trim());
    } catch {
      continue;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") continue;
    const host = u.hostname.toLowerCase();
    if (scope && !checkHost(host, scope).allowed) continue;
    if (!/^[a-z0-9.-]+$/.test(host)) continue;
    const endpoint = u.pathname.replace(/\/{2,}/g, "/").slice(0, 200) || "/";
    if (endpoint === "/") continue;
    const key = `${host}${endpoint}`;
    const params = [...new Set(u.searchParams.keys())].slice(0, 12).join(", ");
    if (seen.has(key) || (perHost.get(host) ?? 0) >= 12) continue;
    seen.add(key);
    perHost.set(host, (perHost.get(host) ?? 0) + 1);
    features.push({
      host,
      name: `url ${endpoint}`.slice(0, 80),
      endpoint,
      method: "GET",
      auth: "unknown (from passive/active url recon)",
      about: `${source} found ${u.origin}${endpoint}${params ? ` with the parameters ${params}` : ""}`,
    });
  }
  return features;
}

/** Keeps the crawler away from what the operator ruled out. It only sends GET. */
export function crawlSkips(scope: ScopeConfig): string {
  return (scope.forbidden ?? [])
    .filter((b) => (!b.method || b.method === "GET") && b.path !== "/")
    .map((b) => ` -cos ${sq(`(?i)^https?://${b.host === "*" ? "[^/]+" : `${b.host.replace(/[.]/g, "\\.").replaceAll("*", "[^/]*")}(:\\d+)?`}${banPattern(b.path.split(/[?#]/)[0]).replace("(?:/|$)", "([/?#]|$)").replace(/\$$/, "/?([?#]|$)")}`)}`)
    .join("");
}

/** subfinder, httpx, katana and waybackurls, each only when installed. Every host passes the scope before a request. */
export async function toolRecon(roots: string[], scope: ScopeConfig, log: (line: string) => void = () => {}): Promise<{ hosts: FoundHost[]; features: FoundFeature[]; errors: string[] }> {
  const hosts: FoundHost[] = [];
  const errors: string[] = [];
  const inv = await toolInventory();
  if (!inv.reachable) return { hosts, features: [], errors: [`recon tools: ${inv.error}`] };
  const missing = Object.entries(inv.tools).filter(([, have]) => !have).map(([t]) => t);
  if (missing.length) errors.push(`not installed: ${missing.join(", ")}`);
  const header = sq(`${researchHeader().name}: ${researchHeader().value}`);
  const names = new Set(roots.filter((r) => HOSTNAME.test(r)));
  if (inv.tools.subfinder) {
    for (const root of [...names]) {
      const r = await shell(`subfinder -d ${sq(root)} -silent | head -500`, 180_000);
      if (!r.ok) errors.push(`subfinder ${root}: ${r.stderr.trim().slice(0, 120)}`);
      for (const h of r.stdout.toLowerCase().split(/\s+/)) if (HOSTNAME.test(h)) names.add(h);
    }
  }
  const allowed = [...names].filter((h) => checkHost(h, scope).allowed).slice(0, 150);
  log(`tools: ${names.size} names, ${allowed.length} in scope`);
  if (inv.tools.httpx && allowed.length) {
    const r = await shell(`printf '%s\\n' ${allowed.map(sq).join(" ")} | httpx -silent -threads 1 -rate-limit 1 -timeout 8 -status-code -title -server -tech-detect -H ${header} -json`, 20_000 + allowed.length * 5000);
    if (!r.ok) errors.push(`httpx: ${r.stderr.trim().slice(0, 120)}`);
    for (const line of r.stdout.split(/\r?\n/)) {
      try {
        const j = JSON.parse(line) as Record<string, unknown>;
        const host = String(j.input ?? j.host ?? "").toLowerCase();
        if (!checkHost(host, scope).allowed) continue;
        const tech = Array.isArray(j.tech) ? j.tech.join(",") : "";
        const notes = `GET / = ${j.status_code ?? "-"}, title "${String(j.title ?? "")}", server ${String(j.webserver ?? "-")}${tech ? `, ${tech}` : ""}`;
        hosts.push({ host, status: Number(j.status_code) > 0 ? "live" : "blocked", tech: inferTech(notes) || tech, notes });
      } catch {
        /* not a result line */
      }
    }
  }
  const live = hosts.filter((h) => h.status === "live").map((h) => h.host);
  const urls: string[] = [];
  const take = (text: string) => urls.push(...text.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l)));
  if (inv.tools.katana && live.length) {
    const r = await shell(`printf '%s\\n' ${live.slice(0, 5).map((h) => sq(`https://${h}/`)).join(" ")} | katana -silent -d 2 -rl 1 -c 1 -p 1 -timeout 8 -ct 90s -fs fqdn${crawlSkips(scope)} -H ${header} | head -300`, 150_000);
    if (!r.ok) errors.push(`katana: ${r.stderr.trim().slice(0, 120)}`);
    take(r.stdout);
  }
  if (inv.tools.waybackurls) for (const root of roots.filter((r) => HOSTNAME.test(r)).slice(0, 3)) take((await shell(`waybackurls ${sq(root)} | head -300`, 60_000)).stdout);
  const features = [...live.map((host) => ({ host, name: "root", endpoint: "/", method: "GET", auth: "anonymous", about: hosts.find((h) => h.host === host)!.notes })), ...featuresFromUrls(urls, scope, "katana/waybackurls")];
  return { hosts, features, errors };
}

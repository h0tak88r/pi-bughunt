import type { DatabaseSync } from "node:sqlite";
import { checkHost, normalizeHost, type ScopeConfig } from "./scope.ts";
import { listFeatures, listHosts, upsertFeature, upsertHost, type HostRow } from "./ledger.ts";
import { inferTech } from "./recon.ts";
import { autoarMcpClient, type McpClient } from "./autoar.ts";

/** Raw corpus responses for one root domain (as returned by the AutoAR `corpus` tool, or fixtures). */
export interface RawRootCorpus {
  root: string;
  /** action=subdomains, live=false: {subdomains:[...],total} */
  subdomains?: unknown;
  /** action=subdomains, live=true: {subdomains:[{subdomain,http_status,https_status,is_live,techs,source,...}],total} */
  live?: unknown;
  /** action=search, tab=subdomains, q=root_domain==<root>: {items:[...],total,next_offset} */
  searchSubdomains?: unknown;
  /** action=search, tab=endpoints, q=root_domain==<root>: merged items (or {items:[...]}) */
  endpoints?: unknown;
  /** action=search, tab=js, q=root_domain==<root>: merged items (or {items:[...]}) */
  js?: unknown;
  /** action=search, tab=ports, q=root_domain==<root>: merged items (or {items:[...]}) */
  ports?: unknown;
}

export interface AsmPlannedHost {
  host: string;
  ip: string | null;
  status: "live" | "blocked";
  /** True when the corpus actually carried live/status evidence; false = keep the existing row's status on merge. */
  statusKnown: boolean;
  tech: string | null;
  notes: string;
  source: string;
}

export interface AsmPlannedFeature {
  host: string;
  name: string;
  endpoint: string;
  method: string;
  auth: string;
  about: string | null;
}

export interface AsmRootStats {
  root: string;
  subdomains: number;
  live: number;
  endpoints: number;
  js: number;
  ports: number;
  hostsKept: number;
  hostsDropped: number;
  endpointsKept: number;
  endpointsDropped: number;
  jsKept: number;
  jsDropped: number;
  features: number;
}

export interface AsmPlan {
  roots: string[];
  hosts: AsmPlannedHost[];
  features: AsmPlannedFeature[];
  perRoot: AsmRootStats[];
  droppedHosts: string[];
  droppedRows: number;
  duplicateFeatures: number;
}

function asRecord(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

function listOf(json: unknown, keys: string[]): unknown[] {
  if (Array.isArray(json)) return json;
  const o = asRecord(json);
  if (!o) return [];
  for (const k of keys) {
    if (Array.isArray(o[k])) return o[k] as unknown[];
  }
  return [];
}

function rowsOf(json: unknown, keys: string[]): Array<Record<string, unknown>> {
  if (Array.isArray(json)) return json.filter((x) => asRecord(x)) as Array<Record<string, unknown>>;
  const o = asRecord(json);
  if (!o) return [];
  for (const k of keys) {
    if (Array.isArray(o[k])) return (o[k] as unknown[]).filter((x) => asRecord(x)) as Array<Record<string, unknown>>;
  }
  return [];
}

function hostnameOfUrl(raw: unknown): string {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  try {
    return normalizeHost(new URL(s).hostname);
  } catch {
    return "";
  }
}

function rowHost(item: Record<string, unknown>): string {
  const direct = item.host ?? item.subdomain ?? item.domain;
  if (direct && String(direct).trim()) return normalizeHost(String(direct));
  for (const k of ["url", "http_url", "https_url"]) {
    const h = hostnameOfUrl(item[k]);
    if (h) return h;
  }
  return "";
}

/** Group name for an endpoint path: first two non-numeric segments joined by `/` (e.g. `api/Search`). */
export function featureGroupFromPath(rawPath: string): string {
  const clean = String(rawPath ?? "").split("?")[0].split("#")[0];
  const segs = clean
    .split("/")
    .map((s) => s.trim())
    .filter(Boolean)
    .filter((s) => !/^\d+$/.test(s));
  if (!segs.length) return "root";
  return segs.slice(0, 2).join("/").slice(0, 80);
}

function paramsAbout(item: Record<string, unknown>): string | null {
  const params = Array.isArray(item.params) ? item.params : [];
  if (!params.length) return null;
  const parts: string[] = [];
  for (const p of params) {
    if (typeof p === "string") {
      if (p.trim()) parts.push(p.trim());
      continue;
    }
    const o = asRecord(p);
    if (!o) continue;
    const name = String(o.name ?? o.param ?? "").trim();
    const loc = String(o.location ?? o.in ?? "").trim();
    if (name) parts.push(loc ? `${name}(${loc})` : name);
  }
  return parts.length ? `params: ${parts.join(", ")}`.slice(0, 400) : null;
}

interface HostAcc {
  host: string;
  ip: string | null;
  statusKnown: boolean;
  live: boolean;
  tech: string;
  source: string;
}

/** Merge a raw subdomain/endpoint/js/port row's live + tech + ip metadata into an accumulator. */
function absorbHost(accs: Map<string, HostAcc>, item: Record<string, unknown>, fallbackSource: string): HostAcc | undefined {
  const host = rowHost(item);
  if (!host || !/^[a-z0-9.-]+$/.test(host)) return undefined;
  const acc: HostAcc = accs.get(host) ?? { host, ip: null, statusKnown: false, live: false, tech: "", source: "" };
  accs.set(host, acc);
  const src = String(item.source ?? "").trim();
  if (src && (!acc.source || acc.source === fallbackSource)) acc.source = src;
  else if (!acc.source) acc.source = fallbackSource;
  const ip = String(item.ip ?? "").trim();
  if (ip && !acc.ip) acc.ip = ip;
  // live:true rows carry an explicit is_live boolean; search rows carry live/status. Only positive evidence counts as known.
  const explicitLiveBool = typeof item.is_live === "boolean";
  const liveFlag = item.is_live === true || item.live === true;
  const httpS = Number(item.http_status ?? 0);
  const httpsS = Number(item.https_status ?? 0);
  const statusS = Number(item.status ?? 0);
  const positive = liveFlag || httpS > 0 || httpsS > 0 || (statusS > 0 && statusS < 600);
  if (explicitLiveBool || positive) {
    acc.statusKnown = true;
    acc.live = liveFlag || httpS > 0 || httpsS > 0 || (statusS >= 200 && statusS < 600);
  }
  const rawTech = item.techs ?? item.tech;
  const tech = Array.isArray(rawTech) ? rawTech.map((t) => String(t)).join(",") : String(rawTech ?? "");
  if (tech.trim() && !acc.tech) acc.tech = tech.trim();
  return acc;
}

function rootForHost(host: string, roots: string[]): string | undefined {
  let best: string | undefined;
  for (const r of roots) {
    if (host === r || host.endsWith(`.${r}`)) {
      if (!best || r.length > best.length) best = r;
    }
  }
  return best;
}

/**
 * Parse AutoAR corpus responses (one per root) into planned hosts + features.
 * Every hostname passes checkHost(host, scope); out-of-scope rows are dropped and counted.
 * Pure function (no DB, no network) so selftest can run it on fixtures.
 */
export function parseAsmCorpus(rawList: RawRootCorpus[], scope: ScopeConfig | null): AsmPlan {
  const roots = rawList.map((r) => r.root);
  const perRoot: AsmRootStats[] = rawList.map((r) => ({
    root: r.root,
    subdomains: 0,
    live: 0,
    endpoints: 0,
    js: 0,
    ports: 0,
    hostsKept: 0,
    hostsDropped: 0,
    endpointsKept: 0,
    endpointsDropped: 0,
    jsKept: 0,
    jsDropped: 0,
    features: 0,
  }));
  const perRootByRoot = new Map(perRoot.map((s) => [s.root, s]));
  const droppedHostSet = new Set<string>();
  let droppedRows = 0;

  const plannedHosts: AsmPlannedHost[] = [];
  const plannedFeatures: AsmPlannedFeature[] = [];
  const seenFeatureKeys = new Set<string>();
  let duplicateFeatures = 0;

  for (let idx = 0; idx < rawList.length; idx++) {
    const raw = rawList[idx];
    const stats = perRoot[idx];
    const accs = new Map<string, HostAcc>();

    // 1. Plain subdomain names (action=subdomains, live=false).
    const subRows = listOf(raw.subdomains, ["subdomains"]);
    for (const entry of subRows) {
      const name = typeof entry === "string" ? entry : rowHost(asRecord(entry) ?? {});
      const host = normalizeHost(name);
      if (!host) continue;
      stats.subdomains++;
      if (!accs.has(host)) accs.set(host, { host, ip: null, statusKnown: false, live: false, tech: "", source: "subdomains" });
    }

    // 2. Live subdomain rows (action=subdomains, live=true) -> status/tech/source.
    const liveRows = rowsOf(raw.live, ["subdomains"]);
    for (const row of liveRows) {
      stats.live++;
      absorbHost(accs, row, "subdomains");
    }

    // 3. Search-tab subdomain rows (rich rows: ip/live/tech/status).
    const searchSubRows = rowsOf(raw.searchSubdomains, ["items"]);
    for (const row of searchSubRows) absorbHost(accs, row, "subdomains");

    // 4. Endpoints.
    const endpointRows = rowsOf(raw.endpoints, ["items"]);
    stats.endpoints = endpointRows.length;
    for (const item of endpointRows) {
      const host = rowHost(item);
      if (!host) continue;
      const decision = checkHost(host, scope);
      if (!decision.allowed) {
        stats.endpointsDropped++;
        droppedRows++;
        if (decision.host) droppedHostSet.add(decision.host);
        continue;
      }
      stats.endpointsKept++;
      const acc = absorbHost(accs, item, "endpoints");
      if (acc && acc.host === host) accs.set(host, acc);
      const pathRaw = String(item.path ?? "").trim();
      let endpoint = pathRaw;
      if (!endpoint) {
        try {
          endpoint = new URL(String(item.url ?? "")).pathname;
        } catch {
          endpoint = "";
        }
      }
      endpoint = endpoint.replace(/\/{2,}/g, "/").split("?")[0].slice(0, 300) || "/";
      const name = featureGroupFromPath(endpoint);
      const method = String(item.method ?? "GET").trim().toUpperCase() || "GET";
      const key = `${host}|${name}|${endpoint}`;
      if (seenFeatureKeys.has(key)) {
        duplicateFeatures++;
        continue;
      }
      seenFeatureKeys.add(key);
      plannedFeatures.push({
        host,
        name,
        endpoint,
        method,
        auth: "unknown",
        about: paramsAbout(item),
      });
      const owner = rootForHost(host, roots);
      if (owner && perRootByRoot.get(owner)) perRootByRoot.get(owner)!.features++;
    }

    // 5. JS files -> feature rows under name `js`.
    const jsRows = rowsOf(raw.js, ["items"]);
    stats.js = jsRows.length;
    for (const item of jsRows) {
      const host = rowHost(item);
      if (!host) continue;
      const decision = checkHost(host, scope);
      if (!decision.allowed) {
        stats.jsDropped++;
        droppedRows++;
        if (decision.host) droppedHostSet.add(decision.host);
        continue;
      }
      stats.jsKept++;
      const acc = absorbHost(accs, item, "js");
      if (acc && acc.host === host) accs.set(host, acc);
      const pathRaw = String(item.path ?? "").trim();
      let endpoint = pathRaw;
      if (!endpoint) {
        try {
          endpoint = new URL(String(item.url ?? "")).pathname;
        } catch {
          endpoint = "";
        }
      }
      endpoint = endpoint.replace(/\/{2,}/g, "/").split("?")[0].slice(0, 300) || "/";
      const key = `${host}|js|${endpoint}`;
      if (seenFeatureKeys.has(key)) {
        duplicateFeatures++;
        continue;
      }
      seenFeatureKeys.add(key);
      plannedFeatures.push({
        host,
        name: "js",
        endpoint,
        method: "GET",
        auth: "unknown",
        about: `js asset ${String(item.url ?? endpoint).slice(0, 240)}`,
      });
      const owner = rootForHost(host, roots);
      if (owner && perRootByRoot.get(owner)) perRootByRoot.get(owner)!.features++;
    }

    // 6. Ports (ip/host enrichment).
    const portRows = rowsOf(raw.ports, ["items"]);
    stats.ports = portRows.length;
    for (const row of portRows) absorbHost(accs, row, "ports");

    // 7. Apply scope filter to every collected hostname.
    for (const acc of accs.values()) {
      const decision = checkHost(acc.host, scope);
      if (!decision.allowed) {
        stats.hostsDropped++;
        droppedHostSet.add(decision.host || acc.host);
        continue;
      }
      stats.hostsKept++;
      const techFromCorpus = acc.tech || inferTech(`asm corpus ${acc.source}`);
      const status: "live" | "blocked" = acc.statusKnown ? (acc.live ? "live" : "blocked") : "blocked";
      plannedHosts.push({
        host: acc.host,
        ip: acc.ip,
        status,
        statusKnown: acc.statusKnown,
        tech: techFromCorpus || null,
        notes: `asm corpus ${acc.source || "subdomains"}`,
        source: acc.source || "subdomains",
      });
    }
  }

  // Stable ordering for deterministic output/tests.
  plannedHosts.sort((a, b) => a.host.localeCompare(b.host));
  plannedFeatures.sort((a, b) => a.host.localeCompare(b.host) || a.name.localeCompare(b.name) || a.endpoint.localeCompare(b.endpoint));
  const droppedHosts = [...droppedHostSet].sort();
  return {
    roots,
    hosts: plannedHosts,
    features: plannedFeatures,
    perRoot,
    droppedHosts,
    droppedRows,
    duplicateFeatures,
  };
}

export interface AsmApplyResult {
  hostsAdded: number;
  hostsUpdated: number;
  hostsLive: number;
  hostsBlocked: number;
  featuresAdded: number;
  featuresUpdated: number;
}

/** Read-only preview of what applyAsmPlan would change (for --dry-run). */
export function previewAsmApply(db: DatabaseSync, runId: number, plan: AsmPlan): AsmApplyResult {
  const existingHosts = new Map(listHosts(db, runId).map((h) => [h.host, h]));
  const existingFeat = new Set(listFeatures(db, runId).map((f) => `${f.host}|${f.name}|${f.endpoint ?? ""}|${f.method ?? ""}`));
  const out: AsmApplyResult = { hostsAdded: 0, hostsUpdated: 0, hostsLive: 0, hostsBlocked: 0, featuresAdded: 0, featuresUpdated: 0 };
  for (const h of plan.hosts) {
    const prev = existingHosts.get(h.host);
    if (prev) out.hostsUpdated++;
    else out.hostsAdded++;
    const status = h.statusKnown ? h.status : (prev?.status ?? h.status);
    if (status === "live") out.hostsLive++;
    else out.hostsBlocked++;
  }
  for (const f of plan.features) {
    const key = `${f.host}|${f.name}|${f.endpoint ?? ""}|${f.method ?? ""}`;
    if (existingFeat.has(key)) out.featuresUpdated++;
    else {
      out.featuresAdded++;
      existingFeat.add(key);
    }
  }
  return out;
}

/** Upsert planned ASM hosts + features. Idempotent: repeat runs update existing rows, never duplicate. */
export function applyAsmPlan(db: DatabaseSync, runId: number, plan: AsmPlan): AsmApplyResult {
  const existingHosts = new Map(listHosts(db, runId).map((h) => [h.host, h]));
  const existingFeat = new Set(listFeatures(db, runId).map((f) => `${f.host}|${f.name}|${f.endpoint ?? ""}|${f.method ?? ""}`));
  const out: AsmApplyResult = { hostsAdded: 0, hostsUpdated: 0, hostsLive: 0, hostsBlocked: 0, featuresAdded: 0, featuresUpdated: 0 };
  for (const h of plan.hosts) {
    const prev: HostRow | undefined = existingHosts.get(h.host);
    const status = h.statusKnown ? h.status : (prev?.status ?? h.status);
    upsertHost(db, runId, {
      host: h.host,
      ip: h.ip ?? prev?.ip ?? null,
      status,
      tech: h.tech ?? prev?.tech ?? null,
      notes: h.notes,
    });
    if (prev) out.hostsUpdated++;
    else out.hostsAdded++;
    if (status === "live") out.hostsLive++;
    else out.hostsBlocked++;
    existingHosts.set(h.host, {
      run_id: runId,
      host: h.host,
      ip: h.ip ?? prev?.ip ?? null,
      status,
      tech: h.tech ?? prev?.tech ?? null,
      notes: h.notes,
    });
  }
  for (const f of plan.features) {
    const key = `${f.host}|${f.name}|${f.endpoint ?? ""}|${f.method ?? ""}`;
    if (existingFeat.has(key)) out.featuresUpdated++;
    else {
      out.featuresAdded++;
      existingFeat.add(key);
    }
    upsertFeature(db, runId, f);
  }
  return out;
}

// ---------------------------------------------------------------------------
// AutoAR MCP corpus fetching (read-only; bearer token never logged).
// ---------------------------------------------------------------------------

async function corpusSubdomains(client: McpClient, domain: string, live: boolean): Promise<unknown[]> {
  const all: unknown[] = [];
  let offset = 0;
  const limit = 500;
  for (let page = 0; page < 40; page++) {
    const { json } = await client.call("corpus", {
      action: "subdomains",
      domain,
      live,
      limit,
      offset,
    });
    const rows = listOf(json, ["subdomains"]);
    all.push(...rows);
    const total = Number((asRecord(json)?.total as number | undefined) ?? 0);
    if (!rows.length || (total > 0 && all.length >= total) || rows.length < limit) break;
    offset += rows.length;
  }
  return all;
}

async function corpusSearch(client: McpClient, tab: string, q: string, maxPages = 100): Promise<Array<Record<string, unknown>>> {
  const all: Array<Record<string, unknown>> = [];
  let offset = 0;
  const limit = 200;
  for (let page = 0; page < maxPages; page++) {
    const { json } = await client.call("corpus", { action: "search", tab, q, limit, offset });
    const o = asRecord(json);
    const items = rowsOf(json, ["items"]);
    all.push(...items);
    const total = Number((o?.total as number | undefined) ?? 0);
    if (!items.length) break;
    const next = Number(o?.next_offset);
    if (total > 0 && all.length >= total) break;
    if (Number.isFinite(next) && next > offset) offset = next;
    else if (items.length < limit) break;
    else offset = all.length;
  }
  return all;
}

/** Pull subdomains (plain + live + rich search rows), endpoints, js and ports for each root. Read-only. */
export async function fetchAsmCorpus(roots: string[], log: (line: string) => void = () => {}): Promise<RawRootCorpus[]> {
  if (!roots.length) return [];
  const client = autoarMcpClient();
  const out: RawRootCorpus[] = [];
  try {
    await client.open();
    for (const root of roots) {
      const subdomains = await corpusSubdomains(client, root, false);
      const live = await corpusSubdomains(client, root, true);
      const searchSubdomains = await corpusSearch(client, "subdomains", `root_domain==${root}`, 50);
      const endpoints = await corpusSearch(client, "endpoints", `root_domain==${root}`, 200);
      const js = await corpusSearch(client, "js", `root_domain==${root}`, 100);
      let ports: Array<Record<string, unknown>> = [];
      try {
        ports = await corpusSearch(client, "ports", `root_domain==${root}`, 50);
      } catch {
        /* ports tab is optional */
      }
      log(`asm corpus ${root}: subdomains=${subdomains.length} live=${live.length} endpoints=${endpoints.length} js=${js.length} ports=${ports.length}`);
      out.push({ root, subdomains, live, searchSubdomains, endpoints, js, ports });
    }
  } finally {
    await client.close();
  }
  return out;
}

import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { openDb } from "./ledger.ts";
import { currentDbPath, loadScope } from "./scope.ts";
import { expandHome, settings, VERSION } from "./settings.ts";
import { refuseSpend } from "./spend.ts";

/**
 * MCP servers the operator already has: the workers may use them.
 *
 * Servers are read from opencode's config (~/.config/opencode/opencode.json, `mcp.servers`) and from
 * Claude Code's (~/.claude.json, `mcpServers`), plus any files in settings.mcp.files. Secrets written as
 * "{file:~/path}" are read at call time and never logged. Nothing is sent to a server the operator did
 * not configure here.
 */
export interface ServerDef {
  name: string;
  transport: "stdio" | "http";
  source: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
}

interface ToolDef {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

const SECRET = /\{file:([^}]+)\}/g;

function secretValue(value: string): string {
  return value.replace(SECRET, (_m, p: string) => {
    try {
      return fs.readFileSync(expandHome(p.trim()), "utf8").trim();
    } catch {
      return "";
    }
  });
}

function resolveMap(m: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!m) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(m)) out[k] = secretValue(String(v));
  return out;
}

function defaultFiles(): string[] {
  return [path.join(os.homedir(), ".config", "opencode", "opencode.json"), path.join(os.homedir(), ".claude.json")];
}

function fromOpencode(file: string, raw: any): ServerDef[] {
  const servers = raw?.mcp?.servers ?? {};
  const out: ServerDef[] = [];
  for (const [name, v] of Object.entries<any>(servers)) {
    if (!v || v.enabled === false) continue;
    if (v.type === "local" && Array.isArray(v.command) && v.command.length) {
      out.push({ name, transport: "stdio", source: file, command: String(v.command[0]), args: v.command.slice(1).map(String), env: resolveMap(v.environment ?? v.env) });
    } else if ((v.type === "remote" || v.type === "http" || v.type === "sse") && v.url) {
      out.push({ name, transport: "http", source: file, url: String(v.url), headers: resolveMap(v.headers) });
    }
  }
  return out;
}

function fromClaude(file: string, raw: any): ServerDef[] {
  const servers = raw?.mcpServers ?? {};
  const out: ServerDef[] = [];
  for (const [name, v] of Object.entries<any>(servers)) {
    if (!v) continue;
    if (v.command) {
      out.push({ name, transport: "stdio", source: file, command: String(v.command), args: Array.isArray(v.args) ? v.args.map(String) : [], env: resolveMap(v.env) });
    } else if (v.url) {
      out.push({ name, transport: "http", source: file, url: String(v.url), headers: resolveMap(v.headers) });
    }
  }
  return out;
}

/** Every MCP server the operator has configured, read fresh (the configs change often). */
export function loadMcpServers(): Map<string, ServerDef> {
  const files = [...(settings().mcp?.files ?? []).map(expandHome), ...defaultFiles()];
  const map = new Map<string, ServerDef>();
  for (const file of files) {
    let raw: unknown;
    try {
      raw = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch {
      continue;
    }
    const found = path.basename(file) === "opencode.json" ? fromOpencode(file, raw) : fromClaude(file, raw);
    for (const s of found) map.set(s.name, s);
  }
  const off = new Set((settings().mcp?.deny ?? []).map((x) => x.toLowerCase()));
  const only = settings().mcp?.allow?.length ? new Set(settings().mcp.allow.map((x) => x.toLowerCase())) : undefined;
  for (const name of [...map.keys()]) {
    const l = name.toLowerCase();
    if (off.has(l) || (only && !only.has(l))) map.delete(name);
  }
  return map;
}

function textOf(content: unknown): string {
  const list = Array.isArray(content) ? (content as Array<{ type?: string; text?: string; mimeType?: string; data?: string; resource?: { text?: string } }>) : [];
  return list
    .map((c) => {
      if (c?.type === "text") return String(c.text ?? "");
      if (c?.type === "resource" && c.resource?.text) return String(c.resource.text);
      if (c?.type === "image") return `[image ${c.mimeType ?? ""}]`;
      return "";
    })
    .filter(Boolean)
    .join("\n");
}

class StdioClient {
  def: ServerDef;
  proc: ChildProcess;
  buffer = "";
  nextId = 0;
  waiting = new Map<number, { ok: (v: any) => void; no: (e: Error) => void }>();
  ready = false;
  opening: Promise<void> | undefined;
  n = 0;
  lastUsed = Date.now();
  dead = false;
  stderr = "";

  constructor(def: ServerDef) {
    this.def = def;
    this.proc = spawn(def.command!, def.args ?? [], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, ...(def.env ?? {}) },
    });
    this.proc.stdin!.on("error", () => {});
    this.proc.stdout!.on("data", (d: Buffer) => this.onData(d.toString()));
    this.proc.stderr!.on("data", (d: Buffer) => {
      if (this.stderr.length < 4000) this.stderr += d.toString();
    });
    this.proc.once("exit", () => {
      this.dead = true;
      for (const w of this.waiting.values()) w.no(new Error(`${def.name} exited`));
      this.waiting.clear();
    });
    this.proc.once("error", (e) => {
      this.dead = true;
      for (const w of this.waiting.values()) w.no(e as Error);
      this.waiting.clear();
    });
  }

  private onData(chunk: string): void {
    this.buffer += chunk;
    for (;;) {
      // Content-Length framing (older servers) or newline-delimited JSON.
      if (/^content-length:/i.test(this.buffer)) {
        const head = this.buffer.indexOf("\r\n\r\n");
        if (head < 0) return;
        const len = Number(/content-length:\s*(\d+)/i.exec(this.buffer.slice(0, head))?.[1] ?? 0);
        if (this.buffer.length < head + 4 + len) return;
        const body = this.buffer.slice(head + 4, head + 4 + len);
        this.buffer = this.buffer.slice(head + 4 + len);
        this.dispatch(body);
        continue;
      }
      const nl = this.buffer.indexOf("\n");
      if (nl < 0) return;
      const line = this.buffer.slice(0, nl).trim();
      this.buffer = this.buffer.slice(nl + 1);
      if (line) this.dispatch(line);
    }
  }

  private dispatch(line: string): void {
    let m: any;
    try {
      m = JSON.parse(line);
    } catch {
      return;
    }
    if (m?.id !== undefined && this.waiting.has(m.id)) {
      const w = this.waiting.get(m.id)!;
      this.waiting.delete(m.id);
      if (m.error) w.no(new Error(String(m.error?.message ?? "MCP error")));
      else w.ok(m.result);
    }
  }

  request(method: string, params: Record<string, unknown> = {}, ms = 30_000): Promise<any> {
    if (this.dead) return Promise.reject(new Error(`${this.def.name} is not running`));
    return new Promise((ok, no) => {
      const id = ++this.n;
      const t = setTimeout(() => {
        this.waiting.delete(id);
        no(new Error(`${this.def.name}: ${method} timed out`));
      }, ms);
      this.waiting.set(id, {
        ok: (v) => (clearTimeout(t), ok(v)),
        no: (e) => (clearTimeout(t), no(e)),
      });
      this.proc.stdin!.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  notify(method: string, params: Record<string, unknown> = {}): void {
    if (this.dead) return;
    this.proc.stdin!.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  }

  async open(): Promise<void> {
    await this.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "pi-bughunt", version: VERSION } });
    this.notify("notifications/initialized");
    this.ready = true;
  }

  async call(name: string, args: Record<string, unknown>): Promise<{ text: string; json: unknown }> {
    if (!this.ready) await (this.opening ??= this.open().finally(() => (this.opening = undefined)));
    this.lastUsed = Date.now();
    const r = await this.request("tools/call", { name, arguments: args }, 120_000);
    const text = textOf(r?.content);
    if (r?.isError) throw new Error(text.slice(0, 400) || `${name} failed`);
    return { text, json: jsonIn(text) || r?.structuredContent || null };
  }

  async list(): Promise<ToolDef[]> {
    if (!this.ready) await (this.opening ??= this.open().finally(() => (this.opening = undefined)));
    this.lastUsed = Date.now();
    const out: ToolDef[] = [];
    let cursor: string | undefined;
    for (let i = 0; i < 5; i++) {
      const r = await this.request("tools/list", cursor ? { cursor } : {});
      out.push(...((r?.tools ?? []) as ToolDef[]));
      cursor = r?.nextCursor;
      if (!cursor) break;
    }
    return out;
  }

  kill(): void {
    this.dead = true;
    for (const w of this.waiting.values()) w.no(new Error(`${this.def.name} was stopped`));
    this.waiting.clear();
    try {
      this.proc.kill("SIGTERM");
    } catch {
      /* ignore */
    }
    // A helper the server started can hold these pipes open after it ends; that must not keep us alive.
    this.proc.stdin?.destroy();
    this.proc.stdout?.destroy();
    this.proc.stderr?.destroy();
    this.proc.unref();
  }
}

class HttpClient {
  def: ServerDef;
  session: string | undefined;
  ready = false;
  opening: Promise<void> | undefined;
  tools: ToolDef[] = [];
  dead = false;
  lastUsed = Date.now();

  constructor(def: ServerDef) {
    this.def = def;
  }

  async post(message: Record<string, unknown>, ms = 30_000): Promise<Record<string, unknown> | null> {
    const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json, text/event-stream", ...(this.def.headers ?? {}) };
    if (this.session) headers["mcp-session-id"] = this.session;
    const r = await fetch(this.def.url!, { method: "POST", headers, body: JSON.stringify(message), signal: AbortSignal.timeout(ms) });
    this.session = r.headers.get("mcp-session-id") ?? this.session;
    const text = await r.text();
    if (!r.ok) throw new Error(`${this.def.name} answered ${r.status}`);
    if (message.id === undefined) return null;
    if ((r.headers.get("content-type") ?? "").includes("event-stream")) {
      let found: Record<string, unknown> | undefined;
      for (const line of text.split(/\r?\n/)) {
        if (!line.startsWith("data:")) continue;
        try {
          const m = JSON.parse(line.slice(5)) as Record<string, unknown>;
          if (m.id === message.id) found = m;
        } catch {
          /* ignore */
        }
      }
      return found ?? null;
    }
    return JSON.parse(text) as Record<string, unknown>;
  }

  async open(): Promise<void> {
    this.session = undefined;
    await this.post({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "pi-bughunt", version: VERSION } } });
    await this.post({ jsonrpc: "2.0", method: "notifications/initialized" });
    this.ready = true;
  }

  async call(name: string, args: Record<string, unknown>): Promise<{ text: string; json: unknown }> {
    if (!this.ready) await (this.opening ??= this.open().finally(() => (this.opening = undefined)));
    this.lastUsed = Date.now();
    let r = await this.post({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name, arguments: args } }, 120_000);
    if ((r as any)?.error) {
      await this.open();
      r = await this.post({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name, arguments: args } }, 120_000);
    }
    const err = (r as any)?.error as { message?: string } | undefined;
    if (err) throw new Error(String(err.message ?? "MCP error"));
    const result = (r?.result ?? {}) as Record<string, unknown>;
    const text = textOf(result.content);
    if (result.isError) throw new Error(text.slice(0, 400) || `${name} failed`);
    return { text, json: jsonIn(text) || result.structuredContent || null };
  }

  async list(): Promise<ToolDef[]> {
    if (!this.ready) await (this.opening ??= this.open().finally(() => (this.opening = undefined)));
    this.lastUsed = Date.now();
    const r = await this.post({ jsonrpc: "2.0", id: ++this.id, method: "tools/list", params: {} }).catch(() => null);
    if ((r as any)?.error) await this.open();
    const r2 = (r as any)?.result ? r : await this.post({ jsonrpc: "2.0", id: ++this.id, method: "tools/list", params: {} });
    return (((r2 as any)?.result?.tools ?? []) as ToolDef[]) ?? [];
  }

  id = 10;
  kill(): void {
    this.dead = true;
  }
}

export function jsonIn(text: string): unknown {
  const s = String(text ?? "").trim();
  for (const m of String(text).matchAll(/^[ \t]*[[{]/gm)) {
    try {
      return JSON.parse(String(text).slice(m.index as number));
    } catch {
      /* next */
    }
  }
  if (/^[[{]/.test(s)) {
    try {
      return JSON.parse(s);
    } catch {
      /* ignore */
    }
  }
  return null;
}

type Client = StdioClient | HttpClient;

const g = globalThis as typeof globalThis & { __PI_BUGHUNT_MCP__?: Map<string, Client> };
const pool: Map<string, Client> = (g.__PI_BUGHUNT_MCP__ ??= new Map());

if (!(g as any).__PI_BUGHUNT_MCP_HOOK__) {
  (g as any).__PI_BUGHUNT_MCP_HOOK__ = true;
  process.once("exit", () => {
    for (const c of pool.values()) c.kill();
  });
}

function client(def: ServerDef): Client {
  const have = pool.get(def.name);
  if (have && !have.dead) return have;
  const c = def.transport === "stdio" ? new StdioClient(def) : new HttpClient(def);
  pool.set(def.name, c);
  return c;
}

export interface McpInfo {
  name: string;
  transport: string;
  source: string;
  command?: string;
}

export function mcpServers(): McpInfo[] {
  return [...loadMcpServers().values()].map((d) => ({ name: d.name, transport: d.transport, source: d.source, command: d.command ? [d.command, ...(d.args ?? [])].join(" ") : d.url }));
}

export async function mcpTools(server: string): Promise<ToolDef[]> {
  const def = loadMcpServers().get(server);
  if (!def) throw new Error(`no MCP server named "${server}"; have: ${[...loadMcpServers().keys()].join(", ") || "none"}`);
  return client(def).list();
}

export async function mcpCall(server: string, tool: string, args: Record<string, unknown>): Promise<{ text: string; json: unknown }> {
  const def = loadMcpServers().get(server);
  if (!def) throw new Error(`no MCP server named "${server}"; have: ${[...loadMcpServers().keys()].join(", ") || "none"}`);
  // Checked here and nowhere else, so no agent, script or recon step gets around it.
  const s = loadScope();
  const no = refuseSpend(s?.run_id ? openDb(currentDbPath()) : undefined, s?.run_id, server, tool, args);
  if (no) throw new Error(`REFUSED: ${no}`);
  return client(def).call(tool, args);
}

/** Stop every server. A command calls this at its end: a running server keeps the process from exiting. */
export function killMcp(): void {
  for (const c of pool.values()) c.kill();
  pool.clear();
}

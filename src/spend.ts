import type { DatabaseSync } from "node:sqlite";
import { addBlocker, listBlockers } from "./ledger.ts";

/**
 * What a tool call may cost. MCP servers are shared by all agents, and some of them buy things or speak for the
 * operator. This is checked in code on every call, whatever a prompt says:
 *  - spends: takes money or paid credit. Refused until the operator allows that one tool, for a number of calls.
 *  - speaks: files, answers, sends or deletes something in the operator's name. Never for an agent.
 *  - metered: a lookup service with a monthly allowance. Free to use up to a cap per run.
 */
export type Cost = "free" | "spends" | "speaks" | "metered";

const READS = /^(?:get|list|read|search|fetch|check|status|show|find|lookup|query|quote|count|describe|view|estimate|price|prices|pricing|balance|help|info|me|ping|analyze|triage|presubmit)(?:_|$)|_(?:history|pricing|prices|price|balance|balances|status|info|list|quote|overview|positions|lookup|detail|results)$/;
const WRITES = /^(?:set|add|create|update|edit|modify|manage|delete|remove|cancel|order|buy|send|submit|post|write|put|reset|run|start|stop|renew)_|_(?:and_)?(?:replace|delete|remove|send|submit|update)(?:_|$)/;
const SPENDS = /(?:^|_)(?:buy|purchase|order|orders|checkout|pay|payment|subscribe|renew|renewal|topup|deposit|withdraw|withdrawal|transfer|trade|swap|redeem|rent|charge|refund|bid|stake|borrow|repay|solve|provision)(?:_|$)/;
/** Said or done for good in somebody's name, on any server. */
const SPEAKS = /(?:^|_)(?:submit|send|post|publish|comment|reply|delete|remove)(?:_|$)/;
/** Money is what these are about: only plain reading is free. */
const MONEY_SERVERS = /^(?:sms1001|tempnumber|2captcha|binance\w*|bybit|helium10|hostinger|aws-mcp|open-suite|stripe|paypal|namecheap|cloudflare|digitalocean|vultr)$/i;
/** The operator's own desktop and browser, with their sign-ins and saved cards. Our browser tool does this work, checked. */
const HANDS = /^(?:mac-computer-use|computer-use|browse|interceptor|hermes-chrome|claude-in-chrome|control-chrome)$/i;
/** These hold the operator's accounts with other people, or send requests past our scope check: only plain reading is free. */
const VOICE_SERVERS = /^(?:asm|autoar|hackerone|h1-brain|bugcrowd|yeswehack|intigriti|hackadvisor-scope|discord|slack|telegram|notion|gitbook|google-workspace[\w-]*|gmail|github|linear|jira)$/i;
/** Tools there that are named after what they show. */
const SHELVES = /^(?:corpus|programs|cves|found_secrets|captured_traffic|knowledge_pack|graph|submissions|report_templates|hunt_runs|hunt_traffic|finding_files|scope_check|blind_xss|notifications|announcements)$/;
const METERED = /^(?:tavily|shodan|censys|securitytrails|exa|serpapi|firecrawl)$/i;
export const METERED_CAP = 300;

export function costOf(server: string, tool: string, args: Record<string, unknown> = {}): Cost {
  const t = tool.replace(/([a-z])([A-Z])/g, "$1_$2").replace(/-/g, "_").toLowerCase();
  // One tool can do several things: then its action says which.
  const action = String(args.action ?? args.operation ?? args.op ?? "").replace(/-/g, "_").toLowerCase();
  const reads = (READS.test(t) || (VOICE_SERVERS.test(server) && SHELVES.test(t))) && !WRITES.test(t) && (!action || (READS.test(action) && !WRITES.test(action)));
  // "get a number" buys one.
  if (MONEY_SERVERS.test(server)) return reads && !/^(?:get|find|request)_(?:a_|new_)?(?:number|phone|proxy|esim)$/.test(t) ? "free" : "spends";
  if (HANDS.test(server)) return "spends";
  if (VOICE_SERVERS.test(server)) return reads ? "free" : SPENDS.test(t) ? "spends" : "speaks";
  if (!reads && (SPEAKS.test(t) || SPEAKS.test(action))) return "speaks";
  if (!reads && (SPENDS.test(t) || SPENDS.test(action))) return "spends";
  return METERED.test(server) ? "metered" : "free";
}

function table(db: DatabaseSync): void {
  db.exec("CREATE TABLE IF NOT EXISTS spends (run_id INTEGER NOT NULL, what TEXT NOT NULL, allowed INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (run_id, what))");
}

export interface SpendRow {
  what: string;
  allowed: number;
  used: number;
}

export function listSpends(db: DatabaseSync, runId: number): SpendRow[] {
  table(db);
  return db.prepare("SELECT what, allowed, used FROM spends WHERE run_id = ? ORDER BY what").all(runId) as unknown as SpendRow[];
}

/** The operator's yes: this tool, this many more calls, in this run. */
export function allowSpend(db: DatabaseSync, runId: number, what: string, times: number): void {
  table(db);
  db.prepare("INSERT INTO spends (run_id, what, allowed) VALUES (?, ?, ?) ON CONFLICT (run_id, what) DO UPDATE SET allowed = used + ?").run(runId, what, times, times);
}

export function forbidSpend(db: DatabaseSync, runId: number, what: string): boolean {
  table(db);
  return Number(db.prepare("UPDATE spends SET allowed = used WHERE run_id = ? AND what = ?").run(runId, what).changes) > 0;
}

export const SPEND_KIND = "spend";
/** The tool a question about money is about. */
export const spendAsked = (question: string): string | undefined => /^May a worker use ([\w.-]+)\?/.exec(question)?.[1];

/**
 * Before a call: undefined when it may go out, else why not. A call that costs money uses up one of the calls the
 * operator allowed; when there is none, the operator is asked once.
 */
export function refuseSpend(db: DatabaseSync | undefined, runId: number | undefined, server: string, tool: string, args: Record<string, unknown> = {}): string | undefined {
  const cost = costOf(server, tool, args);
  if (cost === "free") return undefined;
  const what = `${server}.${tool}`;
  if (cost === "speaks") return `${what} acts in the operator's name or sends requests past this run's scope check. No agent does that: use your own tools, or write in your answer what should be done`;
  if (!db || !runId) return cost === "metered" ? undefined : `${what} can cost money, and there is no run to ask the operator in`;
  table(db);
  if (cost === "metered") {
    const key = `${server}.*`;
    db.prepare("INSERT OR IGNORE INTO spends (run_id, what, allowed) VALUES (?, ?, ?)").run(runId, key, METERED_CAP);
    const ok = Number(db.prepare("UPDATE spends SET used = used + 1 WHERE run_id = ? AND what = ? AND used < allowed").run(runId, key).changes);
    return ok ? undefined : `${server} has a monthly allowance, and this run has used its share of it. Go on without it; the operator can give more with: pi-bughunt spend allow ${key} 300`;
  }
  if (Number(db.prepare("UPDATE spends SET used = used + 1 WHERE run_id = ? AND what = ? AND used < allowed").run(runId, what).changes)) return undefined;
  const asked = listBlockers(db, runId).some((b) => spendAsked(b.question) === what);
  if (!asked) addBlocker(db, { run_id: runId, kind: SPEND_KIND, question: `May a worker use ${what}? It costs money or paid credit, or has your own browser or desktop in its hands. "yes" allows one call, "yes 3" three, "no" none.`, status: "open", answer: null });
  return `${what} can cost the operator money, so it needs their yes. ${asked ? "They were asked already" : "They have been asked"}. Go on without it, or end with BLOCKED and NEED: ${what}`;
}

/** An answer to such a question. Only a plain yes allows anything. */
export function takeSpendAnswer(db: DatabaseSync, runId: number, question: string, answer: string): string | undefined {
  const what = spendAsked(question);
  if (!what) return undefined;
  const m = /^\s*(?:yes|y|ok|okay|allow)\b[\s,:]*(\d{1,2})?\s*(?:times?|calls?)?\s*[.!]?\s*$/i.exec(answer);
  if (!m) {
    forbidSpend(db, runId, what);
    return `${what} stays refused`;
  }
  const times = Math.max(1, Number(m[1] ?? 1));
  allowSpend(db, runId, what, times);
  return `${what} is allowed ${times === 1 ? "once" : `${times} times`} in this run`;
}

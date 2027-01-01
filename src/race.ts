import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";
import { prepareRequest, type RequestParams } from "./request.ts";
import { evidenceDirFor, noteHostResult, reserveRequest } from "./scope.ts";

/**
 * A few copies of one request that arrive at the same moment, to see whether a limit holds: a coupon
 * used twice, a balance spent twice. Only as an account of ours, at most ten at once, twice per check.
 * Each copy counts against the cap of the check. Everything but the last byte is sent first, so the
 * copies finish together.
 */
export const RACE_MAX = 10;
export const RACES_PER_CHECK = 2;
const ANSWER_MAX = 64_000;

interface Answer {
  status: number;
  headers: Record<string, string>;
  body: string;
  ms: number;
  error?: string;
}

function dechunk(raw: string): string {
  let out = "";
  let at = 0;
  for (;;) {
    const nl = raw.indexOf("\r\n", at);
    const n = nl < 0 ? NaN : parseInt(raw.slice(at, nl), 16);
    if (!(n > 0)) return out;
    out += raw.slice(nl + 2, nl + 2 + n);
    at = nl + 2 + n + 2;
  }
}

export function parseAnswer(raw: Buffer, ms: number): Answer {
  const text = raw.toString("latin1");
  const cut = text.indexOf("\r\n\r\n");
  const lines = text.slice(0, cut < 0 ? undefined : cut).split("\r\n");
  const status = Number(/^HTTP\/1\.\d (\d{3})/.exec(lines[0])?.[1] ?? 0);
  const headers: Record<string, string> = {};
  for (const l of lines.slice(1)) {
    const c = l.indexOf(":");
    if (c > 0) headers[l.slice(0, c).toLowerCase()] = l.slice(c + 1).trim();
  }
  const rest = cut < 0 ? "" : text.slice(cut + 4);
  const body = Buffer.from(/chunked/i.test(headers["transfer-encoding"] ?? "") ? dechunk(rest) : rest, "latin1").toString("utf8");
  return { status, headers, body, ms, ...(status ? {} : { error: "no HTTP answer" }) };
}

/** Send `count` copies together. Exported for the selftest. */
export async function burst(url: URL, method: string, headers: Record<string, string>, body: string | undefined, count: number, timeoutMs = 20_000): Promise<Answer[]> {
  const data = Buffer.from(body ?? "", "utf8");
  const skip = /^(?:host|content-length|connection|transfer-encoding|accept-encoding)$/i;
  if (Object.entries(headers).some(([k, v]) => /[\r\n]/.test(k + v))) throw new Error("a header holds a line break");
  const host = Object.entries(headers).find(([k]) => /^host$/i.test(k))?.[1] ?? url.host;
  const head = [`${method} ${url.pathname}${url.search} HTTP/1.1`, `Host: ${host}`, ...Object.entries(headers).filter(([k]) => !skip.test(k)).map(([k, v]) => `${k}: ${v}`), ...(data.length || !/^(?:GET|HEAD)$/.test(method) ? [`Content-Length: ${data.length}`] : []), "Connection: close", "", ""].join("\r\n");
  const all = Buffer.concat([Buffer.from(head, "utf8"), data]);
  const secure = url.protocol === "https:";
  const port = Number(url.port) || (secure ? 443 : 80);
  const name = url.hostname.replace(/^\[|\]$/g, "");
  const open = (): Promise<net.Socket> =>
    new Promise((resolve, reject) => {
      const s = secure ? tls.connect({ host: name, port, servername: net.isIP(name) ? undefined : name, ALPNProtocols: ["http/1.1"] }) : net.connect({ host: name, port });
      s.setNoDelay(true);
      s.setTimeout(timeoutMs, () => s.destroy(new Error("timeout")));
      s.once(secure ? "secureConnect" : "connect", () => resolve(s));
      s.once("error", reject);
    });
  const tried = await Promise.allSettled(Array.from({ length: count }, open));
  const sockets = tried.flatMap((r) => (r.status === "fulfilled" ? [r.value] : []));
  if (sockets.length < 2) {
    for (const s of sockets) s.destroy();
    throw new Error(`only ${sockets.length} of ${count} connections opened`);
  }
  let began = 0;
  const answers = sockets.map(
    (s) =>
      new Promise<Answer>((resolve) => {
        const got: Buffer[] = [];
        let size = 0;
        let error: string | undefined;
        s.removeAllListeners("error");
        s.on("error", (e) => (error = e.message));
        s.on("data", (d: Buffer) => {
          if (size < ANSWER_MAX) got.push(d);
          size += d.length;
          if (size >= ANSWER_MAX) s.destroy();
        });
        s.on("close", () => {
          const a = parseAnswer(Buffer.concat(got), Date.now() - began);
          resolve(error && !a.status ? { ...a, error } : a);
        });
      }),
  );
  for (const s of sockets) s.write(all.subarray(0, all.length - 1));
  await new Promise((r) => setTimeout(r, 150));
  began = Date.now();
  for (const s of sockets) s.write(all.subarray(all.length - 1));
  return Promise.all(answers);
}

export async function runRace(params: RequestParams, count: number): Promise<{ ok: boolean; text: string; evidence?: string }> {
  const no = (text: string) => ({ ok: false, text });
  const n = Math.floor(count);
  if (!(n >= 2 && n <= RACE_MAX)) return no(`count must be 2 to ${RACE_MAX}`);
  const r = prepareRequest(params);
  if ("refused" in r) return no(`BLOCKED by scope-guard: ${r.refused}`);
  if (!r.scope?.allow?.race) return no("Race tests are not allowed for this check. If it needs one, end with NEED: allowance: race, and why.");
  if (!r.account) return no("A race test is sent only as an account of ours: give account.");
  if (r.safety.foreign.length) return no("A race test works only on objects of our own account.");
  if (/^(?:GET|HEAD|OPTIONS)$/.test(r.method)) return no("A race test needs a request that changes something; a read shows nothing.");
  const dir = evidenceDirFor(r.scope);
  fs.mkdirSync(dir, { recursive: true });
  if (fs.readdirSync(dir).filter((f) => /^race-\d+/.test(f)).length >= RACES_PER_CHECK) return no(`This check had its ${RACES_PER_CHECK} race tests.`);
  // One slot with its wait for the host, held until all copies are back; the others only count.
  const first = await reserveRequest(r.url, r.scope, { hold: true });
  if (!first.ok) return no(`BLOCKED by scope-guard: ${first.reason}`);
  try {
    if ((first.cap ?? 0) - (first.used ?? 0) < n - 1) return no(`Only ${(first.cap ?? 0) - (first.used ?? 0) + 1} requests are left for this check, and the race needs ${n}.`);
    countMore(r.checkId, n - 1);
    const at = new Date().toISOString();
    const answers = await burst(new URL(r.url), r.method, r.headers, r.sendBody, n);
    noteHostResult(r.host, answers.some((a) => a.status && a.status !== 429 && a.status !== 503));
    const k = String(first.seq ?? first.used).padStart(2, "0");
    const file = path.join(dir, `race-${k}-${at.replace(/[:.]/g, "-")}.json`);
    fs.writeFileSync(file, `${JSON.stringify({ at, check: r.checkId, count: n, request: { method: r.method, url: r.url, account: r.account.name, headers: r.headers, body: r.sendBody ?? null }, answers }, null, 2)}\n`, { mode: 0o600 });
    const groups = new Map<string, number>();
    for (const a of answers) groups.set(`${a.error ? `failed (${a.error})` : `HTTP ${a.status}`}: ${a.body.replace(/\s+/g, " ").slice(0, 200)}`, (groups.get(`${a.error ? `failed (${a.error})` : `HTTP ${a.status}`}: ${a.body.replace(/\s+/g, " ").slice(0, 200)}`) ?? 0) + 1);
    return { ok: true, evidence: file, text: `${answers.length} copies of ${r.method} ${r.url} finished within ${Math.max(...answers.map((a) => a.ms)) - Math.min(...answers.map((a) => a.ms))} ms of each other.\n${[...groups].map(([g, c]) => `${c}x ${g}`).join("\n")}\nSeveral successes are not the proof: read the balance, the list or the object now and compare it with the state before.\nEvidence: ${file}` };
  } catch (e) {
    noteHostResult(r.host, false);
    return no(`The race did not run: ${e instanceof Error ? e.message : e}`);
  } finally {
    first.release?.();
  }
}

function countMore(checkId: string, n: number): void {
  const g = (globalThis as { __PI_BUGHUNT_GUARD__?: { counts: Record<string, number> } }).__PI_BUGHUNT_GUARD__;
  if (g) g.counts[checkId] = (g.counts[checkId] ?? 0) + n;
}

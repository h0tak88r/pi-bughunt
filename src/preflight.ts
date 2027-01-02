import net from "node:net";
import tls from "node:tls";
import type { DatabaseSync } from "node:sqlite";
import { accountsForHost, loadAccounts, sessionFor } from "./accounts.ts";
import { listCells, listHosts, parkCell, unparkCell, upsertFeature, upsertHost, type RunRow } from "./ledger.ts";
import { appOf } from "./apps.ts";
import { isStaticFile } from "./routes.ts";
import { SIGNUP, signupMissing, signupsLeft } from "./signup.ts";
import { checkHost, pausedUntil, type ScopeConfig } from "./scope.ts";

/** Classes that need a session of ours to prove anything. */
export const NEEDS_ACCOUNT = new Set(["idor", "bfla", "ato", "business-logic", "race-condition"]);
const DEAD = /^(?:HTTP\.sys 404|Load balancer without a backend) on /;
const NO_ACCOUNT = "needs an account of ours on this host";
const STATIC_FILE = "a static file: nothing to test behind it";
const NO_BACKEND = "nothing behind this host (404 page)";
const SILENT = "host does not answer; last tried ";
const PAUSED = "host is left alone until ";
const RETRY_MS = 60 * 60_000;

/** A TLS handshake or a plain connection; no HTTP request. `ports`: the ones recon saw, besides 443 and 80. */
export async function answers(host: string, ports: number[] = []): Promise<boolean> {
  for (const p of ports) if (await connects(host, p, true)) return true;
  return (await connects(host, 443, false)) || (await connects(host, 80, true));
}

function connects(host: string, port: number, plain: boolean, timeoutMs = 6000): Promise<boolean> {
  return new Promise((resolve) => {
    const s = plain ? net.connect({ host, port }) : tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false });
    const done = (ok: boolean) => {
      s.destroy();
      resolve(ok);
    };
    s.setTimeout(timeoutMs, () => done(false));
    s.once(plain ? "connect" : "secureConnect", () => done(true));
    s.once("error", () => done(false));
  });
}

/** Take cells out of the queue that no worker can finish, and bring back those whose reason is gone. */
export function parkHopeless(db: DatabaseSync, run: RunRow, scope: ScopeConfig): { parked: number; back: number } {
  let parked = 0;
  let back = 0;
  const noSignup = signupMissing(run, scope) ?? (signupsLeft(db, run.id) ? "" : "enough hosts with accounts in this run");
  for (const c of listCells(db, run.id)) {
    if (c.state !== "queued" && c.state !== "parked") continue;
    let why = "";
    if (c.cls === SIGNUP && (noSignup || accountsForHost(scope.accounts_file, c.host).length)) why = noSignup || "this host has accounts";
    else if (NEEDS_ACCOUNT.has(c.cls) && !accountsForHost(scope.accounts_file, c.host).length) why = NO_ACCOUNT;
    else if (DEAD.test(c.hint ?? "")) why = NO_BACKEND;
    // Ideas of the dreamer and of the operator name a script because they read it: those stay.
    else if (isStaticFile({ name: c.feature, endpoint: null }) && !/^\[/.test(c.hint ?? "")) why = STATIC_FILE;
    else if (c.note?.startsWith(SILENT) && Date.now() - Date.parse(c.note.slice(SILENT.length)) < RETRY_MS) why = c.note;
    else if (c.note?.startsWith(PAUSED) && Date.parse(c.note.slice(PAUSED.length)) > Date.now()) why = c.note;
    // An app is a folder on this machine: nothing there is silent, paused or without an account.
    if (appOf(c.host)) why = "";
    if (why && c.state === "queued") {
      parkCell(db, c.id, why);
      parked++;
    } else if (!why && c.state === "parked") {
      unparkCell(db, c.id);
      back++;
    }
  }
  return { parked, back };
}

/** Hosts where we have accounts are the best targets: look whether they answer now, and add them. */
export async function addAccountHosts(db: DatabaseSync, run: RunRow, scope: ScopeConfig, test = answers): Promise<string[]> {
  const up: string[] = [];
  const all = loadAccounts(scope.accounts_file);
  for (const host of [...new Set(all.flatMap((a) => a.hosts))]) {
    if (!checkHost(host, scope).allowed || !(await test(host))) continue;
    if (!accountsForHost(scope.accounts_file, host).length) continue;
    const row = listHosts(db, run.id).find((h) => h.host === host);
    if (row?.status !== "live") upsertHost(db, run.id, { host, ip: row?.ip, tech: row?.tech, notes: `answers now | ${row?.notes ?? ""}`.slice(0, 400), status: "live" });
    const names = accountsForHost(scope.accounts_file, host).map((a) => a.name);
    upsertFeature(db, run.id, { host, name: "signed-in-app", endpoint: "/", method: "GET", auth: `our accounts: ${names.join(", ")}`, about: `Signed-in part of the application; ${names.length} account(s) of ours` });
    up.push(host);
  }
  return up;
}

/** Before a round: hosts that do not answer give their cells back instead of costing a worker. */
export async function dropSilentHosts<T extends { id: number; run_id: number; host: string }>(db: DatabaseSync, cells: T[], test = answers): Promise<T[]> {
  const up = new Map<string, boolean>();
  const seen = new Map(cells.length ? listHosts(db, cells[0].run_id).map((h) => [h.host, [...String(h.notes ?? "").matchAll(/https?:\/\/[^\s/:]+:(\d+)/g)].map((m) => Number(m[1]))]) : []);
  await Promise.all([...new Set(cells.map((c) => c.host))].map(async (h) => up.set(h, appOf(h) ? true : await test(h, seen.get(h)))));
  return cells.filter((c) => {
    const until = pausedUntil(c.host);
    if (until) {
      parkCell(db, c.id, PAUSED + new Date(until).toISOString());
      return false;
    }
    if (up.get(c.host)) return true;
    parkCell(db, c.id, SILENT + new Date().toISOString());
    return false;
  });
}

/** Do we have an account for a host that a check finished at `since` could not use yet? */
export function newAccountSince(scope: ScopeConfig, host: string, since: string | null, wasSignedIn: boolean): boolean {
  const list = accountsForHost(scope.accounts_file, host);
  if (!wasSignedIn) return list.length > 0;
  return list.some((a) => String(sessionFor(a, host)?.saved_at ?? "") > String(since ?? ""));
}

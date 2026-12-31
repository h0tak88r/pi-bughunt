import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { getRun } from "./ledger.ts";
import { stateDir } from "./scope.ts";

export function runDir(runId: number): string {
  return path.join(stateDir(), "runs", `run-${runId}`);
}

/** Process id of the run or hunt that works on this run now, if any. */
export function liveLoop(runId: number): number | undefined {
  try {
    const pid = Number(fs.readFileSync(path.join(runDir(runId), "loop.pid"), "utf8"));
    if (!(pid > 0) || pid === process.pid) return undefined;
    process.kill(pid, 0);
    return pid;
  } catch {
    return undefined;
  }
}

export function isRunStopped(db: DatabaseSync, runId: number): boolean {
  return getRun(db, runId)?.status === "stopped" || fs.existsSync(path.join(runDir(runId), "STOP")) || fs.existsSync(path.join(stateDir(), "STOP"));
}

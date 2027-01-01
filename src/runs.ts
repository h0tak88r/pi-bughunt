import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { getRun, statusWord } from "./ledger.ts";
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

/**
 * What happens on this run now. A stop lets the checks that already started finish, so for some
 * minutes the run is stopped while its process still works: that is "stopping", not "hunting".
 * A hunt whose planner saw nothing left to do is "finished"; "stopped" has another reason, or was you.
 */
export function runState(db: DatabaseSync, runId: number): "hunting" | "stopping" | "stopped" | "finished" | "idle" {
  const stopped = isRunStopped(db, runId);
  if (liveLoop(runId)) return stopped ? "stopping" : "hunting";
  const run = getRun(db, runId);
  return run && statusWord(run) === "finished" ? "finished" : stopped ? "stopped" : "idle";
}

export function isRunStopped(db: DatabaseSync, runId: number): boolean {
  const run = getRun(db, runId);
  // A removed run must not be started again by a dashboard that still shows it.
  return !run || run.status === "stopped" || fs.existsSync(path.join(runDir(runId), "STOP")) || fs.existsSync(path.join(stateDir(), "STOP"));
}

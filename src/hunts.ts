import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { RunRow } from "./ledger.ts";
import { runState } from "./runs.ts";
import { dbPath } from "./scope.ts";
import { settingsFile } from "./settings.ts";

/** One run of any config: a program with rules of its own (header, user agent) has its own config and ledger. */
export interface Hunt {
  /** Its number in the list, for /hunt-board 2. It stays the same while this process runs, also when another hunt is removed. Run numbers repeat between configs. */
  n: number;
  config: string;
  run: RunRow;
  state: ReturnType<typeof runState>;
  running: number;
  done: number;
  waiting: number;
  findings: number;
  questions: number;
  /** Number of the newest open question, 0 without one. */
  newest_question: number;
}

/** Run `fn` as if `config` were the config in use. Only for code that does not wait: others read the same variable. */
export function withConfig<T>(config: string, fn: () => T): T {
  const old = process.env.PI_BUGHUNT_CONFIG;
  process.env.PI_BUGHUNT_CONFIG = config;
  try {
    return fn();
  } finally {
    if (old === undefined) delete process.env.PI_BUGHUNT_CONFIG;
    else process.env.PI_BUGHUNT_CONFIG = old;
  }
}

/** The config in use and the ones next to it that name a state_dir of their own. */
export function configFiles(): string[] {
  const own = path.resolve(settingsFile());
  const dir = path.dirname(own);
  let names: string[] = [];
  try {
    names = fs.readdirSync(dir).filter((n) => n.endsWith(".json")).sort();
  } catch {
    /* no config yet */
  }
  const others = names
    .map((n) => path.join(dir, n))
    .filter((f) => {
      if (f === own) return false;
      try {
        return typeof JSON.parse(fs.readFileSync(f, "utf8"))?.state_dir === "string";
      } catch {
        return false;
      }
    });
  return [own, ...others];
}

const numbers = new Map<string, number>();

/** Every run of every config, oldest first. */
export function allHunts(configs = configFiles()): Hunt[] {
  const seen = new Set<string>();
  const out: Hunt[] = [];
  for (const config of configs) {
    try {
      withConfig(config, () => {
        const file = dbPath();
        // Two configs may share a ledger; its runs belong to the first.
        if (seen.has(file) || !fs.existsSync(file)) return;
        seen.add(file);
        const db = new DatabaseSync(file, { readOnly: true });
        try {
          db.exec("PRAGMA busy_timeout = 1000;");
          for (const run of db.prepare("SELECT * FROM runs ORDER BY id").all() as unknown as RunRow[]) {
            const n = (sql: string): number => Number((db.prepare(`SELECT COUNT(*) AS c FROM ${sql}`).get(run.id) as { c: number }).c);
            out.push({
              n: 0,
              config,
              run,
              state: runState(db, run.id),
              running: n("cells WHERE run_id = ? AND state = 'running'"),
              done: n("cells WHERE run_id = ? AND state = 'done'"),
              waiting: n("cells WHERE run_id = ? AND state = 'queued'"),
              findings: n("findings WHERE run_id = ? AND COALESCE(report_state,'') <> 'duplicate' AND validator_state IN ('passed','downgraded','look')"),
              questions: n("blockers WHERE run_id = ? AND status = 'open'"),
              newest_question: Number((db.prepare("SELECT COALESCE(MAX(id), 0) AS m FROM blockers WHERE run_id = ? AND status = 'open'").get(run.id) as { m: number }).m),
            });
          }
        } finally {
          db.close();
        }
      });
    } catch {
      /* a ledger that cannot be read must not hide the others */
    }
  }
  out.sort((a, b) => String(a.run.created_at).localeCompare(String(b.run.created_at)) || a.config.localeCompare(b.config) || a.run.id - b.run.id);
  for (const h of out) {
    const key = `${h.config}#${h.run.id}`;
    if (!numbers.has(key)) numbers.set(key, Math.max(0, ...numbers.values()) + 1);
    h.n = numbers.get(key)!;
  }
  return out.sort((a, b) => a.n - b.n);
}

/** The hunt meant by "2" (its number in the list) or by a name or the start of one; the newest when a program has several. */
export function findHunt(all: Hunt[], text: string): Hunt | undefined {
  const want = text.trim().toLowerCase();
  if (!want) return undefined;
  if (/^#?\d+$/.test(want)) return all.find((h) => h.n === Number(want.replace("#", "")));
  const newest = [...all].reverse();
  const name = (h: Hunt): string => String(h.run.target).toLowerCase();
  return newest.find((h) => name(h) === want) ?? newest.find((h) => name(h).startsWith(want));
}

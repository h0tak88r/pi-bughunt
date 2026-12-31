export interface PoolOptions {
  workers: number;
  maxPerHost?: number;
  hostOf?: (item: any) => string;
  shouldStop?: () => boolean;
}

export interface PoolResult<R> {
  index: number;
  item: any;
  result?: R;
  error?: string;
  skipped?: boolean;
}

/**
 * In-process bounded concurrency pool. Runs at most `workers` tasks at once and at most
 * `maxPerHost` (default 3) tasks for the same host. Preserves input order in results.
 */
export async function runPool<T, R>(items: T[], task: (item: T, index: number) => Promise<R>, opts: PoolOptions): Promise<Array<PoolResult<R>>> {
  const workers = Math.max(1, Math.min(12, Math.floor(opts.workers || 1)));
  const maxPerHost = Math.max(1, Math.floor(opts.maxPerHost ?? 3));
  const hostOf = opts.hostOf ?? ((item: any) => String(item?.host ?? ""));
  const results = new Array<PoolResult<R>>(items.length);
  const pending: number[] = items.map((_, i) => i);
  const activeHost = new Map<string, number>();
  let active = 0;

  await new Promise<void>((resolve) => {
    const pump = () => {
      if (opts.shouldStop?.()) {
        for (const idx of pending.splice(0)) results[idx] = { index: idx, item: items[idx], skipped: true };
        if (active === 0) resolve();
        return;
      }
      while (active < workers) {
        let pick = -1;
        for (let p = 0; p < pending.length; p++) {
          const idx = pending[p];
          const host = hostOf(items[idx]);
          if ((activeHost.get(host) ?? 0) < maxPerHost) {
            pick = p;
            break;
          }
        }
        if (pick < 0) break;
        const idx = pending.splice(pick, 1)[0];
        const item = items[idx];
        const host = hostOf(item);
        activeHost.set(host, (activeHost.get(host) ?? 0) + 1);
        active++;
        Promise.resolve()
          .then(() => task(item, idx))
          .then(
            (result) => {
              results[idx] = { index: idx, item, result };
            },
            (e) => {
              results[idx] = { index: idx, item, error: e instanceof Error ? e.message : String(e) };
            },
          )
          .finally(() => {
            activeHost.set(host, Math.max(0, (activeHost.get(host) ?? 0) - 1));
            active--;
            if (active === 0 && pending.length === 0) resolve();
            else pump();
          });
      }
      if (active === 0 && pending.length === 0) resolve();
      // If nothing is active but pending remain (all hosts at cap while active===0 impossible), avoid hang:
      if (active === 0 && pending.length > 0) {
        // shouldn't happen because activeHost counts are 0 when active is 0; dispatch anyway
        pump();
      }
    };
    pump();
  });
  return results;
}

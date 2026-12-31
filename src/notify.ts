import { settings } from "./settings.ts";

/** The operator's Discord webhook, from the environment or the settings. */
export function resolveWebhook(): { url: string; source: string } | undefined {
  const env = String(process.env.PI_BUGHUNT_DISCORD_WEBHOOK ?? "").trim();
  if (/^https?:\/\//i.test(env)) return { url: env, source: "PI_BUGHUNT_DISCORD_WEBHOOK" };
  const url = String(settings().discord_webhook ?? "").trim();
  return /^https?:\/\//i.test(url) ? { url, source: "settings" } : undefined;
}

export interface NotifyResult {
  ok: boolean;
  skipped?: boolean;
  status?: number;
  reason?: string;
  source?: string;
}

function safeError(e: unknown): string {
  const raw = e instanceof Error ? e.message : String(e);
  return raw.replace(/https?:\/\/\S+/g, "<url>").slice(0, 200);
}

/** Post a message to Discord. Never throws and never returns/logs the webhook URL. */
export async function notify(text: string, opts: { timeoutMs?: number; webhook?: string } = {}): Promise<NotifyResult> {
  try {
    const found = opts.webhook ? { url: opts.webhook, source: "override" } : resolveWebhook();
    if (!found) return { ok: false, skipped: true, reason: "no Discord webhook configured" };
    const content = String(text ?? "").replace(/https?:\/\/discord(?:app)?\.com\/api\/webhooks\/\S+/gi, "<webhook>").slice(0, 1900) || "(empty)";
    const res = await fetch(found.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ content, username: "pi-bughunt" }),
      signal: AbortSignal.timeout(opts.timeoutMs ?? 5000),
    });
    if (!res.ok) return { ok: false, status: res.status, reason: `discord answered ${res.status}`, source: found.source };
    return { ok: true, status: res.status, source: found.source };
  } catch (e) {
    return { ok: false, reason: safeError(e) };
  }
}

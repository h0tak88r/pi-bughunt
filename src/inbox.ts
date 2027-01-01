import fs from "node:fs";
import { mailsTo } from "./mailbox.ts";
import { settings } from "./settings.ts";

/** Reads the mailbox of one of our own test accounts (temporary mail services, or the operator's own). Read only. */
export interface Mail {
  at: string;
  from: string;
  subject: string;
  text: string;
  links: string[];
}

interface Box {
  email: string;
  provider: string;
  sid?: string;
  alt?: string;
}

function boxOf(file: string, name: string): Box | undefined {
  const raw = JSON.parse(fs.readFileSync(file, "utf8"));
  const e = raw.accounts?.[name] ?? Object.entries(raw).find(([k]) => k.replace(/\W+/g, "_") === name)?.[1];
  if (!e && typeof raw.base === "string" && raw.base !== file) return boxOf(raw.base, name);
  if (!e?.client_email) return undefined;
  if (e.mailbox === "own") return { email: String(e.client_email), provider: "own", ...(e.alt_login ? { alt: String(e.alt_login) } : {}) };
  const provider = String(e.tempmail_provider ?? (e.tempmail_api_token ? "temp-mail.io" : ""));
  return provider ? { email: String(e.tempmail_email ?? e.client_email), provider, sid: e.tempmail_sid_token } : undefined;
}

/** An address of the operator's own mailbox, named directly instead of by account: signup.email with a tag, such as you+pb1234abcd@example.com, or one of signup.aliases. */
function ownAddress(name: string): string | undefined {
  const addr = name.trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(addr)) return undefined;
  const s = settings().signup ?? {};
  const own = [s.email, s.fallback_email, ...(s.aliases ?? [])].filter((a): a is string => Boolean(a)).map((a) => a.toLowerCase());
  if (own.includes(addr)) return addr;
  const [local, domain] = addr.split("@");
  for (const o of own) {
    const [olo, odom] = o.split("@");
    if (odom !== domain) continue;
    const base = olo.split("+")[0];
    if (local === base || local.startsWith(`${base}+`)) return addr;
  }
  return undefined;
}

function plain(body: string): { text: string; links: string[] } {
  const links = [...new Set([...body.matchAll(/https?:\/\/[^\s"'<>)]+/g)].map((m) => m[0].replace(/&amp;/g, "&")))].filter((l) => !/w3\.org|\.(?:png|gif|jpg|css)/i.test(l)).slice(0, 10);
  const text = body.replace(/<(style|script)[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim().slice(0, 1500);
  return { text, links };
}

async function getJson(url: string): Promise<any> {
  const r = await fetch(url, { headers: { accept: "application/json", "application-name": "web", "application-version": "4.0.0" }, signal: AbortSignal.timeout(15_000) });
  if (!r.ok) throw new Error(`the mail service answered ${r.status}`);
  return r.json();
}

export async function readInbox(file: string | undefined, name: string, max = 5): Promise<Mail[]> {
  const own = ownAddress(name);
  const box = (file ? boxOf(file, name) : undefined) ?? (own ? { email: own, provider: "own" } : undefined);
  if (!box) throw new Error(`account "${name}" has no mailbox we can read`);
  if (box.provider === "own") {
    const found = await mailsTo(box.email, max);
    if (!found.length && box.alt) found.push(...(await mailsTo(box.alt, max)));
    return found.map((m) => ({ at: m.at, from: m.from, subject: m.subject, ...plain(m.body) }));
  }
  if (box.provider === "temp-mail.io") {
    const list = (await getJson(`https://api.internal.temp-mail.io/api/v3/email/${encodeURIComponent(box.email)}/messages`)) as any[];
    return list
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
      .slice(0, max)
      .map((m) => ({ at: m.created_at, from: m.from, subject: m.subject, ...plain(m.body_html || m.body_text || "") }));
  }
  if (box.provider === "guerrillamail" && box.sid) {
    const base = `https://api.guerrillamail.com/ajax.php?sid_token=${encodeURIComponent(box.sid)}`;
    const list = ((await getJson(`${base}&f=get_email_list&offset=0`)).list ?? []) as any[];
    return Promise.all(
      list.slice(0, max).map(async (m) => {
        const full = await getJson(`${base}&f=fetch_email&email_id=${encodeURIComponent(m.mail_id)}`);
        return { at: new Date(Number(m.mail_timestamp) * 1000).toISOString(), from: m.mail_from, subject: m.mail_subject, ...plain(String(full.mail_body ?? "")) };
      }),
    );
  }
  throw new Error(`mail service "${box.provider}" is not supported`);
}

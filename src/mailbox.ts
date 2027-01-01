import { spawn } from "node:child_process";
import { settings } from "./settings.ts";

/**
 * The operator's own mailbox, for sign-ups: read through a Google Workspace MCP server that the setting
 * signup.mail_command starts. Only mail sent to one exact address of ours is ever returned.
 */
export type MailCall = (tool: string, args: Record<string, unknown>) => Promise<string>;

export function mailMissing(): string | undefined {
  return settings().signup?.mail_command ? undefined : "mail to our sign-up address cannot be read (setting signup.mail_command)";
}

/** Start the server, run `use` with a function that calls its tools, stop it. */
export async function withMailServer<T>(use: (call: MailCall) => Promise<T>, command = settings().signup?.mail_command ?? ""): Promise<T> {
  const [cmd, ...args] = command.split(/\s+/).filter(Boolean);
  if (!cmd) throw new Error(mailMissing());
  const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "ignore"] });
  const waiting = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();
  const failAll = (why: string) => {
    for (const w of waiting.values()) w.reject(new Error(why));
    waiting.clear();
  };
  child.once("error", (e) => failAll(`the mail server did not start: ${e.message}`));
  child.once("exit", () => failAll("the mail server stopped"));
  child.stdin.on("error", () => {});
  let rest = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => {
    const lines = (rest + chunk).split("\n");
    rest = lines.pop() ?? "";
    for (const line of lines) {
      try {
        const m = JSON.parse(line) as { id?: number; result?: unknown; error?: { message?: string } };
        const w = waiting.get(Number(m.id));
        if (!w) continue;
        waiting.delete(Number(m.id));
        if (m.error) w.reject(new Error(String(m.error.message ?? "the mail server refused")));
        else w.resolve(m.result);
      } catch {
        /* a log line */
      }
    }
  });
  let n = 0;
  const ask = (method: string, params: unknown) =>
    new Promise<any>((resolve, reject) => {
      const id = ++n;
      waiting.set(id, { resolve, reject });
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  const timer = setTimeout(() => {
    failAll("the mail server took longer than 45 seconds");
    child.kill();
  }, 45_000);
  try {
    await ask("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "pi-bughunt", version: "1" } });
    child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    return await use(async (tool, a) => {
      const r = await ask("tools/call", { name: tool, arguments: a });
      const text = ((r?.content ?? []) as Array<{ text?: string }>).map((c) => c.text ?? "").join("\n");
      if (r?.isError) throw new Error(text.slice(0, 200) || "the mail server refused");
      return text;
    });
  } finally {
    clearTimeout(timer);
    child.kill();
  }
}

/** The latest mails to exactly this address, as raw text with their headers. */
export async function mailsTo(address: string, max = 5, call?: MailCall): Promise<Array<{ at: string; from: string; subject: string; body: string }>> {
  if (!/^[\w.+-]+@[\w.-]+$/.test(address)) throw new Error("that is not a mail address");
  const read = async (ask: MailCall) => {
    const found = await ask("search_gmail_messages", { query: `to:${address} in:anywhere newer_than:7d`, page_size: max });
    const ids = [...new Set([...found.matchAll(/Message ID:\s*([\w-]+)/g)].map((m) => m[1]))].slice(0, max);
    const out: Array<{ at: string; from: string; subject: string; body: string }> = [];
    for (const id of ids) {
      const text = await ask("get_gmail_message_content", { message_id: id, include_links: true });
      const cut = text.search(/^--- BODY/m);
      const head = cut < 0 ? text : text.slice(0, cut);
      const field = (name: string) => new RegExp(`^${name}:\\s*(.*)$`, "mi").exec(head)?.[1].trim() ?? "";
      const to = (field("To").toLowerCase().match(/[\w.+-]+@[\w.-]+/g) ?? []) as string[];
      if (cut < 0 || !to.includes(address.toLowerCase())) continue;
      out.push({ at: field("Date"), from: field("From"), subject: field("Subject"), body: text.slice(cut).replace(/^.*\n/, "") });
    }
    return out;
  };
  return call ? read(call) : withMailServer(read);
}

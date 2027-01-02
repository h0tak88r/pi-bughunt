import { randomBytes } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import powerTools from "../extensions/power-tools.ts";
import { clearJars, loadAccounts } from "./accounts.ts";
import type { Check } from "./checks.ts";
import { readInbox } from "./inbox.ts";
import { createRun, finishCell, getCell, getRun, listBlockers, listCells, openDb, upsertFeature, upsertHost } from "./ledger.ts";
import { mailsTo } from "./mailbox.ts";
import { boardText } from "./planner.ts";
import { parkHopeless } from "./preflight.ts";
import { accountsFromText, cleanPath, csvRows, readPolicy, readScope } from "./program.ts";
import { sendRequest } from "./request.ts";
import { resetSafety } from "./safety.ts";
import { registerCwdContext, resetCounters, unregisterCwdContext, type ScopeConfig, checkHost, signinHosts } from "./scope.ts";
import { addSignupCells, runSignup, SIGNUP, signupMissing, useRunAccounts } from "./signup.ts";
import { runDirFor } from "./worker.ts";

interface Member {
  email: string;
  name: string;
  password: string;
  code: string;
  open: boolean;
}

/** A small site on 127.0.0.1 where an account needs a confirmation mail; mails go to a file that a stand-in mail server reads. */
export function signupSite(mailFile: string, opts: { captcha?: boolean } = {}): { server: http.Server; members: Member[] } {
  const members: Member[] = [];
  const sessions = new Map<string, Member>();
  const mails: unknown[] = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const url = new URL(String(req.url), `http://${req.headers.host}`);
      const f = new URLSearchParams(body);
      const page = (status: number, html: string, headers: Record<string, string> = {}) => {
        res.writeHead(status, { "content-type": "text/html", ...headers });
        res.end(`<!doctype html><title>Lamp Shop</title>${html}`);
      };
      const me = sessions.get(/sid=(\w+)/.exec(String(req.headers.cookie ?? ""))?.[1] ?? "");
      if (url.pathname === "/") return page(200, '<h1>Lamp Shop</h1><a href="/login">Sign in</a> <a href="/register">Create an account</a>');
      if (url.pathname === "/register" && req.method === "GET") return page(200, `<h1>Create an account</h1><form method="post" action="/register"><label>Full name <input name="name"></label><label>Email <input name="email" type="email"></label><label>Password <input name="password" type="password"></label><label><input type="checkbox" name="terms" value="1"> I accept the terms</label>${opts.captcha ? '<p>Prove that you are human: type the letters in the picture <img alt="CAPTCHA"> <input name="captcha"></p>' : ""}<button>Create account</button></form>`);
      if (url.pathname === "/register") {
        if (opts.captcha) return page(400, "<p>The CAPTCHA is wrong.</p>");
        const [email, name, password] = [f.get("email") ?? "", f.get("name") ?? "", f.get("password") ?? ""];
        if (!/@/.test(email) || !name || password.length < 8 || !f.get("terms")) return page(400, "<p>Fill in every field and accept the terms.</p>");
        if (members.some((m) => m.email === email)) return page(409, "<p>This address has an account.</p>");
        const m = { email, name, password, code: randomBytes(8).toString("hex"), open: false };
        members.push(m);
        mails.push({ to: email, subject: "Confirm your account", body: `Welcome. Open ${url.origin}/confirm?code=${m.code} to confirm your account.` });
        fs.writeFileSync(mailFile, JSON.stringify(mails));
        return page(200, "<p>Almost done: we sent you a mail with a link to confirm the account.</p>");
      }
      if (url.pathname === "/confirm") {
        const m = members.find((x) => x.code === url.searchParams.get("code"));
        if (m) m.open = true;
        return page(m ? 200 : 404, m ? '<p>Confirmed. <a href="/login">Sign in</a></p>' : "<p>This link is not valid.</p>");
      }
      if (url.pathname === "/login" && req.method === "GET") return page(200, '<h1>Sign in</h1><form method="post" action="/login"><label>Email <input name="email"></label><label>Password <input name="password" type="password"></label><button>Sign in</button></form>');
      if (url.pathname === "/login") {
        const m = members.find((x) => x.email === f.get("email") && x.password === f.get("password"));
        if (!m) return page(401, "<p>Wrong address or password.</p>");
        if (!m.open) return page(403, "<p>Confirm your account first.</p>");
        const sid = randomBytes(12).toString("hex");
        sessions.set(sid, m);
        return page(302, "", { "set-cookie": `sid=${sid}; Path=/; HttpOnly`, location: "/account" });
      }
      if (url.pathname === "/account") return me ? page(200, `<h1>My account</h1><p>${me.name}</p><p>${me.email}</p>`) : page(302, "", { location: "/login" });
      return page(404, "<p>Not found</p>");
    });
  });
  return { server, members };
}

/** A stand-in for the mail server of the operator (MCP over stdin and stdout). */
export function standInMailServer(dir: string, mailFile: string): string {
  const file = path.join(dir, "mail-server.mjs");
  fs.writeFileSync(
    file,
    `import fs from "node:fs"; import readline from "node:readline";
const mails = () => { try { return JSON.parse(fs.readFileSync(${JSON.stringify(mailFile)}, "utf8")); } catch { return []; } };
const say = (id, text) => console.log(JSON.stringify({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }] } }));
console.log("starting");
readline.createInterface({ input: process.stdin }).on("line", (l) => {
  const m = JSON.parse(l); if (!m.id) return;
  const a = m.params?.arguments ?? {};
  if (m.params?.name === "search_gmail_messages") { const to = /to:(\\S+)/.exec(a.query)[1]; return say(m.id, mails().map((x, i) => [x, i]).filter(([x]) => x.to === to).map(([, i]) => "1. Message ID: m" + i).join("\\n") || "No messages found"); }
  if (m.params?.name === "get_gmail_message_content") { const x = mails()[Number(a.message_id.slice(1))]; return say(m.id, "Subject: " + x.subject + "\\nFrom: shop@example.com\\nDate: today\\nTo: " + x.to + "\\n\\n--- BODY ---\\n" + x.body); }
  say(m.id, "ok");
});
`,
  );
  return `${process.execPath} ${file}`;
}

/** The questions of /hunt-new and the sign-up of test accounts. No model, only 127.0.0.1. */
export async function runSignupChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const add = (name: string, ok: boolean, detail = "") => out.push({ name, ok, detail: detail.slice(0, 600) });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-signup-"));
  const old = { cfg: process.env.PI_BUGHUNT_CONFIG, state: process.env.PI_BUGHUNT_STATE_DIR };
  const mailFile = path.join(tmp, "mails.json");
  const { server, members } = signupSite(mailFile);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const dbFile = path.join(tmp, "s.db");
  const db = openDb(dbFile);
  resetCounters();
  resetSafety();
  try {
    // ---- the bare domain of a wildcard: for sign-up and sign-in, and nothing else
    const wide = { in_scope: ["*.shop.example", "*.gone.example"], out_of_scope: ["gone.example"] };
    const may = { ...wide, allow: { signup: true } };
    add("the bare domain of a wildcard is open to a sign-up check only, never when excluded", !checkHost("shop.example", wide).allowed && checkHost("shop.example", may).allowed && !checkHost("gone.example", may).allowed && !checkHost("other.example", may).allowed && signinHosts(wide).join() === "shop.example");
    // ---- the answers of /hunt-new
    const csv = path.join(tmp, "my scope.csv");
    fs.writeFileSync(
      csv,
      `\uFEFFidentifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\r\nhttps://app.example.com,URL,"Only this one, ""please"".\nAsk for a login",true,true,critical\r\n*.api.example.com,WILDCARD,,true,true,high\r\ncom.example.android,GOOGLE_PLAY_APP_ID,,true,true,critical\r\nblog.example.com,URL,,false,false,none\r\nhttps://www.example.com/help,URL,,false,false,none\r\napi.*.example.com,WILDCARD,,true,true,high\r\n*.com,WILDCARD,,true,true,high\r\n`,
    );
    const s = readScope(` '${csv}' `);
    add(
      "reads a scope CSV: hosts in, hosts out, apps and odd wildcards left out and named",
      s.scope.in_scope.join() === "app.example.com,*.api.example.com" && s.scope.out_of_scope?.join() === "blog.example.com" && s.notes[0].includes('Only this one, "please". Ask for a login') && s.scope.apps?.[0]?.id === "com.example.android" && ["api.*.example.com", '"*.com"', "www.example.com/help"].every((x) => s.warnings.some((w) => w.includes(x))),
      JSON.stringify([s.scope, s.warnings]),
    );
    const typed = readScope("*.example.com, https://api.example.net/ !blog.example.com");
    const wrong = ["", "/no/such.csv", "not_a_host", "blog.txt"].every((x) => {
      try {
        readScope(x);
        return false;
      } catch {
        return true;
      }
    });
    add("reads typed hosts, and refuses what names no host", typed.scope.in_scope.join() === "*.example.com,api.example.net" && typed.scope.out_of_scope?.join() === "blog.example.com" && wrong, JSON.stringify(typed.scope));
    const policy = path.join(tmp, "policy.md");
    fs.writeFileSync(policy, "No automated scans.\n");
    const lines = JSON.parse(accountsFromText("ann@example.com:pa:ss word\nhttps://b.example.com bob@example.com secret", "https://app.example.com")).accounts;
    add("reads a policy as text or file, and accounts line by line", readPolicy(policy) === "No automated scans." && readPolicy("Be nice.\nNo scans.") === "Be nice.\nNo scans." && cleanPath("/a/my\\ file.csv") === "/a/my file.csv" && csvRows('a,"b\n""c"""\n').length === 1 && lines.A.password === "pa:ss word" && lines.A.portal === "https://app.example.com" && lines.B.portal === "https://b.example.com", JSON.stringify(Object.keys(lines)));

    // ---- mail: one exact address
    const one = await mailsTo("me+x1@example.com", 5, async (tool, a) => (tool.startsWith("search") ? "Message ID: m1\nMessage ID: m2" : `Subject: Hi\nFrom: a@b.test\nTo: ${a.message_id === "m1" ? "Me <me+x1@example.com>" : "me@example.com"}\n\n--- BODY ---\ntext ${a.message_id}`));
    add("the sign-up mailbox shows only mail to that account's own address", one.length === 1 && one[0].body.trim() === "text m1", JSON.stringify(one));

    // ---- sign-up
    process.env.PI_BUGHUNT_STATE_DIR = path.join(tmp, "state");
    process.env.PI_BUGHUNT_CONFIG = path.join(tmp, "config.json");
    fs.writeFileSync(process.env.PI_BUGHUNT_CONFIG, JSON.stringify({ signup: { email: "me@example.com", mail_command: standInMailServer(tmp, mailFile) } }));
    const scope: ScopeConfig = { in_scope: ["127.0.0.1"], max_requests: 10, min_interval_ms: 2000, may: { signup: true } };
    const run = getRun(db, createRun(db, { target: "t", program: "p", scope_json: JSON.stringify(scope) }))!;
    const theirs = path.join(tmp, "auth.json");
    fs.writeFileSync(theirs, JSON.stringify({ accounts: { A: { portal: base, login: "x@example.com", password: "y" } } }));
    const offWhy = [signupMissing(run, { ...scope, may: {} })];
    upsertHost(db, run.id, { host: "127.0.0.1", status: "live", notes: `GET ${base}/ = 200` });
    upsertFeature(db, run.id, { host: "127.0.0.1", name: "login", endpoint: "/login", method: "GET", about: "login page" });
    // A host where the operator gave an account gets no sign-up; another one may.
    const given = addSignupCells(db, run, { ...scope, accounts_file: theirs });
    useRunAccounts(db, run, scope);
    const offered = addSignupCells(db, run, scope);
    const cell = listCells(db, run.id).find((c) => c.cls === SIGNUP)!;
    const board = boardText(db, run, scope, "", 40);
    add("a sign-up is offered only when it is on, and only on hosts without an account of ours", offWhy.every(Boolean) && given === 0 && offered === 1 && addSignupCells(db, run, scope) === 0 && board.includes(`cell_id=${cell.id} | host=127.0.0.1 | feature=test-accounts | class=signup`), offWhy.join("; "));

    const tools = new Map<string, any>();
    powerTools({ registerTool: (t: any) => tools.set(t.name, t), on: () => {} } as any);
    const said: string[] = [];
    let secretInPrompt = true;
    const evidenceDir = path.join(tmp, "evidence");
    const cwd = path.join(tmp, "work");
    fs.mkdirSync(cwd, { recursive: true });
    /** What a worker would do for the first account; the second one is never confirmed. */
    const hand = async (ctx: any, c: any): Promise<any> => {
      const accounts = loadAccounts(ctx.scope.accounts_file);
      secretInPrompt = accounts.some((a) => ctx.job.prompt.includes(a.password));
      const scopeFile = path.join(tmp, "cell.json");
      fs.writeFileSync(scopeFile, JSON.stringify({ ...ctx.scope, run_id: run.id, cell_id: c.id, allow: JSON.parse(c.allow), min_interval_ms: 0, evidence_dir: evidenceDir }));
      registerCwdContext(cwd, { scopeFile, evidenceDir, cellId: c.id, dbPath: dbFile, worker: true });
      const save = async (account: string) => String((await tools.get("save_account").execute("t", { account, url: `${base}/account` }, undefined, undefined, { cwd })).content[0].text);
      const { withCwdCellContext } = await import("./scope.ts");
      const send = (p: any) => withCwdCellContext(cwd, () => sendRequest(p, cwd));
      try {
        for (const a of accounts) {
          const form = await send({ url: `${base}/register`, method: "POST", account: a.name, body: `name={{${a.name}.name}}&email={{${a.name}.login}}&password={{${a.name}.password}}&terms=1` });
          said.push(`${form.status}`);
        }
        const [a, b] = accounts;
        said.push(await save(a.name));
        const link = (await readInbox(ctx.scope.accounts_file, a.name))[0].links[0];
        await send({ url: link, account: a.name });
        await send({ url: `${base}/login`, method: "POST", account: a.name, body: `email={{${a.name}.login}}&password={{${a.name}.password}}` });
        said.push(await save(a.name), await save(b.name));
      } finally {
        unregisterCwdContext(cwd);
      }
      return { parsed: { need: "a person must confirm the second account", summary: "one", leads: [], severity: "None", verdict: "confirmed" }, verdict: "confirmed", answer: "" };
    };
    const r = await runSignup({ db, dbPath: dbFile, run, scope, briefPath: "" }, cell, hand);
    finishCell(db, cell.id, { state: "done", verdict: "partial" });
    const now = loadAccounts(scope.accounts_file);
    add(
      "an account counts only when code saw it signed in; the password stays out of the prompt",
      members.length === 2 && said[2].startsWith("NOT SAVED") && said[3].startsWith("SAVED") && said[4].startsWith("NOT SAVED") && r.saved.join() === "T1" && now.length === 1 && now[0].login === members[0].email && now[0].password === members[0].password && !secretInPrompt,
      JSON.stringify(said),
    );
    const mode = fs.statSync(scope.accounts_file!).mode & 0o777;
    const left = fs.readdirSync(path.join(runDirFor(run.id), "scopes")).filter((f) => f.startsWith("signup-"));
    add("the rest is asked from the operator, and the file is private", listBlockers(db, run.id).some((b) => b.question.includes("a person must confirm the second account")) && mode === 0o600 && left.length === 0 && addSignupCells(db, run, scope) === 0 && getCell(db, cell.id)?.state === "done", mode.toString(8));
    parkHopeless(db, run, scope);
    const refused = String((await tools.get("save_account").execute("t", { account: "T1", url: base }, undefined, undefined, { cwd: tmp })).content[0].text);
    add("save_account works only in a sign-up check", refused.includes("only by a sign-up check"), refused);
  } catch (e) {
    add("sign-up checks ran to the end", false, e instanceof Error ? String(e.stack) : String(e));
  } finally {
    for (const [k, v] of [["PI_BUGHUNT_CONFIG", old.cfg], ["PI_BUGHUNT_STATE_DIR", old.state]] as const) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    db.close();
    server.close();
    clearJars();
    resetSafety();
    resetCounters();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return out;
}

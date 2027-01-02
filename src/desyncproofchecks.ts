import { execFile } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { addFinding, createRun, getCell, getRun, insertCells, listFindings, openDb } from "./ledger.ts";
import { checkProof, parseProof, type ProofKind, type RawRun } from "./proof.ts";
import { draftReport } from "./report.ts";
import { buildRetestPrompt, proofText, reached } from "./retest.ts";
import type { ScopeConfig } from "./scope.ts";
import { saveSession, readSession } from "./sessions.ts";
import { buildValidatorPrompt, titleOf } from "./validator.ts";
import { evidenceRootFor, runDirFor } from "./worker.ts";

interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

const AT = "https://a.example.test/";
/** What our next request got: twice on the same connection, then on another one. */
const steps = (same: string[], other: string[]): RawRun["steps"] => [
  { what: "/admin asked for directly", status: 403 },
  { what: "control 1: our next request", status: 200 },
  ...same.map((took, i) => ({ what: `attack then the same connection ${i + 1}: our next request`, status: 200, took })),
  ...other.map((took, i) => ({ what: `attack then another connection ${i + 1}: our next request`, status: 200, took })),
];
const CROSS = steps(["hidden", "hidden"], ["hidden", "normal", "hidden"]);
const BYPASS = steps(["changed", "changed"], ["bypass", "bypass"]);
/** The false proof the review found: our own connection changes, no other connection does. */
const OWN_ONLY = steps(["bypass", "bypass"], ["normal", "normal"]);

/** A run as rawhttp saves it: CL.TE, with characters that a script has to write with care. */
function rawRun(o: Partial<RawRun> = {}, url = AT): RawRun {
  const host = new URL(url).host;
  const inside = 'GET /admin HTTP/1.1\r\nX-T: t\r\nX-Odd: "\\\x0b\xe9\t%s\r\nX-Pib: x';
  const post = (body: string) => `POST / HTTP/1.1\r\nHost: ${host}\r\nX-T: t\r\nContent-Length: ${body.length}\r\nTransfer-Encoding: chunked\r\n\r\n${body}`;
  const call = { action: "confirm", url, technique: "CL.TE", variant: "space", hidden: "/admin" };
  return { action: "confirm", technique: "CL.TE", variant: "space", verdict: "cross", hidden: "/admin", call, sent: post(`0\r\n\r\n${inside}`), steps: CROSS, over: "HTTP/1.1", next: `GET / HTTP/1.1\r\nHost: ${host}\r\nX-T: t\r\n\r\n`, control: post("0\r\n\r\n"), normal: { status: 200 }, direct: { status: 403 }, ...o };
}

const SECRETS = '{"email":"carla@practice-c.test","phone":"+1 202 555 0143","role":"owner"}';
const file = (raw: RawRun, answer: string | null = SECRETS) => ({ at: "2027-01-01T00:00:01Z", request: { method: "RAW", url: raw.call.url, account: null, headers: {}, body: raw.sent.replace(/\r\n/g, "\\r\\n\n") }, response: answer === null ? null : { status: 200, headers: {}, body: answer }, raw });
const http = (url: string, status: number, body: string, method = "GET", account: string | null = null) => ({ at: "2027-01-01T00:00:00Z", request: { method, url, account, headers: {}, body: null }, response: { status, headers: {}, body } });

/** A front that counts by Content-Length, a back that reads chunks, and one line between them for everybody. */
async function pair(): Promise<{ url: string; got: string[]; close: () => void }> {
  const got: string[] = [];
  let held = "";
  const server = net.createServer((s) => {
    const n = got.push("") - 1;
    let buf = "";
    s.on("error", () => {});
    s.on("data", (d) => {
      got[n] += d.toString("latin1");
      buf += d.toString("latin1");
      for (let end = buf.indexOf("\r\n\r\n"); end >= 0; end = buf.indexOf("\r\n\r\n")) {
        const size = end + 4 + Number(/content-length: (\d+)/i.exec(buf.slice(0, end))?.[1] ?? 0);
        if (buf.length < size) return;
        const post = buf.startsWith("POST ");
        const body = post ? "posted" : held ? "the admin page" : "the home page";
        held = post ? buf.slice(end + 9, size) : "";
        buf = buf.slice(size);
        s.write(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
      }
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  return { url: `http://127.0.0.1:${(server.address() as net.AddressInfo).port}/`, got, close: () => server.close() };
}

/** The code that judges, reports and retests request smuggling, on made-up runs of rawhttp. Nothing leaves this machine. */
export async function runDesyncProofChecks(): Promise<Check[]> {
  const out: Check[] = [];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-desync-"));
  const keep = ["PI_BUGHUNT_CONFIG", "PI_BUGHUNT_STATE_DIR", "PI_BUGHUNT_DB", "PI_BUGHUNT_SCOPE"].map((k) => [k, process.env[k]] as const);
  for (const [k] of keep) delete process.env[k];
  process.env.PI_BUGHUNT_CONFIG = path.join(tmp, "config.json");
  fs.writeFileSync(process.env.PI_BUGHUNT_CONFIG, JSON.stringify({ state_dir: path.join(tmp, "state"), header: { name: "X-T", value: "t" } }));
  const check = async (name: string, fn: () => Promise<string | true> | string | true) => {
    try {
      const r = await fn();
      out.push({ name, ok: r === true || r.startsWith("skipped"), detail: r === true ? "" : r });
    } catch (e) {
      out.push({ name, ok: false, detail: `error=${e instanceof Error ? (e.stack ?? e.message).slice(0, 500) : e}` });
    }
  };
  const folder = (name: string, files: Record<string, unknown>): string => {
    const dir = path.join(tmp, name);
    fs.mkdirSync(dir, { recursive: true });
    for (const [n, v] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), JSON.stringify(v));
    return dir;
  };
  const RAW = "http-05-RAW-x.json";

  // ---- what counts as a proof
  const judged: Array<[string, string, unknown, RegExp | true]> = [
    ["another connection got the hidden answer twice", "http-smuggling", file(rawRun()), true],
    ["the same for the escalator", "escalation", file(rawRun()), true],
    ["a refused page answers when hidden", "http-smuggling", file(rawRun({ verdict: "bypass", steps: BYPASS })), true],
    ["smuggling as a proof of IDOR", "idor", file(rawRun()), /request smuggling only/],
    ["smuggling as a proof of XSS", "xss", file(rawRun()), /request smuggling only/],
    ["cross by word, once by its steps", "http-smuggling", file(rawRun({ steps: steps(["hidden", "hidden"], ["hidden", "normal", "normal"]) })), /1 of 3 times/],
    ["cross by word, only our own connection by its steps", "http-smuggling", file(rawRun({ steps: steps(["hidden", "hidden"], []) })), /0 of 0 times/],
    ["bypass by word, another page by its steps", "http-smuggling", file(rawRun({ verdict: "bypass", steps: steps(["changed", "changed"], ["bypass", "changed"]) })), /1 of 2 times/],
    ["bypass only on our own connection is not a proof", "http-smuggling", file(rawRun({ verdict: "bypass", steps: OWN_ONLY })), /0 of 2 times/],
    ["bypass of a page that is open", "http-smuggling", file(rawRun({ verdict: "bypass", steps: BYPASS, direct: { status: 200 } })), /no access rule/],
    ["bypass of a page that was busy", "http-smuggling", file(rawRun({ verdict: "bypass", steps: BYPASS, direct: { status: 429 } })), /no access rule/],
    ["bypass without a direct answer", "http-smuggling", file(rawRun({ verdict: "bypass", steps: BYPASS, direct: null })), /no access rule/],
    ["bypass of a page that is merely missing (404)", "http-smuggling", file(rawRun({ verdict: "bypass", steps: BYPASS, direct: { status: 404 } })), /no access rule/],
    ["a control that breaks our next request by itself", "http-smuggling", file(rawRun({ normal: { status: 400 } })), /the control breaks our next request too/],
    ["only our own connection", "http-smuggling", file(rawRun({ verdict: "own", steps: steps(["hidden", "hidden"], ["normal", "normal"]) })), /one server that reads leftovers as the next request looks the same/],
    ["a timeout", "http-smuggling", file(rawRun({ action: "probe", verdict: "timing" })), /Run rawhttp confirm/],
    ["no sign, and no answer", "http-smuggling", file(rawRun({ verdict: "none", steps: steps(["none", "none"], ["normal", "normal"]) }), null), /nothing was shown/],
    ["a run without a clear result", "http-smuggling", file(rawRun({ verdict: "unclear" })), /no clear result/],
    ["bytes of the worker", "http-smuggling", file(rawRun({ action: "send", verdict: "cross" })), /show it with rawhttp confirm/],
    ["an ordinary request", "http-smuggling", http(AT, 200, "x"), /not a file of rawhttp confirm/],
  ];
  for (const [i, [name, cls, saved, want]] of judged.entries())
    await check(`${want === true ? "accepts" : "rejects"} as smuggling: ${name}`, () => {
      const r = checkProof(folder(`judged-${i}`, { [RAW]: saved }), cls, { kind: "desync", attack: RAW, control: "none", marker: "" }, []);
      return (want === true ? r.ok && /Not shown: /.test(r.reason) : !r.ok && want.test(r.reason)) || `${r.ok} ${r.reason}`;
    });

  const mine = { name: "A", fields: { email: "carla@practice-c.test" } } as never;
  const shelf = folder("other-kinds", {
    [RAW]: file(rawRun({ verdict: "bypass", steps: BYPASS })),
    "http-06-RAW-own.json": file(rawRun({ verdict: "own" })),
    "http-01-GET-admin.json": http(`${AT}admin`, 403, "no"),
    "http-02-GET-home.json": http(AT, 200, "home"),
    "http-03-GET-a.json": http(`${AT}me`, 200, "before", "GET", "A"),
    "http-09-GET-a.json": http(`${AT}me`, 200, "after /admin", "GET", "A"),
  });
  const claim = (kind: ProofKind, attack: string, control: string, marker: string, action?: string, cls = "escalation") => checkProof(shelf, cls, { kind, attack, control, marker, action }, [mine]);
  const [DIRECT, HOME] = ["http-01-GET-admin.json", "http-02-GET-home.json"];
  const kinds: Array<[string, ReturnType<typeof claim>, RegExp | true]> = [
    ["victim_data", claim("victim_data", RAW, DIRECT, "carla@practice-c.test"), /kind "desync"/],
    ["content", claim("content", RAW, DIRECT, "202 555 0143"), /kind "desync"/],
    ["content, raw as control", claim("content", HOME, RAW, "a long marker"), /kind "desync"/],
    ["true_false", claim("true_false", RAW, DIRECT, "x", undefined, "sqli"), /kind "desync"/],
    ["state_change made by raw bytes", claim("state_change", "http-09-GET-a.json", "http-03-GET-a.json", "/admin", RAW), /kind "desync"/],
    ["fields, against the refused page itself", claim("fields", RAW, DIRECT, "email, phone"), true],
    ["fields, against another page", claim("fields", RAW, HOME, "email, phone"), /same hidden page directly/],
    ["fields, raw as control", claim("fields", HOME, RAW, "email, phone"), /asked for directly with http/],
    ["fields from a run that proves nothing", claim("fields", "http-06-RAW-own.json", DIRECT, "email, phone"), /only our own connection/],
  ];
  for (const [name, r, want] of kinds) out.push({ name: `a raw file as proof of ${name}: ${want === true ? "yes" : "no"}`, ok: want === true ? r.ok : !r.ok && want.test(r.reason), detail: r.reason });

  await check("raw bytes do not hide who sent a stored payload", () => {
    const visit = (n: number, fired: unknown[]) => ({ at: "2027-01-01T00:00:09Z", visit: { url: `${AT}p${n}`, account: "A", attacker_html: null, script_used_before: false }, marker: "pibh1", fired, requests: ["GET"] });
    const dir = folder("stored", { [RAW]: file(rawRun({ action: "send", sent: "POST /p HTTP/1.1\r\n\r\npibh1" })), "browser-07-x.json": visit(1, [{ type: "title", url: AT, in_scope: true }]), "browser-08-x.json": visit(2, []) });
    const r = checkProof(dir, "xss", { kind: "browser", attack: "browser-07-x.json", control: "browser-08-x.json", marker: "pibh1" }, []);
    return (!r.ok && /self-XSS/.test(r.reason)) || `${r.ok} ${r.reason}`;
  });

  await check("the proof kind is read, and check_proof offers it", async () => {
    const tools: Array<{ name: string; description: string; parameters: unknown }> = [];
    (await import("../extensions/hunt-tools.ts")).default({ registerTool: (t: never) => tools.push(t) } as never);
    const t = tools.find((x) => x.name === "check_proof");
    const p = parseProof(`VERDICT: PASS\n**PROOF:** desync (request smuggling)\nATTACK: ${RAW}\nCONTROL: ${RAW}\nMARKER: /admin`);
    return (p.kind === "desync" && p.attack === RAW && JSON.stringify(t?.parameters).includes('"desync"') && Boolean(t?.description.includes("desync:"))) || JSON.stringify([p, t?.parameters]);
  });

  // ---- validator, retest, report
  const db = openDb();
  const scope: ScopeConfig = { in_scope: ["*.example.test", "127.0.0.1"], max_requests: 30, min_interval_ms: 2000 };
  const run = getRun(db, createRun(db, { target: "desync", program: "desync", goal: "g", brief_path: "", scope_json: JSON.stringify(scope) }))!;
  /** A finding with its proof, as the validator leaves it. */
  const proven = (feature: string, raw: RawRun, lines = `PROOF: desync\nATTACK: ${RAW}\nCONTROL: ${RAW}\nMARKER: /admin`) => {
    const host = new URL(raw.call.url).hostname;
    const id = insertCells(db, run.id, [{ host, feature, cls: "http-smuggling" }])[0];
    const dir = path.join(evidenceRootFor(run.id), `cell-${id}`, "validator");
    fs.mkdirSync(dir, { recursive: true });
    fs.mkdirSync(path.join(runDirFor(run.id), "answers"), { recursive: true });
    fs.writeFileSync(path.join(dir, RAW), JSON.stringify(file(raw)));
    fs.writeFileSync(path.join(runDirFor(run.id), "answers", `validate-cell-${id}.md`), `VERDICT: PASS\n${lines}\n`);
    const fid = addFinding(db, { run_id: run.id, cell_id: id, host, title: "t", severity: "High", validator_state: "passed" });
    return { f: listFindings(db, run.id).find((x) => x.id === fid)!, cell: getCell(db, id)!, dir };
  };
  const asked: string[] = [];
  const ask = (async (o: { text: string }) => (asked.push(o.text), { model: "m", answer: { title: "HTTP request smuggling (CL.TE) on a.example.test", summary: "S.", steps: ["Send the bytes: {{ATTACK}}", "Look at the answer."], impact: "I.", fix: "F.", cvss: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N" } })) as never;
  const draft = async (raw: RawRun) => {
    const p = proven(`draft ${db.prepare("SELECT count(*) AS n FROM findings").get()!.n}`, raw);
    const d = await draftReport(db, run, p.f, ask);
    return { ...d, text: fs.readFileSync(d.file, "utf8"), files: fs.readdirSync(d.dir).sort().join() };
  };

  await check("the validator is told how smuggling is repeated and what it is worth, in checks for it only", () => {
    const text = (cls: string) => buildValidatorPrompt(run, { ...proven(`prompt ${cls}`, rawRun()).cell, cls }, "claim", null, listFindings(db, run.id)[0], { scope, notes: [], cap: 30 });
    const [a, b] = [text("http-smuggling"), text("idor")];
    const titles = [titleOf("HTTP request smuggling in the front page", "RAW a.example.test/"), titleOf("IDOR in x", "GET a.example.test/v1")].join(" | ");
    return (/repeat it with rawhttp confirm/.test(a) && /High at most/.test(a) && !/rawhttp confirm/.test(b) && /^PROOF: .*desync \(request smuggling\)/m.test(b) && titles === "HTTP request smuggling on a.example.test | IDOR in GET /v1 on a.example.test") || `${titles}\n${a.slice(0, 2500)}`;
  });

  await check("a retest repeats the raw run with its own arguments, and only such a run can say fixed", () => {
    const p = proven("retest", rawRun());
    const then = proofText(p.dir, fs.readFileSync(path.join(runDirFor(run.id), "answers", `validate-cell-${p.cell.id}.md`), "utf8"));
    const prompt = buildRetestPrompt(run, p.cell, p.f, { proof: then.text, claim: "", scope, cap: 50, decided: [] });
    const told = then.text.includes(JSON.stringify(rawRun().call)) && then.text.includes("rawhttp tool") && !then.text.includes("CONTROL:") && /^PROOF: .*desync/m.test(prompt);
    const none = { verdict: "none", steps: steps(["normal", "normal"], ["normal", "normal"]) };
    const cases: Array<[string, unknown, boolean]> = [
      ["the same run, without a sign", file(rawRun(none)), true],
      ["the same, and the connection is closed now", file(rawRun({ ...none, steps: steps(["none", "none"], ["normal", "normal"]) }), null), true],
      ["a run without a clear result", file(rawRun({ verdict: "unclear", normal: undefined })), false],
      ["a site that blocks us", file(rawRun({ ...none, normal: { status: 429 } })), false],
      ["only a probe", file(rawRun({ action: "probe", verdict: "none", normal: undefined })), false],
      ["an ordinary request", http(AT, 200, "home"), false],
      ["another host", file(rawRun(none, "https://b.example.test/")), false],
    ];
    const wrong = cases.filter(([, saved, want], i) => reached(folder(`retest-${i}`, { [RAW]: saved }), then.place) !== want).map(([n]) => n);
    // A bug of another kind at the same address: a raw answer counts as one.
    const other = reached(folder("retest-other", { [RAW]: file(rawRun(none)) }), "GET a.example.test/");
    return (told && !wrong.length && other) || `${told} ${other} ${wrong.join("; ")}\n${then.text}`;
  });

  await check("a draft shows the bytes, our next request and both comparisons, without a request that does not exist", async () => {
    const [cross, bypass] = [await draft(rawRun()), await draft(rawRun({ verdict: "bypass", steps: BYPASS }))];
    const has = ["Transfer-Encoding: chunked\\r\\n", "X-Pib: x", "GET / HTTP/1.1\\r\\n", "on connection 2", "The same next request without the attack: HTTP 200", "/admin asked for directly: HTTP 403", "`poc.py`"].filter((x) => !cross.text.includes(x));
    const not = ["RAW /", "poc.sh", "request missing", "For comparison"].filter((x) => cross.text.includes(x));
    return (!has.length && !not.length && cross.files === "poc.py,report.md" && bypass.text.includes("connection 2") && asked[0].includes("X-Pib: x") && !asked[0].includes("# {{CONTROL}}")) || `missing ${has.join("; ")}, too much ${not.join("; ")}, ${cross.files}\n${cross.text}`;
  });

  await check("a draft of an HTTP/2 run lists the headers and says how to repeat it, without a script", async () => {
    const sent = "POST / HTTP/2\r\nhost: a.example.test\r\nx-t: t\r\nx-pib: x\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nX-Pib: x";
    const d = await draft(rawRun({ technique: "H2.TE", variant: "crlf", over: "HTTP/2", sent, next: "GET / HTTP/2\r\nhost: a.example.test\r\n\r\n" }));
    return (d.files === "report.md" && d.warnings.some((w) => w.includes("Burp Repeater")) && d.text.includes("   host: a.example.test\n") && d.text.includes("x-pib: x\\r\\ntransfer-encoding: chunked\n") && d.text.includes("GET /admin HTTP/1.1\\r\\n")) || `${d.files} ${d.warnings.join("; ")}\n${d.text}`;
  });

  await check("bytes that hold a session of ours give no script", async () => {
    saveSession(db, run, "A", readSession("Authorization: Bearer token-of-account-a"), ["a.example.test"]);
    const r = getRun(db, run.id)!;
    const raw = rawRun();
    const d = await draftReport(db, r, proven("secret", { ...raw, sent: raw.sent.replace("X-Odd: ", "Authorization: Bearer token-of-account-a\r\nX-Odd: ") }).f, ask);
    return (!fs.existsSync(path.join(d.dir, "poc.py")) && d.warnings.some((w) => w.includes("session")) && !fs.readFileSync(d.file, "utf8").includes("token-of-account-a")) || d.warnings.join("; ");
  });

  const python = await new Promise<boolean>((r) => execFile("python3", ["--version"], (e) => r(!e)));
  await Promise.all(
    (["cross", "bypass"] as const).map((verdict) =>
      check(`poc.py sends the saved bytes and shows the bug: ${verdict}`, async () => {
        if (!python) return "skipped: python3 is not installed";
        const site = await pair();
        try {
          const raw = rawRun({ verdict, steps: verdict === "cross" ? CROSS : BYPASS }, site.url);
          const d = await draft(raw);
          const said = await new Promise<string>((r) => execFile("python3", [path.join(d.dir, "poc.py")], { timeout: 40_000 }, (e, so, se) => r(`${so}${se}${e ? e.message : ""}`)));
          const want = [raw.control, raw.next, raw.sent, raw.next, raw.sent, raw.next, raw.sent, raw.next];
          const pages = [...said.matchAll(/our next request: HTTP 200\nthe (\w+) page/g)].map((m) => m[1]).join();
          return (JSON.stringify(site.got) === JSON.stringify(want) && pages === "home,admin,admin,admin") || `${pages}\n${said}\n${JSON.stringify(site.got)}`;
        } finally {
          site.close();
        }
      }),
    ),
  );

  db.close();
  for (const [k, v] of keep) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  fs.rmSync(tmp, { recursive: true, force: true });
  return out;
}

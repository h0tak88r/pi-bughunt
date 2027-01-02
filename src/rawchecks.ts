import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { startDesync, type Desync } from "./desync.ts";
import { checkRaw, RAW_MAX_BYTES, runRaw, takeAnswer, type RawParams, type Technique } from "./rawhttp.ts";
import { requestsUsed, resetCounters, runWithCellContext, type ScopeConfig } from "./scope.ts";

interface Check {
  name: string;
  ok: boolean;
  detail: string;
}

type Servers = Parameters<typeof startDesync>[0];
type Raw = Awaited<ReturnType<typeof runRaw>> & { used: number; log: string[]; raw?: { verdict: string; sign?: string | null; steps: unknown[] } };

const MINE = "X-T: t";
const HOLD = "X-Pib: x";

/**
 * Raw requests against servers of our own (desync.ts). Every check has a host name of its own, because the pace is
 * kept per host name: so they run at the same time and each still waits its 2 seconds between requests.
 */
export async function runRawChecks(): Promise<Check[]> {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pi-bughunt-raw-"));
  const keep = ["PI_BUGHUNT_CONFIG", "PI_BUGHUNT_STATE_DIR", "PI_BUGHUNT_DB", "PI_BUGHUNT_SCOPE", "PI_BUGHUNT_MAX_REQUESTS"].map((k) => [k, process.env[k]] as const);
  for (const [k] of keep) delete process.env[k];
  process.env.PI_BUGHUNT_CONFIG = path.join(tmp, "config.json");
  fs.writeFileSync(process.env.PI_BUGHUNT_CONFIG, JSON.stringify({ state_dir: path.join(tmp, "state"), header: { name: "X-T", value: "t" } }));
  // The names of the checks lead to this machine, without asking a name server.
  const lookup = dns.lookup;
  const names = (host: string, o: dns.LookupOptions, cb: (...x: unknown[]) => void): void => (host.endsWith(".example.test") ? process.nextTick(() => (o.all ? cb(null, [{ address: "127.0.0.1", family: 4 }]) : cb(null, "127.0.0.1", 4))) : lookup(host, o, cb as never));
  (dns as { lookup: unknown }).lookup = names;
  resetCounters();

  const jobs: Array<[string, () => Promise<string | true> | string | true]> = [];
  const check = (name: string, fn: () => Promise<string | true> | string | true): void => void jobs.push([name, fn]);

  /** A check of its own: scope, evidence, count and host name. */
  const cell = <T>(name: string, o: Partial<ScopeConfig>, fn: (host: string, id: string) => Promise<T>): Promise<T> => {
    const file = path.join(tmp, `${name}.json`);
    const evidence = path.join(tmp, `ev-${name}`);
    fs.writeFileSync(file, JSON.stringify({ in_scope: ["*.example.test"], max_requests: 50, min_interval_ms: 2000, allow: { raw: "full" }, ...o, cell_id: name, evidence_dir: evidence }));
    return runWithCellContext({ scopeFile: file, evidenceDir: evidence, cellId: name, worker: true }, () => fn(`${name}.example.test`, name));
  };
  /** One call of the tool against servers that live only for it. */
  const ask = async (name: string, servers: Servers, call: Omit<RawParams, "url">, o: Partial<ScopeConfig> = {}): Promise<Raw> => {
    const d: Desync = await startDesync(servers);
    try {
      return await cell(name, o, async (host, id) => {
        const r = await runRaw({ url: `${d.url.replace("127.0.0.1", host)}/`, timeout_ms: 3000, ...call });
        return { ...r, used: requestsUsed(id), log: [...d.log], raw: r.evidence ? JSON.parse(fs.readFileSync(r.evidence, "utf8")).raw : undefined };
      });
    } finally {
      await d.close();
    }
  };
  /** A server of its own kind: what it answers to the bytes that came in so far. */
  const site = async <T>(on: (s: net.Socket, got: string, server: net.Server) => void, fn: (port: number) => Promise<T>): Promise<T> => {
    const server = net.createServer((s) => {
      let got = "";
      s.on("error", () => {});
      s.on("data", (d: Buffer) => on(s, (got += d.toString("latin1")), server));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    try {
      return await fn((server.address() as net.AddressInfo).port);
    } finally {
      server.close();
    }
  };
  const page = (status: number, text: string): string => `HTTP/1.1 ${status} X\r\nContent-Length: ${text.length}\r\n\r\n${text}`;
  const all = async <T>(x: T[], fn: (x: T) => Promise<string | undefined>): Promise<string | true> => (await Promise.all(x.map(fn))).filter(Boolean).join("\n") || true;
  const told = (r: Raw): string => `${r.text.slice(0, 1500)}\nback server: ${r.log.join(", ")}`;

  // ---- timing --------------------------------------------------------------------------------------
  const timing = (list: Array<[string, Servers, string | null, "h2"?]>) => all(list, async ([name, servers, want, over]) => {
    const r = await ask(name, servers, { action: "probe", over });
    return r.ok && r.raw?.sign === want && r.verdict === (want ? "timing" : "none") ? undefined : `${name}: wanted ${want}, got ${r.raw?.sign}. ${told(r)}`;
  });
  check("timing finds a front and a back that read the length differently, both ways round", () => timing([["t-clte", { front: "cl", back: "te" }, "CL.TE"], ["t-tecl", { front: "te", back: "cl" }, "TE.CL"]]));
  check("timing finds nothing on a single server", () => timing([["t-one-te", { front: "none", back: "te" }, null], ["t-one-cl", { front: "none", back: "cl" }, null]]));
  check("timing finds nothing when front and back agree", () => timing([["t-both-te", { front: "te", back: "te" }, null], ["t-both-cl", { front: "cl", back: "cl" }, null]]));
  check("timing over HTTP/2 finds H2.CL, and nothing on a single server", () => timing([["t-h2cl", { front: "cl", back: "cl", over: "h2" }, "H2.CL", "h2"], ["t-h2-one", { front: "none", back: "cl", over: "h2" }, null, "h2"]]));

  // ---- a hidden request ----------------------------------------------------------------------------
  const KINDS: Array<[Technique, Servers]> = [
    ["CL.TE", { front: "cl", back: "te" }],
    ["TE.CL", { front: "te", back: "cl" }],
    ["CL.0", { front: "cl", back: "nobody" }],
    ["H2.CL", { front: "cl", back: "cl", over: "h2" }],
    ["H2.TE", { front: "cl", back: "te", over: "h2" }],
  ];
  const wants = (name: string, r: Raw, want: string): string | undefined => (r.ok && r.verdict === want && r.raw?.verdict === want ? undefined : `${name}: wanted ${want}, got ${r.verdict}. ${told(r)}`);
  const host = (kind: string, more: string): string => `${kind.toLowerCase().replace(".", "-")}-${more}`;
  /** One run for each technique; two checks read it. */
  const crossed = new Map<Technique, Promise<Raw>>();
  const cross = ([technique, servers]: [Technique, Servers]): Promise<Raw> => {
    const run = crossed.get(technique) ?? ask(host(technique, "cross"), { ...servers, pool: "shared" }, { action: "confirm", technique });
    crossed.set(technique, run);
    return run;
  };
  for (const k of KINDS) check(`${k[0]}: another connection of ours gets the hidden answer, so the verdict is cross`, async () => wants(k[0], await cross(k), "cross") ?? true);
  check("a page that the front refuses answers when hidden: bypass, and cross is not claimed", () =>
    all(KINDS, async ([technique, servers]) => wants(technique, await ask(host(technique, "bypass"), { ...servers, pool: "shared" }, { action: "confirm", technique, hidden: "/admin" }), "bypass")));
  check("a single server that reads leftovers as the next request is never called proven", () =>
    all<[Technique, Servers, string, string?]>(
      [
        ["CL.0", { front: "none", back: "nobody" }, "own"],
        ["CL.TE", { front: "none", back: "te" }, "own"],
        ["TE.CL", { front: "none", back: "cl" }, "own", "/admin"],
        ["H2.CL", { front: "none", back: "cl", over: "h2" }, "none"],
      ],
      async ([technique, servers, want, hidden]) => wants(technique, await ask(host(technique, "one"), servers, { action: "confirm", technique, hidden }), want),
    ));
  check("a confirm run counts every request that a server can have seen from us", () =>
    all(KINDS, async (k) => {
      const r = await cross(k);
      // Each hidden request ate the next one of ours, which so is not in the log of the back; the first was asked for directly.
      const seen = r.log.length + r.log.filter((l) => l === "GET /robots.txt").length - 1;
      return r.used === seen ? undefined : `${k[0]}: counted ${r.used}, seen ${seen}. ${told(r)}`;
    }));

  check("a site that begins to show a challenge page to everybody proves nothing", () => {
    let n = 0;
    const on = (s: net.Socket, got: string): void => void s.end(++n > 6 ? page(200, "<title>Are you human?</title>Press the button") : got.startsWith("GET /admin") ? page(403, "Forbidden") : page(200, "<title>Shop</title>Lamps"));
    return site(on, (port) => cell("human", {}, async (name) => {
      const r = await runRaw({ action: "confirm", technique: "CL.TE", url: `http://${name}:${port}/`, hidden: "/admin", timeout_ms: 3000 });
      return r.verdict === "unclear" || r.verdict === "none" || `${r.verdict}: ${r.text}`;
    }));
  });
  check("a hidden page that looks like our own next one is not reported as no sign", async () => {
    const r = await ask("same-page", { front: "cl", back: "te" }, { action: "confirm", technique: "CL.TE", hidden: "/?a=1" });
    return (r.verdict ?? "unclear") === "unclear" || told(r);
  });
  check("hidden requests count against the limit of the check when the run breaks off", () => {
    let hid = false;
    const on = (s: net.Socket, got: string, server: net.Server): void => {
      if (got.endsWith("\r\n\r\n") || got.includes("GET /robots.txt")) s.write(page(200, got.startsWith("GET /robots.txt") ? "User-agent: *" : "<title>Shop</title>Lamps"));
      // The first hidden request is the last connection it takes.
      if (got.includes("0\r\n\r\nGET /robots.txt") && !hid) hid = Boolean(server.close());
    };
    return site(on, (port) => cell("breaks-off", {}, async (name) => {
      const r = await runRaw({ action: "confirm", technique: "CL.TE", url: `http://${name}:${port}/`, timeout_ms: 3000 });
      const dir = path.join(tmp, `ev-${name.split(".")[0]}`);
      const kept = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")).raw?.hidden) : [];
      return (hid && /did not go through/.test(r.text) && kept.length === 1) || `a hidden request was sent: ${hid}, files that say so: ${kept.length}. ${r.text}`;
    }));
  });

  // ---- permission ----------------------------------------------------------------------------------
  const hides = (target = "/robots.txt"): string => `GET ${target} HTTP/1.1\r\n${MINE}\r\n${HOLD}`;
  const outer = (body: string, more = ""): string => `POST / HTTP/1.1\r\nHost: app.example.test\r\n${MINE}\r\n${more}Content-Length: ${body.length}\r\n\r\n${body}`;
  const silent = (name: string, r: Raw, word: RegExp): string | undefined => (!r.ok && word.test(r.text) && !r.log.length && !r.used && !r.evidence ? undefined : `${name}: ${told(r)}`);
  const clTe: Servers = { front: "cl", back: "te" };
  check("a hidden request is refused without the operator's yes, and nothing reaches the server", () =>
    all<[string, Omit<RawParams, "url">]>([["p-confirm", { action: "confirm", technique: "CL.TE" }], ["p-send", { action: "send", raw: outer(hides()) }]], async ([name, call]) => silent(name, await ask(name, clTe, call, { allow: { raw: true } }), /--raw full/)));
  check("without the yes, bytes that may leave something for the next visitor are refused", async () => {
    const d = await startDesync(clTe);
    try {
      const r = await cell("leaves", { allow: { raw: true } }, (name) => runRaw({ action: "send", url: `${d.url.replace("127.0.0.1", name)}/`, raw: "POST / HTTP/1.1\r\nHost: {{host}}\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG", timeout_ms: 3000 }));
      const visitor = await fetch(d.url);
      return (!r.ok && visitor.status === 200) || `a visitor's GET / got ${visitor.status} ${await visitor.text()}. ${r.text.slice(0, 300)}`;
    } finally {
      await d.close();
    }
  });
  check("a test host needs no such yes", async () => wants("test host", await ask("p-test", clTe, { action: "confirm", technique: "CL.TE" }, { allow: { raw: true }, test_hosts: ["p-test.example.test"] }), "cross") ?? true);
  check("without the allowance for raw requests nothing is sent", () =>
    all<[string, Omit<RawParams, "url">]>([["n-probe", { action: "probe" }], ["n-confirm", { action: "confirm", technique: "CL.TE" }], ["n-send", { action: "send", raw: "GET / HTTP/1.1\r\nHost: {{host}}\r\n\r\n" }]], async ([name, call]) => silent(name, await ask(name, clTe, call, { allow: {}, test_hosts: [`${name}.example.test`] }), /not allowed for this check/)));

  // ---- the rules for bytes -------------------------------------------------------------------------
  const scope: ScopeConfig = { in_scope: ["*.example.test"] };
  const rule = (bytes: string, mayHide = true) => checkRaw(Buffer.from(bytes, "latin1"), new URL("http://app.example.test/"), scope, mayHide);
  const chunked = (...parts: string[]): string => `POST / HTTP/1.1\r\nHost: app.example.test\r\n${MINE}\r\nTransfer-Encoding: chunked\r\n\r\n${parts.map((p) => `${p.length.toString(16)}\r\n${p}\r\n`).join("")}0\r\n\r\n`;
  const waits = (body: string, n: number, target = "/robots.txt"): string => `GET ${target} HTTP/1.1\r\nHost: app.example.test\r\n${MINE}\r\nContent-Length: ${body.length + n}\r\n\r\n${body}`;
  check("bytes that could do harm are refused, each for its own reason", () => {
    const bad: Array<[string, string, RegExp]> = [
      ["hidden POST", outer(hides().replace("GET", "POST")), /only read/],
      ["hidden DELETE", outer(hides("/x").replace("GET", "DELETE")), /only read|can change/],
      ["hidden DELETE by a header", outer(`GET /x HTTP/1.1\r\n${MINE}\r\nX-HTTP-Method-Override: DELETE\r\n${HOLD}`), /only read|can change|override/i],
      ["hidden action by a header", outer(`GET / HTTP/1.1\r\n${MINE}\r\nX-Original-URL: /logout\r\n${HOLD}`), /action|override|another address/i],
      ["hidden /logout", outer(hides("/logout")), /sounds like an action/],
      ["hidden /account/delete", outer(hides("/account/delete")), /action|can change/],
      ["hidden address of another host", outer(hides("http://other.test/")), /other\.test is not in scope/],
      ["hidden Host of another host", outer(`GET /robots.txt HTTP/1.1\r\nHost: other.test\r\n${MINE}\r\n${HOLD}`), /other\.test is not in scope/],
      ["Host of another host on a line of its own", `GET / HTTP/1.1\r\nHost:\r\n other.test\r\n${MINE}\r\n\r\n`, /other\.test is not in scope/],
      ["hidden, without the program's header", outer(`GET /robots.txt HTTP/1.1\r\n${HOLD}`), /program's header/],
      ["hidden and complete", outer(`${hides()}\r\n\r\n`), /is complete/],
      ["hidden and complete with its body", outer(waits("x=1", 0)), /is complete/],
      ["hidden, takes 65 bytes of the next", outer(waits("x=1", 65)), /at most 64/],
      ["hidden, unfinished with a length", outer(`GET /robots.txt HTTP/1.1\r\n${MINE}\r\nContent-Length: 500\r\n${HOLD}`), /must not have a Content-Length/],
      ["hidden with chunks", outer(`GET /robots.txt HTTP/1.1\r\n${MINE}\r\nTransfer-Encoding: chunked\r\n${HOLD}`), /Transfer-Encoding/],
      ["two hidden for two pages", outer(waits(hides("/b"), 10, "/a")), /one hidden request/],
      ["two hidden for one page", outer(waits(hides(), 10)), /one hidden request/],
      ["too large", outer("x".repeat(RAW_MAX_BYTES)), /too many/],
      ["CONNECT", "CONNECT app.example.test:443 HTTP/1.1\r\nHost: app.example.test\r\n\r\n", /tunnel/],
      ["hidden CONNECT", outer(hides("app.example.test:443").replace("GET", "CONNECT")), /tunnel/],
      ["split over two chunks", chunked("DEL", `ETE /x HTTP/1.1\r\n${MINE}\r\n${HOLD}`), /only read|can change/],
      ["split so that no line shows it", chunked("DELET", "E /x HT", `TP/1.1\r\n${MINE}\r\n${HOLD}`), /only read|can change/],
      ["split over chunks that are broken", chunked("DELET", "E /x HT", `TP/1.1\r\n${MINE}\r\n${HOLD}`).replace(/0\r\n\r\n$/, "0\r\n"), /only read|can change/],
      ["request line with tabs", outer(hides("/logout").replaceAll("GET /logout ", "GET\t/logout\t")), /sounds like an action/],
      ["in the middle of a line", outer(`x=1&y=${hides("/logout")}`), /sounds like an action/],
      ["behind a bare CR", outer(`x=1\r${hides("/logout")}`), /sounds like an action/],
    ];
    const wrong = bad.flatMap(([name, bytes, word]) => {
      const d = rule(bytes);
      return d.refused && word.test(d.refused) ? [] : [`${name}: ${d.refused ?? "ACCEPTED"}`];
    });
    const shy = rule(chunked("GE", "T /x HT", `TP/1.1\r\n${MINE}\r\n${HOLD}`), false).refused ?? "ACCEPTED";
    if (!/--raw full/.test(shy)) wrong.push(`split over chunks, without the operator's yes: ${shy}`);
    return wrong.join("\n") || true;
  });
  check("harmless malformed requests pass without the operator's yes, and one unfinished GET with it", () => {
    const good: Array<[string, string]> = [
      ["line ends without \\r", `GET / HTTP/1.1\nHost: app.example.test\n${MINE}\n\n`],
      ["two equal Content-Length", `POST / HTTP/1.1\r\nHost: app.example.test\r\n${MINE}\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nx=1`],
      ["no Host", `GET / HTTP/1.1\r\n${MINE}\r\n\r\n`],
      ["odd spacing", `GET  /  HTTP/1.1\r\nHost : app.example.test\r\n${MINE}\r\nX-Odd\t:\t1 \r\n\r\n`],
      ["GET with a body", `GET / HTTP/1.1\r\nHost: app.example.test\r\n${MINE}\r\nContent-Length: 3\r\n\r\nx=1`],
    ];
    const wrong = good.flatMap(([name, bytes]) => {
      const d = rule(bytes, false);
      return !d.refused && d.requests === 1 && !d.hidden.length ? [] : [`${name}: ${JSON.stringify(d)}`];
    });
    for (const [name, bytes] of [["unfinished GET", outer(hides())], ["waits for 10 bytes", outer(waits("x=1", 10))]]) {
      const d = rule(bytes);
      if (d.refused || d.requests !== 2 || d.hidden.join() !== "/robots.txt") wrong.push(`${name}: ${JSON.stringify(d)}`);
    }
    return wrong.join("\n") || true;
  });

  // ---- bytes of the worker -------------------------------------------------------------------------
  check("send adds the program's header when the head lacks it and keeps every other byte; dry sends nothing", () => {
    const got = new Map<net.Socket, string>();
    return site((s, all) => (got.set(s, all), s.write(page(200, "ok"))), (port) =>
      cell("send", {}, async (name, id) => {
        const at = `${name}:${port}`;
        const send = (raw: string, dry = false) => runRaw({ action: "send", url: `http://${at}/`, raw, dry, timeout_ms: 3000 });
        const body = hides();
        const list: Array<[string, string, string]> = [
          ["header missing, odd bytes", `GET /a HTTP/1.1\nHost: {{host}}\r\nX-Odd :\t1 \r\nX-High: \u00ff\u0000\r\n\r\n`, `GET /a HTTP/1.1\n${MINE}\nHost: ${at}\r\nX-Odd :\t1 \r\nX-High: \u00ff\u0000\r\n\r\n`],
          ["header given", `GET /b HTTP/1.1\r\nHost: {{host}}\r\n{{header}}\r\n\r\n`, `GET /b HTTP/1.1\r\nHost: ${at}\r\n${MINE}\r\n\r\n`],
          ["header only in the hidden part", `POST /c HTTP/1.1\r\nHost: {{host}}\r\nContent-Length: ${body.length}\r\n\r\n${body}`, `POST /c HTTP/1.1\r\n${MINE}\r\nHost: ${at}\r\nContent-Length: ${body.length}\r\n\r\n${body}`],
        ];
        const dry = await send(list[0][1], true);
        const wrong = dry.ok && dry.text.startsWith("Not sent") && !got.size && !requestsUsed(id) && !dry.evidence ? [] : [`dry: ${dry.text} ${got.size} connections`];
        for (const [what, raw, want] of list) {
          const r = await send(raw);
          const real = [...got.values()].at(-1) ?? "nothing";
          // Behind a hidden request comes our own next one.
          const next = what.includes("hidden") ? /^GET \/ HTTP\/1\.1\r\n/ : /^$/;
          if (!r.ok || !real.startsWith(want) || !next.test(real.slice(want.length))) wrong.push(`${what}: ${r.text.slice(0, 300)}\nwanted ${JSON.stringify(want)}\ngot    ${JSON.stringify(real)}`);
        }
        return (requestsUsed(id) === 5 && wrong.length === 0) || `${wrong.join("\n")} used=${requestsUsed(id)}, wanted 5`;
      }));
  });

  check("an answer is read to its end, and never before it is complete", () => {
    const next = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    const list: Array<[string, string, string, number, string]> = [
      ["Content-Length", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", 200, "abc"],
      ["chunks with a trailer", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n3;x=1\r\n\r\na\r\n0\r\nX-Sum: 1\r\n\r\n", 200, "wiki\r\na"],
      ["100 Continue", "POST", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok", 201, "ok"],
      ["HEAD", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n", 200, ""],
      ["204", "GET", "HTTP/1.1 204 No Content\r\n\r\n", 204, ""],
    ];
    const wrong = list.flatMap(([name, method, text, status, body]) => {
      const a = takeAnswer(Buffer.from(text + next), method, false);
      const b = a && takeAnswer(Buffer.from(text + next).subarray(a.size), "GET", false);
      const early = [...text].findIndex((_, i) => takeAnswer(Buffer.from(text.slice(0, i)), method, false));
      return a?.answer.status === status && a.answer.body === body && a.size === text.length && b?.answer.status === 404 && early < 0 ? [] : [`${name}: ${JSON.stringify(a)}, then ${JSON.stringify(b?.answer.status)}, early at ${early}`];
    });
    const open = Buffer.from("HTTP/1.1 200 OK\r\n\r\nall of it");
    const [waiting, closed] = [takeAnswer(open, "GET", false), takeAnswer(open, "GET", true)];
    if (waiting || closed?.answer.body !== "all of it") wrong.push(`no length: ${JSON.stringify([waiting, closed])}`);
    const cut = takeAnswer(Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhalf"), "GET", true);
    if (cut?.answer.status !== 200 || cut.answer.body !== "half") wrong.push(`cut in the middle: ${JSON.stringify(cut)}`);
    return wrong.join("\n") || true;
  });

  try {
    return await Promise.all(
      jobs.map(async ([name, fn]) => {
        try {
          const r = await fn();
          return { name, ok: r === true, detail: r === true ? "" : r };
        } catch (e) {
          return { name, ok: false, detail: `error=${e instanceof Error ? (e.stack ?? e.message).slice(0, 500) : e}` };
        }
      }),
    );
  } finally {
    (dns as { lookup: unknown }).lookup = lookup;
    for (const [k, v] of keep) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    resetCounters();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

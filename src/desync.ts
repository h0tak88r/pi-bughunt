import { STATUS_CODES } from "node:http";
import net from "node:net";

/**
 * Small servers on 127.0.0.1 that really disagree about where a request ends (request smuggling), for the offline
 * checks and the practice cycle. They share no code with rawhttp.ts: a mistake there must not hide itself here.
 */
export interface Desync {
  url: string;
  /** Every request the back server read, as "METHOD path". */
  log: string[];
  close(): Promise<void>;
}

/** How a server finds the end of a request: chunks before Content-Length, only Content-Length, or as if none had a body. */
type By = "te" | "cl" | "nobody";

interface Asked {
  method: string;
  path: string;
  bytes: Buffer;
}

const NONE: Buffer = Buffer.alloc(0);

const PAGES = new Map([
  ["/", "<!doctype html><title>Lamp Shop</title><h1>Lamp Shop</h1><p>Lamps for every room.</p>"],
  ["/robots.txt", "User-agent: *\nDisallow: /admin\n"],
  ["/admin", "<!doctype html><title>Staff</title><p>Staff only: 3 open invoices</p>"],
]);
const pageOf = (path: string): string => path.split("?")[0];

const answer = (status: number, text: string, method = "GET"): Buffer => {
  const close = status === 400 ? "Connection: close\r\n" : "";
  return Buffer.from(`HTTP/1.1 ${status} ${STATUS_CODES[status]}\r\nContent-Type: ${text.startsWith("<") ? "text/html" : "text/plain"}\r\n${close}Content-Length: ${text.length}\r\n\r\n${method === "HEAD" ? "" : text}`);
};

/** Where a chunked body ends; undefined while it is not finished, -1 when it is broken. */
function chunkedEnd(t: string): number | undefined {
  let at = 0;
  for (;;) {
    const nl = t.indexOf("\n", at);
    if (nl < 0) return undefined;
    const size = /^([0-9a-f]{1,8})[ \t]*(?:;.*)?\r?$/i.exec(t.slice(at, nl));
    if (!size) return -1;
    at = nl + 1;
    const n = parseInt(size[1], 16);
    if (!n) {
      const end = /^(?:[^\r\n]+\r?\n)*\r?\n/.exec(t.slice(at));
      return end ? at + end[0].length : undefined;
    }
    at += n;
    if (t.length < at + 2) return undefined;
    if (t.slice(at, at + 2) !== "\r\n") return -1;
    at += 2;
  }
}

/** The first request in the bytes as one kind of server reads it; undefined while it is not finished. */
function take(b: Buffer, by: By): Asked | "broken" | undefined {
  const t = b.toString("latin1");
  // Empty lines before a request are skipped, as real servers do.
  const from = /^(?:\r?\n)*/.exec(t)![0].length;
  const nl = t.indexOf("\n", from);
  if (nl < 0) return undefined;
  const line = /^([A-Z]+) (\S+) HTTP\/1\.[01]\r?$/.exec(t.slice(from, nl));
  if (!line) return "broken";
  const end = /\r?\n\r?\n/.exec(t.slice(from));
  if (!end) return undefined;
  const at = from + end.index + end[0].length;
  const head = t.slice(from, at).replace(/\r?\n[ \t]+/g, " ");
  const chunked = by === "te" && /^transfer-encoding[ \t]*:.*chunked/im.test(head);
  const size = chunked ? chunkedEnd(t.slice(at)) : by === "nobody" ? 0 : Number(/^content-length[ \t]*:[ \t]*(\d+)/im.exec(head)?.[1] ?? 0);
  if (size === -1) return "broken";
  if (size === undefined || b.length < at + size) return undefined;
  return { method: line[1], path: line[2], bytes: b.subarray(0, at + size) };
}

/** What answers a request; nothing when the visitor has left. */
type Handler = (r: Asked) => Buffer | Promise<Buffer | undefined>;

/** Answers the requests of one connection in order. A broken one gets 400 and ends it. */
function serve(s: net.Socket, by: By, on: Handler): void {
  let buf = NONE;
  let busy = false;
  const work = async (): Promise<void> => {
    if (busy) return;
    busy = true;
    for (let r = take(buf, by); r; r = take(buf, by)) {
      // Stays busy, so nothing more is read from it.
      if (r === "broken") return void s.end(answer(400, "Bad request"));
      buf = buf.subarray(r.bytes.length);
      const a = await on(r);
      if (!a || s.destroyed) return;
      s.write(a);
    }
    busy = false;
  };
  s.on("error", () => {});
  s.on("data", (d: Buffer) => {
    buf = Buffer.concat([buf, d]);
    void work();
  });
}

/** The name and value pairs of a header block in which every header is written out (HPACK type 0x10, no Huffman). */
function literals(b: Buffer): Array<[string, string]> | undefined {
  let at = 0;
  const text = (): string | undefined => {
    if (at >= b.length || b[at] & 0x80) return undefined;
    let n = b[at++];
    if (n === 127) {
      for (let shift = 0, more = true; more; shift += 7) {
        if (at >= b.length || shift > 21) return undefined;
        more = b[at] >= 128;
        n += (b[at++] & 127) << shift;
      }
    }
    at += n;
    return at > b.length ? undefined : b.toString("latin1", at - n, at);
  };
  const out: Array<[string, string]> = [];
  while (at < b.length) {
    if (b[at++] !== 0x10) return undefined;
    const [k, v] = [text(), text()];
    if (k === undefined || v === undefined) return undefined;
    out.push([k, v]);
  }
  return out;
}

const PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/** :status as one byte of the static table. */
const STATUS: Record<number, number> = { 200: 0x88, 400: 0x8c, 404: 0x8d };

/**
 * The same for HTTP/2, as much of it as the client in rawhttp.ts needs; any other client is cut off. Each request is
 * written as HTTP/1.1 with the lengths and line breaks the client gave, and that is the bug.
 * shortcut: no window updates, so a connection takes 64 KB of bodies; add them when a check sends more.
 */
function serve2(s: net.Socket, on: Handler): void {
  let buf = NONE;
  let begun = false;
  const open = new Map<number, { headers: Array<[string, string]>; body: Buffer[] }>();
  const frame = (type: number, flags: number, id: number, body = NONE): void => {
    const top = Buffer.alloc(9);
    top.writeUIntBE(body.length, 0, 3);
    top[3] = type;
    top[4] = flags;
    top.writeUInt32BE(id, 5);
    if (!s.destroyed) s.write(Buffer.concat([top, body]));
  };
  const finish = async (id: number): Promise<void> => {
    const r = open.get(id);
    if (!r) return;
    open.delete(id);
    const pseudo = (k: string): string => r.headers.find(([x]) => x === k)?.[1] ?? "";
    const rest = r.headers.filter(([k]) => !k.startsWith(":"));
    const body = Buffer.concat(r.body);
    const sized = !body.length || rest.some(([k]) => k === "content-length" || k === "transfer-encoding");
    const lines = [`${pseudo(":method")} ${pseudo(":path")} HTTP/1.1`, `Host: ${pseudo(":authority")}`, ...rest.map(([k, v]) => `${k}: ${v}`), ...(sized ? [] : [`content-length: ${body.length}`]), "", ""];
    const a = await on({ method: pseudo(":method"), path: pseudo(":path"), bytes: Buffer.concat([Buffer.from(lines.join("\r\n"), "latin1"), body]) });
    if (!a) return;
    const status = a.toString("latin1", 9, 12);
    // END_HEADERS, then END_STREAM. 0x08 0x03 is :status with its three digits.
    frame(1, 4, id, STATUS[Number(status)] ? Buffer.from([STATUS[Number(status)]]) : Buffer.concat([Buffer.from([0x08, 0x03]), Buffer.from(status)]));
    frame(0, 1, id, a.subarray(a.indexOf("\r\n\r\n") + 4));
  };
  s.on("error", () => {});
  s.on("data", (d: Buffer) => {
    buf = Buffer.concat([buf, d]);
    if (!begun) {
      if (!PREFACE.startsWith(buf.toString("latin1", 0, PREFACE.length))) return void s.destroy();
      if (buf.length < PREFACE.length) return;
      begun = true;
      buf = buf.subarray(PREFACE.length);
      frame(4, 0, 0);
    }
    while (buf.length >= 9 && buf.length >= 9 + buf.readUIntBE(0, 3)) {
      const body = buf.subarray(9, 9 + buf.readUIntBE(0, 3));
      const [type, flags, id] = [buf[3], buf[4], buf.readUInt32BE(5) & 0x7fffffff];
      buf = buf.subarray(9 + body.length);
      // SETTINGS and PING want an answer, unless they are one.
      if ((type === 4 || type === 6) && !(flags & 1)) frame(type, 1, 0, type === 6 ? body : NONE);
      if (type === 1) {
        const headers = literals(body);
        if (!headers) return void s.destroy();
        open.set(id, { headers, body: [] });
      }
      if (type === 0) open.get(id)?.body.push(body);
      if (type <= 1 && flags & 1) void finish(id);
    }
  });
}

/** How long the first answer in the bytes is; undefined while it is not complete. */
function answerSize(b: Buffer, method: string): number | undefined {
  const end = b.indexOf("\r\n\r\n");
  if (end < 0) return undefined;
  const size = end + 4 + (method === "HEAD" ? 0 : Number(/content-length: (\d+)/i.exec(b.toString("latin1", 0, end))?.[1] ?? 0));
  return b.length >= size ? size : undefined;
}

/** A front's connection to the back: one request at a time, and a new one after the back has closed it. */
class Line {
  private port: number;
  private s?: net.Socket;
  private last: Promise<unknown> = Promise.resolve();
  private got?: (d?: Buffer) => void;

  constructor(port: number) {
    this.port = port;
  }

  ask(r: Asked, visitor: net.Socket): Promise<Buffer | undefined> {
    const turn = this.last.then(() => this.one(r, visitor));
    this.last = turn;
    return turn;
  }

  drop(): void {
    const s = this.s;
    this.s = undefined;
    s?.destroy();
  }

  private open(): net.Socket {
    const s = net.connect(this.port, "127.0.0.1");
    const gone = (): void => {
      if (this.s !== s) return;
      this.drop();
      this.got?.();
    };
    s.on("error", gone);
    s.on("end", gone);
    s.on("close", gone);
    // Bytes nobody waits for: a front does not use such a connection again.
    s.on("data", (d: Buffer) => this.s === s && (this.got ? this.got(d) : this.drop()));
    return s;
  }

  private one(r: Asked, visitor: net.Socket): Promise<Buffer | undefined> {
    return new Promise((resolve) => {
      if (visitor.destroyed) return resolve(undefined);
      let buf = NONE;
      const end = (a: Buffer | undefined, keep: boolean): void => {
        this.got = undefined;
        visitor.off("close", left);
        if (!keep) this.drop();
        resolve(a);
      };
      // The back may be in the middle of a request then, and the next visitor must not finish it.
      const left = (): void => end(undefined, false);
      visitor.once("close", left);
      this.got = (d) => {
        if (!d) return end(answer(502, "Bad gateway"), false);
        buf = Buffer.concat([buf, d]);
        const n = answerSize(buf, r.method);
        if (n !== undefined) end(buf.subarray(0, n), n === buf.length && !/\r\nConnection: close/.test(buf.toString("latin1")));
      };
      (this.s ??= this.open()).write(r.bytes);
    });
  }
}

/**
 * A front and a back server. front "none" is the back alone: what is left over there is only the next request of the
 * same connection. pool "shared": all visitors share one connection to the back, so leftovers hit the next visitor.
 * Over h2 the frames say where a request ends, so the front reads it right whatever `front` is; "none" answers itself.
 */
export async function startDesync(o: { front: "cl" | "te" | "none"; back: "te" | "cl" | "nobody"; pool?: "shared" | "own"; over?: "h1" | "h2" }): Promise<Desync> {
  const log: string[] = [];
  const sockets = new Set<net.Socket>();
  const servers: net.Server[] = [];
  const listen = (on: (s: net.Socket) => void): Promise<number> =>
    new Promise((resolve, reject) => {
      const server = net.createServer((s) => {
        sockets.add(s);
        s.on("close", () => sockets.delete(s));
        on(s);
      });
      servers.push(server);
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve((server.address() as net.AddressInfo).port));
    });

  const back: Handler = (r) => {
    log.push(`${r.method} ${r.path}`);
    // A byte left over shows here: it makes GPOST out of POST.
    if (!/^(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/.test(r.method)) return answer(405, `Unrecognized method ${r.method}`);
    const text = PAGES.get(pageOf(r.path));
    return text === undefined ? answer(404, "Not found", r.method) : answer(200, text, r.method);
  };
  const { front } = o;
  const guarded: Handler = (r) => (pageOf(r.path) === "/admin" ? answer(403, "Forbidden", r.method) : back(r));
  const lone = front === "none";
  let port = await listen((s) => serve(s, o.back, lone && o.over !== "h2" ? guarded : back));
  if (front !== "none" || o.over === "h2") {
    const behind = port;
    const shared = new Line(behind);
    port = await listen((s) => {
      const line = o.pool === "own" ? new Line(behind) : shared;
      if (line !== shared) s.on("close", () => line.drop());
      const pass: Handler = (r) => (pageOf(r.path) === "/admin" ? answer(403, "Forbidden", r.method) : line.ask(r, s));
      if (o.over === "h2") serve2(s, lone ? guarded : pass);
      else if (front !== "none") serve(s, front, pass);
    });
  }
  return {
    url: `http://127.0.0.1:${port}`,
    log,
    close: async () => {
      for (const s of sockets) s.destroy();
      await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
    },
  };
}

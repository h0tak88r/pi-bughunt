#!/usr/bin/env node
/**
 * A small server for your own machine on the internet. It records every request that reaches it, so a
 * hunt can see that a target called out: SSRF, a host header that is trusted, a key address in a JWT.
 * It can also answer with a text or a redirect that a check chose. No packages; Node 20 or newer.
 *
 *   CALLBACK_TOKEN=... node callback-server.mjs --port 8088        (behind your HTTPS proxy)
 *
 * Ids are the first part of the path (/ab12cd…/) or of the host name (ab12cd….cb.example.com). Requests
 * without a known id are kept too, for host-header tests. Nothing is kept for longer than 30 days.
 */
import { createServer } from "node:http";
import { timingSafeEqual, createHash } from "node:crypto";

const KEEP_MS = 30 * 86_400_000;
const MAX_HITS = 5000;
const MAX_IDS = 2000;
const MAX_BODY = 16_384;

export function callbackServer(token) {
  if (!token || token.length < 24) throw new Error("CALLBACK_TOKEN must be at least 24 characters; make one with: openssl rand -hex 24");
  const want = createHash("sha256").update(token).digest();
  const ids = new Map();
  let hits = [];
  let n = 0;
  const allowed = (req) => timingSafeEqual(createHash("sha256").update(String(req.headers.authorization ?? "").replace(/^Bearer /, "")).digest(), want);
  const read = (req, max) =>
    new Promise((resolve) => {
      const parts = [];
      let size = 0;
      req.on("data", (d) => {
        if (size < max) parts.push(d.subarray(0, max - size));
        size += d.length;
      });
      req.on("end", () => resolve(Buffer.concat(parts).toString("utf8")));
      req.on("error", () => resolve(""));
    });
  const server = createServer(async (req, res) => {
    const old = Date.now() - KEEP_MS;
    hits = hits.filter((h) => Date.parse(h.at) > old);
    for (const [id, v] of ids) if (v.made < old) ids.delete(id);
    const url = String(req.url ?? "/");
    const json = (status, v) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify(v));
    };
    if (url.startsWith("/_api/")) {
      if (!allowed(req)) return json(404, { error: "not found" });
      if (req.method === "POST" && url === "/_api/ids") {
        let v;
        try {
          v = JSON.parse(await read(req, 200_000));
        } catch {
          return json(400, { error: "not JSON" });
        }
        if (!/^[a-z0-9]{12,40}$/.test(String(v.id))) return json(400, { error: "id: 12 to 40 small letters and digits" });
        if (ids.size >= MAX_IDS) ids.delete(ids.keys().next().value);
        ids.set(v.id, { made: Date.now(), status: Math.min(599, Math.max(200, Number(v.status) || 200)), type: String(v.type || "text/plain").replace(/[\r\n]/g, ""), body: String(v.body ?? "ok").slice(0, 100_000), location: v.location ? String(v.location).replace(/[\r\n]/g, "") : "" });
        return json(200, { ok: true });
      }
      if (req.method === "GET" && url.startsWith("/_api/hits")) {
        const q = new URL(url, "http://x").searchParams;
        const since = q.get("since") ?? "";
        return json(200, { now: new Date().toISOString(), hits: hits.filter((h) => (q.get("id") ? h.id === q.get("id") || (q.get("loose") === "1" && !h.id) : true) && h.at > since).slice(-200) });
      }
      return json(404, { error: "not found" });
    }
    const host = String(req.headers.host ?? "").toLowerCase();
    const id = [host.split(".")[0], url.split(/[/?#]/)[1] ?? ""].find((x) => ids.has(x)) ?? "";
    const body = await read(req, MAX_BODY);
    hits.push({ n: ++n, at: new Date().toISOString(), id, method: req.method, host, url: url.slice(0, 2000), headers: req.headers, body, ip: String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? "").split(",").pop().trim() });
    if (hits.length > MAX_HITS) hits = hits.slice(-MAX_HITS);
    const a = ids.get(id);
    if (!a) {
      res.writeHead(200, { "content-type": "text/plain" });
      return res.end("ok");
    }
    res.writeHead(a.status, { "content-type": a.type, "cache-control": "no-store", ...(a.location ? { location: a.location } : {}) });
    res.end(a.body);
  });
  server.requestTimeout = 15_000;
  return server;
}

if (process.argv[1] && import.meta.filename === (await import("node:fs")).realpathSync(process.argv[1])) {
  const at = process.argv.indexOf("--port");
  const port = Number(at > 0 ? process.argv[at + 1] : 8088);
  const open = process.argv.includes("--public");
  callbackServer(process.env.CALLBACK_TOKEN).listen(port, open ? "0.0.0.0" : "127.0.0.1", () => console.log(`callback server on ${open ? "every address" : "127.0.0.1"}:${port}${open ? "" : " (put your HTTPS proxy in front; --public listens on all addresses)"}`));
}

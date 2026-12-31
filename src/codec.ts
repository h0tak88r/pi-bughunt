import crypto from "node:crypto";

/** Encoding, hashing and token work that a language model gets wrong by hand. Local only. */
export type CodecAction = "base64_encode" | "base64_decode" | "url_encode" | "url_decode" | "hex_encode" | "hex_decode" | "html_decode" | "hash" | "jwt_decode" | "jwt_forge" | "auto_decode";

const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");
const printable = (s: string) => s.length > 0 && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]*$/.test(s) && !s.includes("\ufffd");

function html(s: string): string {
  const named: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
  return s.replace(/&(?:#x([0-9a-f]+)|#(\d+)|(\w+));/gi, (all, h, d, n) => (h ? String.fromCodePoint(parseInt(h, 16)) : d ? String.fromCodePoint(Number(d)) : (named[n.toLowerCase()] ?? all)));
}

export function jwtParts(token: string): { header: any; payload: any; signature: string } {
  const [h, p, s] = token.trim().replace(/^Bearer\s+/i, "").split(".");
  if (!h || !p) throw new Error("not a JWT");
  return { header: JSON.parse(Buffer.from(h, "base64url").toString()), payload: JSON.parse(Buffer.from(p, "base64url").toString()), signature: s ?? "" };
}

function auto(input: string): string {
  const steps: string[] = [];
  let s = input.trim();
  for (let i = 0; i < 6; i++) {
    let next: string | undefined;
    let how = "";
    if (/^eyJ[\w-]+\.[\w-]+\./.test(s)) return [...steps, `jwt: ${JSON.stringify(jwtParts(s), null, 1)}`].join("\n");
    if (/%[0-9a-f]{2}/i.test(s)) {
      try {
        [next, how] = [decodeURIComponent(s), "url"];
      } catch {
        /* not url encoding */
      }
    }
    if (!next && /&(?:#\d+|#x[0-9a-f]+|\w+);/i.test(s)) [next, how] = [html(s), "html"];
    if (!next && /^(?:[0-9a-f]{2}){4,}$/i.test(s)) {
      const t = Buffer.from(s, "hex").toString("utf8");
      if (printable(t)) [next, how] = [t, "hex"];
    }
    if (!next && /^[\w+/-]{8,}={0,2}$/.test(s)) {
      const b = Buffer.from(s, "base64");
      const t = b.toString("utf8");
      if (printable(t)) [next, how] = [t, "base64"];
      else return [...steps, `base64, binary: ${b.length} bytes, starts with hex ${b.subarray(0, 32).toString("hex")}`].join("\n");
    }
    if (!next || next === s) break;
    steps.push(`${how}: ${next}`);
    s = next;
  }
  return steps.join("\n") || "nothing to decode";
}

export function codec(action: CodecAction, input: string, o: { algorithm?: string; key?: string; claims?: string; header?: string } = {}): string {
  switch (action) {
    case "base64_encode":
      return Buffer.from(input).toString("base64");
    case "base64_decode": {
      const b = Buffer.from(input, "base64");
      const t = b.toString("utf8");
      return printable(t) ? t : `binary, ${b.length} bytes, hex: ${b.subarray(0, 512).toString("hex")}`;
    }
    case "url_encode":
      return encodeURIComponent(input);
    case "url_decode":
      return decodeURIComponent(input.replace(/\+/g, " "));
    case "hex_encode":
      return Buffer.from(input).toString("hex");
    case "hex_decode":
      return Buffer.from(input, "hex").toString("utf8");
    case "html_decode":
      return html(input);
    case "hash": {
      const alg = (o.algorithm ?? "sha256").toLowerCase();
      if (!["md5", "sha1", "sha256", "sha384", "sha512"].includes(alg)) throw new Error("algorithm: md5, sha1, sha256, sha384 or sha512");
      return o.key === undefined ? crypto.createHash(alg).update(input).digest("hex") : crypto.createHmac(alg, o.key).update(input).digest("hex");
    }
    case "jwt_decode":
      return JSON.stringify(jwtParts(input), null, 2);
    case "jwt_forge": {
      // For tokens of our own accounts: change claims or header and sign again (none, or HMAC with a known key).
      const { header, payload } = jwtParts(input);
      const alg = o.algorithm ?? "none";
      const h = b64u(JSON.stringify({ ...header, ...(o.header ? JSON.parse(o.header) : {}), alg }));
      const p = b64u(JSON.stringify({ ...payload, ...(o.claims ? JSON.parse(o.claims) : {}) }));
      if (/^none$/i.test(alg)) return `${h}.${p}.`;
      const m = /^HS(256|384|512)$/.exec(alg);
      if (!m) throw new Error("algorithm: none, HS256, HS384 or HS512");
      if (o.key === undefined) throw new Error("HMAC needs a key");
      return `${h}.${p}.${crypto.createHmac(`sha${m[1]}`, o.key).update(`${h}.${p}`).digest("base64url")}`;
    }
    case "auto_decode":
      return auto(input);
  }
  throw new Error(`unknown action ${action}`);
}

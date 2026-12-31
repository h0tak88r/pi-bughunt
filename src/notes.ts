import fs from "node:fs";
import path from "node:path";
import { maskString } from "./mask.ts";

/** Paths named in a text, without values: /a/17/b?x=1 becomes /a/{id}/b. */
export function endpointsIn(text: string, max = 12): string[] {
  const out: string[] = [];
  const clean = String(text ?? "").replace(/https?:\/\/[^\s/"'`<>)]+/g, " ");
  for (const m of clean.matchAll(/(?<![\w<./])\/[A-Za-z][\w.~{}%:-]*(?:\/[\w.~{}%:-]+)*/g)) {
    const p = normalEndpoint(m[0]);
    if (p.length < 5 || /\.(?:css|js|png|svg|ico|md|json|txt|html?)$/.test(p) || /^\/(?:users|private|tmp|hunts|evidence|home|var|etc)\//.test(p)) continue;
    if (!out.includes(p)) out.push(p);
    if (out.length >= max) break;
  }
  return out;
}

export function normalEndpoint(p: string): string {
  return (
    p
      .split(/[?#]/)[0]
      .replace(/[.,;:]+$/, "")
      .replace(/\/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|\{[^}]*\})(?=\/|$)/gi, "/{id}")
      .replace(/\/+$/, "")
      .toLowerCase() || "/"
  );
}

/** Endpoints a check really called, read from its saved requests. */
export function endpointsOf(evidenceDir: string): string[] {
  const out = new Set<string>();
  try {
    for (const f of fs.readdirSync(evidenceDir)) {
      if (!/^http-\d+-.*\.json$/.test(f)) continue;
      try {
        const j = JSON.parse(fs.readFileSync(path.join(evidenceDir, f), "utf8")) as { request: { url: string } };
        out.add(normalEndpoint(new URL(j.request.url).pathname));
      } catch {
        /* skip a broken file */
      }
    }
  } catch {
    /* no folder yet */
  }
  return [...out].filter((e) => e !== "/");
}

function markdownFiles(dir: string, depth = 0, out: string[] = []): string[] {
  if (depth > 4 || out.length >= 300) return out;
  let list: fs.Dirent[];
  try {
    list = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of list) {
    const p = path.join(dir, e.name);
    if (e.isDirectory() && !e.name.startsWith(".")) markdownFiles(p, depth + 1, out);
    else if (e.isFile() && e.name.endsWith(".md") && fs.statSync(p).size < 400_000) out.push(p);
  }
  return out;
}

/**
 * What earlier tests in the target's folder say about these endpoints on this host. An earlier
 * "this is a placeholder" must reach the next worker and the validator.
 */
export function earlierNotes(briefPath: string, host: string, endpoints: string[], max = 14): string[] {
  if (!briefPath) return [];
  const root = path.join(path.dirname(briefPath), "evidence");
  const names = endpoints.map((e) => e.split("/").filter((s) => s && s !== "{id}").pop() ?? "").filter((s) => s.length >= 5);
  const label = host.split(".")[0].toLowerCase();
  const hits: Array<{ score: number; line: string }> = [];
  for (const f of markdownFiles(root)) {
    const rel = path.relative(root, f);
    for (const raw of fs.readFileSync(f, "utf8").split(/\r?\n/)) {
      const low = raw.toLowerCase();
      if (raw.trim().length < 15) continue;
      const hostHit = low.includes(host.toLowerCase()) || (label.length > 3 && new RegExp(`\\b${label.replace(/[^\w-]/g, "")}\\b`).test(low));
      const nameHit = names.some((n) => low.includes(n));
      const score = (nameHit ? 2 : 0) + (hostHit ? 1 : 0) + (/not a|not confirmed|placeholder|empty|duplicate|false|anomaly|blocked|killed/i.test(raw) ? 1 : 0);
      if (names.length ? nameHit : hostHit) hits.push({ score, line: `${rel}: ${maskString(raw.trim(), { level: "evidence" }).slice(0, 320)}` });
    }
  }
  return hits.sort((a, b) => b.score - a.score).slice(0, max).map((h) => h.line);
}

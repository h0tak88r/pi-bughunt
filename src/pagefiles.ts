import fs from "node:fs";
import path from "node:path";

/** Search in the pages and scripts this check has loaded (its bodies/ folder). No requests. */
const MAX_FILE = 8_000_000;

export function pageFiles(dir: string): Array<{ name: string; size: number }> {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).sort().map((name) => ({ name, size: fs.statSync(path.join(dir, name)).size }));
}

function each(dir: string, only: string | undefined, fn: (name: string, text: string) => void): void {
  for (const f of pageFiles(dir)) if ((!only || f.name === path.basename(only)) && f.size <= MAX_FILE) fn(f.name, fs.readFileSync(path.join(dir, f.name), "utf8"));
}

export function grepFiles(dir: string, pattern: string, only?: string, max = 40): string[] {
  let re: RegExp;
  try {
    re = new RegExp(pattern, "gi");
  } catch {
    re = new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
  }
  const out: string[] = [];
  let room = 20_000;
  each(dir, only, (name, text) => {
    for (const m of text.matchAll(re)) {
      if (out.length >= max) return;
      // Bundles are one long line, so show the text around the hit and not the line.
      // A pattern such as ".*" takes that whole line: megabytes that no model can hold.
      const line = `${name}@${m.index}: …${text.slice(Math.max(0, m.index! - 120), m.index! + Math.min(Math.max(m[0].length, 1), 600) + 160).replace(/\s+/g, " ")}…${m[0].length > 600 ? ` (the match has ${m[0].length} characters; use a narrower pattern)` : ""}`;
      if ((room -= line.length) < 0) return;
      out.push(line);
    }
  });
  return out;
}

export function endpointsInFiles(dir: string, only?: string, max = 200): string[] {
  const out = new Map<string, string>();
  each(dir, only, (name, text) => {
    for (const m of text.matchAll(/["'`]((?:https?:\/\/[\w.-]+(?::\d+)?)?\/[A-Za-z0-9_$][\w$.~{}:%/-]*(?:\?[\w=&%${}.-]*)?|[\w/-]+\.(?:aspx|ashx|asmx|php|jsp|do|action)(?:\/\w+)?(?:\?[\w=&%.-]*)?)["'`]/g)) {
      const v = m[1];
      if (v.length < 4 || /\.(?:png|jpe?g|gif|svg|css|woff2?|ico|map)(?:\?|$)/i.test(v) || /^\/\/|w3\.org/.test(v)) continue;
      if (!out.has(v)) out.set(v, name);
    }
    for (const m of text.matchAll(/PageMethods\.(\w+)\s*\(/g)) out.set(`PageMethods.${m[1]}`, name);
  });
  const rank = (v: string) => (/api|graphql|admin|user|account|token|export|download|upload|report|\.a[sm][hmp]x/i.test(v) ? 0 : 1);
  return [...out].sort((a, b) => rank(a[0]) - rank(b[0]) || a[0].localeCompare(b[0])).slice(0, max).map(([v, f]) => `${v}  (${f})`);
}

const LOOK_FOR: Array<[string, RegExp]> = [
  ["private key", /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ["AWS key id", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["Google API key", /\bAIza[\w-]{35}\b/g],
  ["Slack token", /\bxox[abprs]-[\w-]{10,}/g],
  ["Stripe secret", /\b[sr]k_live_\w{16,}/g],
  ["JWT", /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]*/g],
  ["named secret", /(?:api[_-]?key|client[_-]?secret|secret|passw(?:or)?d|access[_-]?token)["']?\s*[:=]\s*["'][^"'\s]{10,}["']/gi],
  ["HTML sink", /\.(?:innerHTML|outerHTML)\s*=(?!=)|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|\$\([^)]{1,60}\)\.(?:html|append|prepend)\s*\(\s*[^)'"]/g],
  ["code sink", /\beval\s*\(|new Function\s*\(|setTimeout\s*\(\s*["'`]/g],
  ["page-controlled source", /location\.(?:hash|search|href)|document\.(?:referrer|URL)|window\.name|URLSearchParams/g],
  ["message listener", /addEventListener\s*\(\s*["']message["']|\.onmessage\s*=/g],
  ["source map", /sourceMappingURL=(?!data:)\S+/g],
];

export function interestingIn(dir: string, only?: string): string[] {
  const out: string[] = [];
  for (const [what, re] of LOOK_FOR) {
    let n = 0;
    each(dir, only, (name, text) => {
      for (const m of text.matchAll(re)) if (++n <= 5) out.push(`${what} — ${name}@${m.index}: …${text.slice(Math.max(0, m.index! - 60), m.index! + 140).replace(/\s+/g, " ")}…`);
    });
    if (n > 5) out.push(`${what} — ${n - 5} more; use grep`);
  }
  return out;
}

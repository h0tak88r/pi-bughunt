import fs from "node:fs";
import type { ScopeConfig } from "./scope.ts";

const HOST = /(?:\*\.)?(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+/gi;
/** File names and the like that look like a host. */
export const NOT_A_HOST = /\.(?:md|json|txt|html?|js|ts|py|php|aspx?|ashx|pdf|png|jpe?g|zip|ya?ml|csv|log)$/i;
/** Services other people run. They stay out unless the scope names them. */
const THIRD_PARTY = ["*.okta.com", "*.auth0.com", "*.office365.com", "*.microsoftonline.com", "*.zendesk.com", "*.hubspot.com", "*.intercom.io", "*.salesforce.com", "*.force.com", "*.statuspage.io", "*.atlassian.net", "*.stripe.com", "*.google.com", "*.googleapis.com", "*.cloudflare.com"];

/**
 * Read the scope from a program brief in Markdown: hosts in list items or table rows below a heading
 * such as "In scope" or "Out of scope", and hosts in lines that say "off limits" or "out of scope".
 */
export function scopeFromBrief(file: string): ScopeConfig {
  const inside = new Set<string>();
  const outside = new Set<string>();
  let section: "in" | "out" | "" = "";
  let level = 0;
  for (const raw of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    const heading = /^(#{1,6})\s+(.+)$/.exec(line);
    if (heading) {
      const t = heading[2].toLowerCase();
      if (/out[- ]of[- ]scope|not in scope|off limits|exclu/.test(t)) section = "out";
      else if (/in[- ]scope|^scope\b|\btargets?\b/.test(t)) section = "in";
      else if (heading[1].length <= level) section = "";
      else continue;
      level = heading[1].length;
      continue;
    }
    const says = /off limits|out of scope/i.test(line);
    const item = /^(?:[-*+]\s+|\d+[.)]\s+|\|)/.test(line);
    if (!says && !(section && item)) continue;
    // In a list item only the first host is the asset; the rest is explanation.
    const text = line.replace(/https?:\/\//gi, "").replace(/[a-z0-9._%+-]+@[a-z0-9.-]+/gi, "");
    const found = [...text.matchAll(HOST)].map((m) => m[0].toLowerCase()).filter((h) => !NOT_A_HOST.test(h));
    if (says || section === "out") for (const h of found) outside.add(h);
    else if (found.length) inside.add(found[0]);
  }
  const in_scope = [...inside].filter((h) => !outside.has(h));
  return withThirdParty({ in_scope, out_of_scope: [...outside], max_requests: 10, min_interval_ms: 2000 });
}

/** Add the usual services of others, except those the scope names itself. */
export function withThirdParty(scope: ScopeConfig): ScopeConfig {
  return { ...scope, third_party: THIRD_PARTY.filter((t) => !scope.in_scope.some((h) => h === t || h.endsWith(t.slice(1)))) };
}

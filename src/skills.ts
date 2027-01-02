import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandHome, settings } from "./settings.ts";

/**
 * The operator's hunting skills, for workers. A skill is a SKILL.md plus reference files with the
 * detailed techniques; the prompt holds SKILL.md, and this lets a worker search and open the rest.
 */
const BUILT_IN = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "playbooks");
const ROOTS = [...(settings().skills_dirs ?? []).map(expandHome), ...[".claude/skills", ".agents/skills", ".config/opencode/skills", ".pi/agent/skills"].map((d) => path.join(os.homedir(), d)), BUILT_IN];
const ALLOWED = /^(hunt-[\w-]+|gotchas|security-arsenal|web2-vuln-classes|test-(?:xss|idor|jwt|oauth|cors|csrf|graphql|mass-assignment|business-logic|ssrf|xxe|web-cache|api|mobile)|performing-thick-client-application-penetration-test|interceptor-(?:ios|macos)|vphone-guest-control|report-writing|evidence-hygiene|osint-methodology|offensive-osint|bug-bounty-checklist|bb-methodology)$/;
const NOT_FOR_WORKERS = /^hunt-(dispatch|sandbox-escape)$/;

export function skillDir(name: string): string | undefined {
  if (!ALLOWED.test(name) || NOT_FOR_WORKERS.test(name)) return undefined;
  return ROOTS.map((r) => path.join(r, name)).find((d) => fs.existsSync(path.join(d, "SKILL.md")));
}

export function skillNames(): string[] {
  const out = new Set<string>();
  for (const r of ROOTS) if (fs.existsSync(r)) for (const d of fs.readdirSync(r)) if (skillDir(d)) out.add(d);
  return [...out].sort();
}

function walk(dir: string, base = dir, depth = 0): string[] {
  if (depth > 3) return [];
  return fs.readdirSync(dir).flatMap((f) => {
    const p = path.join(dir, f);
    const st = fs.statSync(p, { throwIfNoEntry: false });
    if (!st) return [];
    if (st.isDirectory()) return walk(p, base, depth + 1);
    return f.endsWith(".md") && st.size < 500_000 ? [path.relative(base, p)] : [];
  });
}

/** Reference files of a skill, without SKILL.md. */
export function skillFiles(name: string): string[] {
  const dir = skillDir(name);
  return dir ? walk(dir).filter((f) => f !== "SKILL.md").sort() : [];
}

interface Section {
  skill: string;
  file: string;
  title: string;
  text: string;
}

function sections(skill: string, file: string, text: string): Section[] {
  const out: Section[] = [];
  let title = "(top)";
  let lines: string[] = [];
  let fence = false;
  const push = () => {
    if (lines.join("").trim()) out.push({ skill, file, title, text: lines.join("\n") });
  };
  for (const l of text.split("\n")) {
    if (/^\s*```/.test(l)) fence = !fence;
    const h = fence ? null : /^#{1,4}\s+(.+)/.exec(l);
    if (h) {
      push();
      title = h[1].trim();
      lines = [];
    } else lines.push(l);
  }
  push();
  return out;
}

export function searchSkills(query: string, only?: string, max = 6, mine?: string[]): Section[] {
  const words = [...new Set(query.toLowerCase().split(/[^a-z0-9_.-]+/).filter((w) => w.length > 2))];
  if (!words.length) return [];
  const names = only ? [only] : (mine ?? skillNames());
  const all = names.flatMap((n) => {
    const dir = skillDir(n);
    return dir ? walk(dir).flatMap((f) => sections(n, f, fs.readFileSync(path.join(dir, f), "utf8"))) : [];
  });
  // A word that is everywhere says little.
  const weight = new Map(words.map((w) => [w, Math.log(1 + all.length / (1 + all.filter((s) => `${s.title} ${s.text}`.toLowerCase().includes(w)).length))]));
  return all
    .map((s) => {
      const t = s.title.toLowerCase();
      const b = s.text.toLowerCase();
      return { s, score: words.reduce((n, w) => n + weight.get(w)! * ((t.includes(w) ? 3 : 0) + Math.min(3, b.split(w).length - 1)), 0) };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, max)
    .map((x) => x.s);
}

export function readSkill(name: string, file = "SKILL.md", section?: string, offset = 0, size = 14_000): string {
  const dir = skillDir(name);
  if (!dir) throw new Error(`no skill "${name}"; there are: ${skillNames().join(", ")}`);
  if (![...skillFiles(name), "SKILL.md"].includes(file)) throw new Error(`no file "${file}" in ${name}; there are: SKILL.md, ${skillFiles(name).join(", ")}`);
  let text = fs.readFileSync(path.join(dir, file), "utf8");
  if (section) {
    const s = sections(name, file, text).find((x) => x.title.toLowerCase().includes(section.toLowerCase()));
    if (!s) throw new Error(`no section "${section}" in ${file}`);
    text = `# ${s.title}\n${s.text}`;
  }
  const part = text.slice(offset, offset + size);
  return offset + size < text.length ? `${part}\n[${text.length} characters in all; go on with offset ${offset + size}]` : part;
}

/** The main file of a skill, for the worker's prompt. */
export function skillMain(name: string): string | undefined {
  const dir = skillDir(name);
  return dir ? fs.readFileSync(path.join(dir, "SKILL.md"), "utf8") : undefined;
}

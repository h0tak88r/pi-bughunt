import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { sendRequest } from "./request.ts";
import { expandHome, settings } from "./settings.ts";

/**
 * Runs a worker's Python script in a sandbox: no network, no other programs, nothing of the home
 * folder. Its only way to the target is hunt.http(), which asks this process over a pipe, and this
 * process sends the request with sendRequest(), so the rules of the http tool hold for scripts too.
 */
export const SCRIPT_MINUTES = 5;
const MAX_OUTPUT = 60_000;
const MAX_MEMORY_KB = 1_000_000;
const HELPERS = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "python");
const BWRAP = ["/usr/bin/bwrap", "/usr/local/bin/bwrap"];

interface Python {
  bin: string;
  /** Folders Python itself needs. */
  roots: string[];
}

let found: Promise<Python> | undefined;

function python(): Promise<Python> {
  return (found ??= new Promise<Python>((resolve, reject) => {
    const cmd = expandHome(settings().python || "python3");
    execFile(cmd, ["-I", "-c", "import sys,json,os;print(json.dumps([os.path.realpath(sys.executable),sys.base_prefix,sys.base_exec_prefix,list(sys.version_info[:2])]))"], { timeout: 15_000 }, (e, out) => {
      if (e) return reject(new Error(`Python does not start (${cmd}): ${e.message.slice(0, 200)}`));
      const [bin, prefix, execPrefix, version] = JSON.parse(String(out)) as [string, string, string, number[]];
      if (version[0] < 3 || version[1] < 8) return reject(new Error(`Python 3.8 or newer is needed, ${cmd} is ${version.join(".")}`));
      resolve({ bin, roots: [...new Set([prefix, execPrefix].map((p) => fs.realpathSync(p)))] });
    });
  }).catch((e) => {
    found = undefined;
    throw e;
  }));
}

/** Why scripts cannot run on this machine, or undefined when they can. */
export async function scriptsMissing(): Promise<string | undefined> {
  if (process.platform === "darwin") {
    if (!fs.existsSync("/usr/bin/sandbox-exec")) return "macOS sandbox-exec is missing";
  } else if (process.platform === "linux") {
    if (!BWRAP.some((p) => fs.existsSync(p))) return "bubblewrap is missing (install the package bubblewrap)";
  } else return `there is no sandbox for ${process.platform}`;
  try {
    await python();
    return undefined;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

const q = (p: string) => JSON.stringify(p);

/** macOS: everything of the user is closed, then only Python, the helpers and the script's folder open. */
export function seatbelt(py: Python, dir: string): string {
  const home = fs.realpathSync(os.homedir());
  const read = [...py.roots, fs.realpathSync(HELPERS), dir].map((p) => `(subpath ${q(p)})`).join(" ");
  return `(version 1)
(allow default)
(deny network*)
(deny mach-lookup)
(deny mach-register)
(deny appleevent-send)
(deny lsopen)
(deny job-creation)
(deny process-fork)
(deny process-exec)
(allow process-exec (literal ${q(py.bin)}) ${py.roots.map((r) => `(subpath ${q(r)})`).join(" ")})
(deny signal)
(allow signal (target self))
(deny process-info* (target others))
(deny file-read* (subpath ${q(home)}) (subpath "/Users") (subpath "/private/tmp") (subpath "/private/var/folders") (subpath "/private/var/root") (subpath "/private/var/db") (subpath "/Volumes") (subpath "/Library/Keychains") (literal "/private/var/run/docker.sock") (literal "/private/var/run/mDNSResponder"))
(allow file-read-metadata)
(allow file-read* ${read})
(deny file-write*)
(allow file-write* (subpath ${q(dir)}) (literal "/dev/null") (literal "/dev/dtracehelper") (regex #"^/dev/fd/"))
`;
}

function command(py: Python, dir: string, script: string): { bin: string; args: string[] } {
  const run = [py.bin, "-I", "-B", "-u", path.join(fs.realpathSync(HELPERS), "runner.py"), script];
  if (process.platform === "darwin") return { bin: "/usr/bin/sandbox-exec", args: ["-p", seatbelt(py, dir), ...run] };
  const helpers = fs.realpathSync(HELPERS);
  const system = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/ld.so.cache"].filter((p) => fs.existsSync(p));
  const args = ["--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"];
  for (const p of system) args.push(...(fs.lstatSync(p).isSymbolicLink() ? ["--symlink", fs.readlinkSync(p), p] : ["--ro-bind", p, p]));
  for (const p of [...py.roots, helpers]) if (!system.some((s) => p === s || p.startsWith(`${s}/`))) args.push("--ro-bind", p, p);
  // The rest of the tree is bubblewrap's own, empty and in memory; read-only, so a script writes in its folder only.
  args.push("--bind", dir, dir, "--remount-ro", "/tmp", "--remount-ro", "/", "--chdir", dir, "--clearenv", "--setenv", "HOME", dir, "--setenv", "TMPDIR", dir, "--", ...run);
  return { bin: BWRAP.find((p) => fs.existsSync(p))!, args };
}

export interface ScriptResult {
  code: number | null;
  output: string;
  ended: string;
  requests: Array<{ line: string; evidence?: string }>;
}

export async function runScript(code: string, o: { cwd: string; signal?: AbortSignal; minutes?: number; send?: typeof sendRequest }): Promise<ScriptResult> {
  const missing = await scriptsMissing();
  if (missing) throw new Error(missing);
  const py = await python();
  fs.mkdirSync(path.join(o.cwd, "scripts"), { recursive: true });
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(o.cwd, "scripts", "run-")));
  const file = path.join(dir, "exploit.py");
  fs.writeFileSync(file, code, { mode: 0o600 });
  const send = o.send ?? sendRequest;
  const requests: ScriptResult["requests"] = [];
  const cmd = command(py, dir, file);
  const child = spawn(cmd.bin, cmd.args, { cwd: dir, env: { HOME: dir, TMPDIR: dir, LANG: "en_US.UTF-8", PYTHONIOENCODING: "utf-8" }, stdio: ["ignore", "pipe", "pipe", "pipe", "pipe"] });
  let output = "";
  let ended = "";
  const stop = (why: string) => {
    ended ||= why;
    child.kill("SIGKILL");
  };
  const add = (d: Buffer) => {
    output += d.toString();
    if (output.length > MAX_OUTPUT) {
      output = output.slice(0, MAX_OUTPUT);
      stop(`stopped: more than ${MAX_OUTPUT} characters of output`);
    }
  };
  child.stdout!.on("data", add);
  child.stderr!.on("data", add);
  const timer = setTimeout(() => stop(`stopped after ${o.minutes ?? SCRIPT_MINUTES} minutes`), (o.minutes ?? SCRIPT_MINUTES) * 60_000);
  // macOS does not enforce a memory limit, so look at it from outside.
  const memory = setInterval(() => {
    execFile("/bin/ps", ["-o", "rss=", "-p", String(child.pid)], (_e, out) => {
      if (Number(String(out ?? "").trim()) > MAX_MEMORY_KB) stop("stopped: more than 1 GB of memory");
    });
  }, 1000);
  const onAbort = () => stop("stopped: the check ended");
  o.signal?.addEventListener("abort", onAbort, { once: true });

  const answers = child.stdio[4] as Writable;
  answers.on("error", () => {});
  const calls = createInterface({ input: child.stdio[3] as Readable });
  let queue: Promise<void> = Promise.resolve();
  calls.on("line", (line) => {
    queue = queue.then(async () => {
      if (child.exitCode !== null || ended) return;
      let reply: Record<string, unknown>;
      try {
        if (line.length > 1_000_000) throw new Error("the request is too large");
        const p = JSON.parse(line) as Record<string, any>;
        const r = await send({ url: String(p.url), method: String(p.method ?? "GET"), headers: p.headers ?? {}, body: p.body ?? undefined, account: p.account ?? undefined, timeout_ms: Number(p.timeout_ms) || undefined, note: "sent by the script" }, o.cwd, o.signal);
        requests.push({ line: `${p.method ?? "GET"} ${p.url} -> ${r.blocked ? `refused: ${r.error}` : r.error ? `failed: ${r.error}` : r.status}`, evidence: r.evidence });
        const { "set-cookie": _hidden, ...headers } = r.headers;
        reply = { status: r.status, headers, body: r.body, evidence: r.evidence ? path.basename(r.evidence) : "", used: r.used ?? 0, cap: r.cap ?? 0, blocked: r.blocked ?? false, error: r.error ?? null };
      } catch (e) {
        reply = { status: 0, headers: {}, body: "", evidence: "", used: 0, cap: 0, blocked: true, error: e instanceof Error ? e.message : String(e) };
      }
      answers.write(`${JSON.stringify(reply)}\n`);
    });
  });

  const exit = await new Promise<number | null>((resolve) => {
    child.once("error", (e) => {
      ended ||= `did not start: ${e.message}`;
      resolve(null);
    });
    child.once("close", (c) => resolve(c));
  });
  clearTimeout(timer);
  clearInterval(memory);
  o.signal?.removeEventListener("abort", onAbort);
  await queue;
  fs.rmSync(dir, { recursive: true, force: true });
  return { code: exit, output: output.trim(), ended: ended || (exit === 0 ? "finished" : `ended with code ${exit}`), requests };
}

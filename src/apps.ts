import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { insertCells, setRunScope, upsertHost, type RunRow } from "./ledger.ts";
import { addAppRoutes, routesInApp } from "./routes.ts";
import { checkHost, stateDir, type ScopeConfig } from "./scope.ts";

/**
 * Apps in the scope. They are found in the program's scope, fetched with the tools on this machine (adb, apkeep,
 * ipatool), unpacked and given to their own specialists as a check's "host": android:com.example.app, ios:123456789,
 * desktop:Name. Only free apps are fetched, nothing is bought, and no program of the target is ever run here.
 */
export type Platform = "android" | "ios" | "desktop";

export interface ScopeApp {
  platform: Platform;
  id: string;
  note?: string;
}

const HOST = /^(android|ios|desktop):([\w .@+-]{1,120})$/;
export const appHost = (a: ScopeApp): string => `${a.platform}:${a.id}`;
export function appOf(host: string): ScopeApp | undefined {
  const m = HOST.exec(host);
  return m ? { platform: m[1] as Platform, id: m[2] } : undefined;
}

const PACKAGE = /^[A-Za-z]\w*(?:\.[A-Za-z]\w*)+$/;
const NO_BOUNTY_OUT = /^-?\s*OUT OF SCOPE/i;

/** An asset of a scope list, when it is an app: its type in the words of the platforms, and its name or store link. */
export function appFromAsset(name: string, type: string): ScopeApp | undefined {
  const t = type.toLowerCase().replace(/[\s-]+/g, "_");
  const play = /play\.google\.com\/store\/apps\/details\?(?:[^ ]*&)?id=([\w.]+)/i.exec(name)?.[1];
  if (play) return { platform: "android", id: play };
  const store = /apps\.apple\.com\/\S*?\/?id(\d{6,12})/i.exec(name)?.[1];
  if (store) return { platform: "ios", id: store };
  const n = name.trim();
  if (/google_play|android|other_apk/.test(t) && PACKAGE.test(n)) return { platform: "android", id: n };
  if (/apple_store|ios|iphone|testflight|other_ipa/.test(t) && (/^(?:id)?\d{6,12}$/.test(n) || PACKAGE.test(n))) return { platform: "ios", id: n.replace(/^id/, "") };
  if (/downloadable|windows|macos|desktop|executable|thick|linux/.test(t) && !/^https?:/i.test(n)) return { platform: "desktop", id: n.replace(/[^\w .@+-]/g, " ").replace(/\s+/g, " ").trim().slice(0, 100) };
  return undefined;
}

/** The apps of a run: those its scope names, and for older runs those in the list of assets of its policy file. */
export function appsInScope(scope: ScopeConfig, briefText = ""): ScopeApp[] {
  const out = new Map<string, ScopeApp>();
  for (const a of scope.apps ?? []) out.set(appHost(a), a);
  if (!out.size)
    for (const line of briefText.split("\n")) {
      const m = /^- (.+?) \(([A-Za-z_ -]{2,40})\)(?:,|:|$)/.exec(line.trim());
      if (!m || NO_BOUNTY_OUT.test(line.trim())) continue;
      const a = appFromAsset(m[1], m[2]);
      if (a) out.set(appHost(a), a);
    }
  return [...out.values()];
}

export const appsDir = (runId: number): string => path.join(stateDir(), "runs", `run-${runId}`, "apps");
export const appDir = (runId: number, a: ScopeApp): string => path.join(appsDir(runId), `${a.platform}-${a.id.replace(/[^\w.-]+/g, "_")}`);

export interface AppInfo {
  platform: Platform;
  id: string;
  file: string;
  from: string;
  version?: string;
  signer?: string;
  /** What the specialist must know: an encrypted program, a mirror as the source. */
  notes: string[];
  at: string;
}

export function appInfo(runId: number, a: ScopeApp): AppInfo | undefined {
  try {
    return JSON.parse(fs.readFileSync(path.join(appDir(runId, a), "info.json"), "utf8")) as AppInfo;
  } catch {
    return undefined;
  }
}

interface Out {
  ok: boolean;
  text: string;
}

/** A program without a shell, with a time limit. */
function run(cmd: string, args: string[], minutes = 2): Promise<Out> {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: minutes * 60_000, maxBuffer: 32 * 1024 * 1024, env: { ...process.env, NO_COLOR: "1" } }, (e, out, err) => resolve({ ok: !e, text: `${out}${err}`.trim() }));
  });
}

const toolCache = new Map<string, string | undefined>();
/** A tool on the PATH, or in the newest build-tools of the Android SDK. */
export function appTool(name: string): string | undefined {
  if (toolCache.has(name)) return toolCache.get(name);
  const sdk = path.join(process.env.ANDROID_HOME || path.join(process.env.HOME ?? "", "Library", "Android", "sdk"), "build-tools");
  const newest = fs.existsSync(sdk) ? fs.readdirSync(sdk).sort((a, b) => b.localeCompare(a, undefined, { numeric: true })).map((v) => path.join(sdk, v)) : [];
  const found = [...(process.env.PATH ?? "").split(":"), "/opt/homebrew/bin", "/usr/local/bin", ...newest].map((d) => path.join(d, name)).find((p) => fs.existsSync(p));
  toolCache.set(name, found);
  return found;
}

const files = (dir: string, re: RegExp): string[] => (fs.existsSync(dir) ? fs.readdirSync(dir, { recursive: true }).map(String).filter((f) => re.test(f)).map((f) => path.join(dir, f)) : []);
const biggest = (list: string[]): string | undefined => list.map((f) => ({ f, n: fs.statSync(f).size })).sort((a, b) => b.n - a.n)[0]?.f;

/** The app as a connected phone or emulator has it: from the store, not from a mirror. Read only. */
async function fromDevice(id: string, dir: string): Promise<string | undefined> {
  const adb = appTool("adb");
  if (!adb) return undefined;
  const devices = (await run(adb, ["devices"], 0.3)).text.split("\n").map((l) => /^(\S+)\s+device$/.exec(l.trim())?.[1]).filter((d): d is string => Boolean(d));
  for (const d of devices) {
    const r = await run(adb, ["-s", d, "shell", "pm", "path", id], 0.5);
    const parts = [...r.text.matchAll(/^package:(\/\S+\.apk)$/gm)].map((m) => m[1]);
    for (const p of parts) await run(adb, ["-s", d, "pull", p, path.join(dir, path.basename(p))], 5);
    if (parts.length && files(dir, /\.apk$/).length) return `the device ${d}`;
  }
  return undefined;
}

/** Where apkeep's Google Play sign-in is kept; only this user can read it. */
export const playFile = (): string => path.join(process.env.HOME ?? "", ".config", "apkeep", "apkeep.ini");

/** Trade the one-time token of Google's sign-in page for apkeep's own, and keep that one. Neither is printed. */
export async function playSignIn(email: string, token: string, exec: (cmd: string, args: string[]) => Promise<Out> = (c, a) => run(c, a, 1)): Promise<string | undefined> {
  const apkeep = appTool("apkeep");
  if (!apkeep) return "apkeep is not installed (brew install apkeep)";
  if (!/^[^\s@=\[\]]+@[^\s@=\[\]]+$/.test(email)) return "that is not an e-mail address";
  if (!/^oauth2_4\/[\w./+=-]{20,}$/.test(token)) return "that is not the cookie oauth_token: its value starts with oauth2_4/";
  const r = await exec(apkeep, ["-e", email, "--oauth-token", token]);
  const aas = /\baas_et\/[\w./+=-]{20,}/.exec(r.text)?.[0];
  if (!aas) return `Google did not accept it; the cookie works once and not for long, so sign in again and copy it anew (${r.text.replaceAll(token, "…").replace(/\s+/g, " ").slice(0, 160)})`;
  const file = playFile();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, `[google]\nemail = ${email}\naas_token = ${aas}\n`, { mode: 0o600 });
  fs.chmodSync(file, 0o600);
  return undefined;
}

async function fetchAndroid(a: ScopeApp, dir: string): Promise<{ from: string; why?: string }> {
  const device = await fromDevice(a.id, dir);
  if (device) return { from: device };
  const apkeep = appTool("apkeep");
  if (!apkeep) return { from: "", why: "the app is on no connected device and apkeep is not installed (brew install apkeep)" };
  const have = (): boolean => files(dir, /\.(?:apk|xapk|apks|apkm)$/i).length > 0;
  // apkeep keeps the operator's Google Play sign-in in a file of its own; without one this source is left out.
  const ini = playFile();
  const play = fs.existsSync(ini) && /\[google\]/.test(fs.readFileSync(ini, "utf8"));
  if (play) {
    await run(apkeep, ["-a", a.id, "-d", "google-play", "-o", "split_apk=true", "-i", ini, dir], 8);
    if (have()) return { from: "Google Play (apkeep)" };
  }
  await run(apkeep, ["-a", a.id, dir], 8);
  if (have()) return { from: "APKPure (a mirror, not Google Play)" };
  return { from: "", why: `it is on no connected device, ${play ? "Google Play did not give it to your account" : "apkeep is not signed in to Google Play (pi-bughunt apps login)"}, and the mirror APKPure does not have it` };
}

/** Apple's public record of the app: its bundle id and price. */
async function storeRecord(id: string): Promise<{ bundleId?: string; price?: number; version?: string; trackName?: string } | undefined> {
  const q = /^\d+$/.test(id) ? `id=${id}` : `bundleId=${encodeURIComponent(id)}`;
  for (const country of ["us", ""]) {
    try {
      const r = (await (await fetch(`https://itunes.apple.com/lookup?${q}${country ? `&country=${country}` : ""}`, { signal: AbortSignal.timeout(15_000) })).json()) as { results?: Array<Record<string, never>> };
      if (r.results?.[0]) return r.results[0];
    } catch {
      /* try the next one */
    }
  }
  return undefined;
}

async function fetchIos(a: ScopeApp, dir: string): Promise<{ from: string; why?: string; version?: string }> {
  const ipatool = appTool("ipatool");
  if (!ipatool) return { from: "", why: "ipatool is not installed (brew install ipatool)" };
  const rec = await storeRecord(a.id);
  if (!rec?.bundleId) return { from: "", why: "the App Store does not show this app" };
  // Nothing is ever bought: a price that is not zero, or not known, ends it here.
  if (rec.price !== 0) return { from: "", why: `the app costs money (${rec.price ?? "price unknown"}); buy it by hand and put the IPA next to the policy file` };
  const auth = await run(ipatool, ["auth", "info", "--non-interactive", "--format", "json"], 0.5);
  if (!/"success":\s*true/.test(auth.text)) return { from: "", why: "ipatool is not signed in: run `ipatool auth login -e YOUR_APPLE_ID` in a terminal" };
  const r = await run(ipatool, ["download", "-b", rec.bundleId, "-o", path.join(dir, `${rec.bundleId}.ipa`), "--purchase", "--non-interactive", "--format", "json"], 15);
  return files(dir, /\.ipa$/i).length ? { from: "the App Store (ipatool)", version: rec.version } : { from: "", why: /app not found|temporarily unavailable|not available/i.test(r.text) ? "the App Store of your Apple account's country does not have it; an account of another country is needed" : `ipatool: ${(/"error":"([^"]+)"/.exec(r.text)?.[1] ?? r.text).replace(/\s+/g, " ").slice(0, 200)}` };
}

/** Files the operator put next to the policy: the only source of a desktop program, and one for any app. */
function fromOperator(a: ScopeApp, near: string[]): string | undefined {
  const words = a.id.toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 3);
  const re = a.platform === "android" ? /\.(?:apk|xapk|apks|apkm)$/i : a.platform === "ios" ? /\.ipa$/i : /\.(?:dmg|pkg|zip|asar|exe|msi|appimage|deb|jar)$/i;
  return near.flatMap((d) => (fs.existsSync(d) ? fs.readdirSync(d).map((f) => path.join(d, f)) : [])).find((f) => re.test(f) && (words.some((w) => path.basename(f).toLowerCase().includes(w)) || path.basename(f).includes(a.id)));
}

const printable = (buf: Buffer): string => [...buf.toString("latin1").matchAll(/[\x20-\x7e]{6,2000}/g)].map((m) => m[0]).join("\n");

async function unpackAndroid(dir: string, out: string, info: AppInfo): Promise<string | undefined> {
  const bundle = files(dir, /\.(?:xapk|apks|apkm)$/i)[0];
  if (bundle) await run("unzip", ["-oq", bundle, "*.apk", "-d", path.join(dir, "parts")], 3);
  const all = files(dir, /\.apk$/i);
  const base = all.find((f) => /(?:^|\/)base\.apk$/.test(f)) ?? all.find((f) => path.basename(f) === `${info.id}.apk`) ?? biggest(all.filter((f) => !/config\.|split_/.test(f))) ?? biggest(all);
  if (!base) return "there is no APK in the download";
  const aapt = appTool("aapt2");
  if (aapt) {
    const b = (await run(aapt, ["dump", "badging", base], 1)).text;
    const name = /package: name='([^']+)'/.exec(b)?.[1];
    if (name && name !== info.id) return `the download is another app (${name})`;
    info.version = /versionName='([^']+)'/.exec(b)?.[1];
  }
  const signer = appTool("apksigner");
  if (signer) {
    const s = await run(signer, ["verify", "--print-certs", base], 2);
    if (!s.ok && /DOES NOT VERIFY/i.test(s.text)) return "its signature is broken, so somebody changed it; it is not used";
    info.signer = `${/certificate DN: (.+)/.exec(s.text)?.[1] ?? "?"}; SHA-256 ${/SHA-256 digest: (\w+)/.exec(s.text)?.[1] ?? "?"}`.slice(0, 300);
  }
  const jadx = appTool("jadx");
  if (!jadx) return "jadx is not installed (brew install jadx)";
  // It ends with an error when a few classes cannot be read; what it wrote counts.
  await run(jadx, ["-d", out, "-j", "4", "--no-debug-info", "--log-level", "error", base], 12);
  for (const lib of ["assets/index.android.bundle"]) {
    const p = path.join(out, "resources", lib);
    if (fs.existsSync(p) && !/^[\x09-\x7e]/.test(fs.readFileSync(p).subarray(0, 1).toString("latin1"))) {
      fs.writeFileSync(`${p}.strings.txt`, printable(fs.readFileSync(p)));
      info.notes.push("React Native with Hermes: its script is byte code; its strings are in assets/index.android.bundle.strings.txt");
    }
  }
  for (const so of files(path.join(out, "resources", "lib"), /libapp\.so$/).slice(0, 1)) {
    fs.writeFileSync(path.join(out, "libapp.strings.txt"), printable(fs.readFileSync(so)));
    info.notes.push("Flutter: the program is in libapp.so; its strings are in libapp.strings.txt");
  }
  return fs.existsSync(path.join(out, "resources", "AndroidManifest.xml")) ? undefined : "jadx could not read it";
}

async function unpackIos(dir: string, out: string, info: AppInfo): Promise<string | undefined> {
  const ipa = files(dir, /\.ipa$/i)[0];
  if (!ipa) return "there is no IPA in the download";
  await run("unzip", ["-oq", ipa, "-d", out], 5);
  const payload = path.join(out, "Payload");
  const app = fs.existsSync(payload) ? fs.readdirSync(payload).find((f) => f.endsWith(".app")) : undefined;
  if (!app) return "the IPA has no app inside";
  const root = path.join(payload, app);
  // Property lists and translations are binary in a store build.
  for (const p of files(root, /\.(?:plist|strings)$/).slice(0, 400)) await run("plutil", ["-convert", "xml1", p], 0.2);
  const plist = fs.existsSync(path.join(root, "Info.plist")) ? fs.readFileSync(path.join(root, "Info.plist"), "utf8") : "";
  const value = (k: string) => new RegExp(`<key>${k}</key>\\s*<string>([^<]*)</string>`).exec(plist)?.[1];
  info.version = value("CFBundleShortVersionString") ?? info.version;
  const main = path.join(root, value("CFBundleExecutable") ?? app.replace(/\.app$/, ""));
  if (fs.existsSync(main)) {
    fs.writeFileSync(path.join(out, "program.strings.txt"), printable(fs.readFileSync(main)));
    if (/cryptid\s+1/.test((await run("otool", ["-l", main], 1)).text)) info.notes.push("The program code is encrypted by the App Store: program.strings.txt misses the strings of the code. Info.plist, scripts, settings files and frameworks can be read");
    const ent = (await run("codesign", ["-d", "--entitlements", "-", "--xml", main], 1)).text;
    if (/<plist|<dict/.test(ent)) fs.writeFileSync(path.join(out, "entitlements.txt"), ent);
  }
  const bundle = path.join(root, "main.jsbundle");
  if (fs.existsSync(bundle) && !/^[\x09-\x7e]/.test(fs.readFileSync(bundle).subarray(0, 1).toString("latin1"))) {
    fs.writeFileSync(`${bundle}.strings.txt`, printable(fs.readFileSync(bundle)));
    info.notes.push("React Native with Hermes: its script is byte code; its strings are in main.jsbundle.strings.txt");
  }
  return undefined;
}

/** An Electron archive: a JSON header with offsets, then the files. */
export function unpackAsar(file: string, out: string): number {
  const buf = fs.readFileSync(file);
  const head = buf.readUInt32LE(4) + 8;
  const json = JSON.parse(buf.subarray(16, 16 + buf.readUInt32LE(12)).toString("utf8")) as { files: Record<string, unknown> };
  let n = 0;
  const walk = (node: Record<string, any>, at: string): void => {
    for (const [name, v] of Object.entries(node)) {
      // A name from the archive must stay inside the folder.
      if (!name || name === "." || name === ".." || /[/\\\0]/.test(name) || n > 40_000) continue;
      const p = path.join(at, name);
      if (v.files) walk(v.files, p);
      else if (v.offset !== undefined && !v.unpacked && Number(v.size) < 60_000_000) {
        fs.mkdirSync(at, { recursive: true });
        const from = head + Number(v.offset);
        fs.writeFileSync(p, buf.subarray(from, from + Number(v.size)));
        n++;
      }
    }
  };
  walk(json.files as Record<string, any>, out);
  return n;
}

async function unpackDesktop(dir: string, out: string, info: AppInfo): Promise<string | undefined> {
  const file = biggest(files(dir, /\.(?:dmg|pkg|zip|asar|exe|msi|appimage|deb|jar)$/i));
  if (!file) return "there is no program file";
  fs.mkdirSync(out, { recursive: true });
  if (/\.dmg$/i.test(file)) {
    const mount = fs.mkdtempSync(path.join(dir, "mount-"));
    // Read only and without opening a window; nothing in it is started.
    const m = await run("hdiutil", ["attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", mount, file], 3);
    if (!m.ok) return "the disk image cannot be opened";
    await run("cp", ["-R", `${mount}/`, out], 5);
    await run("hdiutil", ["detach", mount], 1);
  } else if (/\.pkg$/i.test(file)) await run("pkgutil", ["--expand-full", file, path.join(out, "pkg")], 5);
  else if (/\.(?:zip|jar)$/i.test(file)) await run("unzip", ["-oq", file, "-d", out], 5);
  else if (/\.asar$/i.test(file)) fs.copyFileSync(file, path.join(out, "app.asar"));
  else {
    fs.writeFileSync(path.join(out, "program.strings.txt"), printable(fs.readFileSync(file)));
    info.notes.push("Only the strings of the program were read; this kind of installer is not unpacked");
  }
  for (const a of files(out, /\.asar$/i).slice(0, 4)) info.notes.push(`Electron: ${unpackAsar(a, `${a}.files`)} files of ${path.basename(a)} are in ${path.basename(a)}.files`);
  for (const p of files(out, /Info\.plist$/).slice(0, 60)) await run("plutil", ["-convert", "xml1", p], 0.2);
  return undefined;
}

/** What each specialist starts with. The dreamer and the planner add more from what they find. */
const FIRST: Record<Platform, Array<[string, string, string]>> = {
  android: [
    ["exported parts, deep links and web views", "mobile-app", "Read the manifest with app {action: overview}. For every exported activity, service, receiver and provider and every deep link: what input does it take, and where does it end (web view, file, intent, token)? Look at the web views: addJavascriptInterface, message bridges, which hosts may load."],
    ["keys and secrets in the app", "cloud-misconfig", "Use app {action: secrets}, then read where each hit is used. Tell public client keys from real secrets. Only an in-scope host may be asked whether a key works."],
    ["API routes and how the app signs in", "auth-bypass", "Find the API addresses, headers, tokens and signing of the app's requests. Which in-scope host do they go to, and what does the server take on trust from the app?"],
  ],
  ios: [
    ["URL schemes, universal links and web views", "mobile-app", "Read Info.plist with app {action: overview}: URL schemes, associated domains, transport security. Then find in the scripts and files what an opened link can reach, and which pages the web views load."],
    ["keys and secrets in the app", "cloud-misconfig", "Use app {action: secrets}, then read where each hit is used. Tell public client keys from real secrets. Only an in-scope host may be asked whether a key works."],
    ["API routes and how the app signs in", "auth-bypass", "Find the API addresses, headers and tokens in the scripts and settings files. Compare with the Android app when there is one: an older route or a flag that only one of them uses is a good start."],
  ],
  desktop: [
    ["URL handlers, bridges and updater", "desktop-app", "Find what a web page or a file can make this program do: custom protocols, Electron preload and IPC, openExternal, the updater's address and signature check."],
    ["keys and secrets in the program", "cloud-misconfig", "Use app {action: secrets}, then read where each hit is used. Only an in-scope host may be asked whether a key works."],
  ],
};

/** Hosts an app calls that lie below a domain of the scope: the program's own, never one it rules out or a vendor's. */
export function siblingHosts(named: string[], scope: ScopeConfig): string[] {
  const base = (h: string): string => h.replace(/^\*\./, "").split(".").slice(/\.(?:co|com|org|net|gov|ac)\.[a-z]{2}$/.test(h) ? -3 : -2).join(".");
  const ours = new Set(scope.in_scope.map(base));
  const out = (h: string): boolean => [...(scope.out_of_scope ?? []), ...(scope.third_party ?? [])].some((r) => (r.startsWith("*.") ? h === r.slice(2) || h.endsWith(r.slice(1)) : h === r));
  return [...new Set(named.map((h) => h.toLowerCase()))].filter((h) => ours.has(base(h)) && !out(h) && !checkHost(h, scope).allowed).slice(0, 20);
}

export interface AppResult {
  app: ScopeApp;
  ready: boolean;
  /** Ready, or why not. */
  text: string;
}

/** Fetch and unpack the apps of a run that are not here yet, and queue their first checks. */
export async function prepareApps(db: DatabaseSync, r: RunRow, scope: ScopeConfig, briefText: string, log: (l: string) => void = () => {}, again = false): Promise<AppResult[]> {
  const near = r.brief_path ? [path.dirname(r.brief_path), path.join(path.dirname(r.brief_path), "apps"), ...(scope.accounts_file ? [path.dirname(scope.accounts_file)] : [])] : [];
  const one = async (a: ScopeApp): Promise<AppResult> => {
    const dir = appDir(r.id, a);
    const failed = path.join(dir, "failed.txt");
    let info = appInfo(r.id, a);
    if (!info) {
      // One try per day is enough for a store that said no.
      if (!again && fs.existsSync(failed) && Date.now() - fs.statSync(failed).mtimeMs < 24 * 3600_000) return { app: a, ready: false, text: fs.readFileSync(failed, "utf8").trim() };
      fs.rmSync(dir, { recursive: true, force: true });
      const down = path.join(dir, "download");
      const out = path.join(dir, "files");
      fs.mkdirSync(down, { recursive: true, mode: 0o700 });
      const no = (why: string): AppResult => {
        for (const d of [down, out]) fs.rmSync(d, { recursive: true, force: true });
        fs.writeFileSync(failed, `${why}\n`);
        return { app: a, ready: false, text: why };
      };
      const own = fromOperator(a, near);
      let got: { from: string; why?: string; version?: string };
      if (own) {
        fs.copyFileSync(own, path.join(down, path.basename(own)));
        got = { from: `you (${path.basename(own)})` };
      } else if (a.platform === "android") got = await fetchAndroid(a, down);
      else if (a.platform === "ios") got = await fetchIos(a, down);
      else got = { from: "", why: `there is no store to fetch it from; put its installer into ${near[0] ?? "the folder of the policy file"}` };
      if (got.why) return no(got.why);
      info = { platform: a.platform, id: a.id, file: biggest(files(down, /\.\w+$/)) ?? "", from: got.from, version: got.version, notes: /mirror/.test(got.from) ? ["It comes from a mirror. The signature is whole, but compare the signer with the store's app before a report"] : [], at: new Date().toISOString() };
      const bad = a.platform === "android" ? await unpackAndroid(down, out, info) : a.platform === "ios" ? await unpackIos(down, out, info) : await unpackDesktop(down, out, info);
      if (bad) return no(bad);
      fs.writeFileSync(path.join(dir, "info.json"), `${JSON.stringify(info, null, 2)}\n`, { mode: 0o600 });
    }
    let routes = 0;
    try {
      if (info.file && a.platform !== "desktop") {
        const more = scope.may?.siblings === true ? siblingHosts(routesInApp(info.file).hosts, scope) : [];
        if (more.length) {
          scope.in_scope = [...scope.in_scope, ...more];
          const kept = JSON.parse(r.scope_json || "{}") as ScopeConfig;
          kept.in_scope = [...new Set([...(kept.in_scope ?? []), ...more])];
          r.scope_json = JSON.stringify(kept);
          setRunScope(db, r.id, r.scope_json);
          for (const h of more) upsertHost(db, r.id, { host: h, notes: `named in ${appHost(a)}`, status: "live" });
          log(`app ${appHost(a)}: its hosts below the program's own domains are in scope now (you allowed that): ${more.join(", ")}`);
        }
        routes = addAppRoutes(db, r, scope, info.file).length;
      }
    } catch {
      /* the routes are an extra */
    }
    const ids = insertCells(db, r.id, FIRST[a.platform].map(([feature, cls, hint]) => ({ host: appHost(a), feature, cls, hint: `[app] ${hint}` })));
    return { app: a, ready: true, text: `version ${info.version ?? "?"} from ${info.from}${routes ? `, ${routes} routes` : ""}${ids.length ? `, ${ids.length} checks queued` : ""}` };
  };
  const out: AppResult[] = [];
  // One after the other: unpacking takes most of this machine.
  for (const a of appsInScope(scope, briefText)) {
    log(`app ${appHost(a)}: fetching and unpacking`);
    const res = await one(a).catch((e: Error): AppResult => ({ app: a, ready: false, text: e.message.slice(0, 300) }));
    log(`app ${appHost(a)}: ${res.ready ? "ready, " : "NOT ready: "}${res.text}`);
    out.push(res);
  }
  return out;
}

/** The apps of a run that are unpacked here. */
export function readyApps(runId: number): AppInfo[] {
  const dir = appsDir(runId);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).flatMap((d) => {
    try {
      return [JSON.parse(fs.readFileSync(path.join(dir, d, "info.json"), "utf8")) as AppInfo];
    } catch {
      return [];
    }
  });
}

/** May a check of this run start on this target? A host by the scope; an app when it was in scope and lies unpacked here. */
export function targetAllowed(runId: number, host: string, scope: ScopeConfig): { allowed: boolean; reason?: string } {
  const app = appOf(host);
  if (!app) return checkHost(host, scope);
  return readyApps(runId).some((i) => i.platform === app.platform && i.id === app.id) ? { allowed: true } : { allowed: false, reason: "this app is not in scope or not unpacked" };
}

// ---- what the specialists read

const TEXT_FILE = /\.(?:java|kt|xml|json|js|jsbundle|ts|html?|css|txt|plist|properties|strings|ya?ml|conf|cfg|ini|env|pem|graphql|smali|swift|m|h|md|map)$|(?:^|\/)index\.android\.bundle$/i;
const LIBRARY = /(?:^|\/)sources\/(?:androidx?|kotlinx?|com\/(?:google|facebook|android|squareup|bumptech|airbnb|amazonaws|stripe|braintree\w*|adjust|appsflyer|onesignal|segment|microsoft)|okhttp3|okio|retrofit2|io\/(?:reactivex|sentry|branch|grpc|ktor)|org\/(?:apache|json|jetbrains|bouncycastle|reactnative|intellij))\//;

/** A file of the app, never outside its folder, also not through a link. */
export function appFile(runId: number, a: ScopeApp, rel: string): string {
  const root = fs.realpathSync(path.join(appDir(runId, a), "files"));
  const p = path.resolve(root, rel);
  if (!fs.existsSync(p)) throw new Error(`no such file: ${rel}`);
  const real = fs.realpathSync(p);
  if (real !== root && !real.startsWith(`${root}${path.sep}`)) throw new Error("that file is not in the app");
  return real;
}

function* walkApp(root: string, dir = root): Generator<string> {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* walkApp(root, p);
    else if (e.isFile()) yield path.relative(root, p);
  }
}

export function grepApp(runId: number, a: ScopeApp, pattern: string, under = "", max = 60): string[] {
  let re: RegExp;
  try {
    re = new RegExp(pattern, "gi");
  } catch {
    re = new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "gi");
  }
  const root = fs.realpathSync(path.join(appDir(runId, a), "files"));
  const from = under ? appFile(runId, a, under) : root;
  const own: string[] = [];
  const lib: string[] = [];
  const until = Date.now() + 25_000;
  const list = fs.statSync(from).isDirectory() ? walkApp(root, from) : [path.relative(root, from)];
  for (const f of list) {
    if (Date.now() > until || own.length >= max) break;
    const into = LIBRARY.test(f) ? lib : own;
    if (!TEXT_FILE.test(f) || into.length >= max) continue;
    const p = path.join(root, f);
    if (fs.statSync(p).size > 40_000_000) continue;
    const text = fs.readFileSync(p, "utf8");
    let n = 0;
    for (const m of text.matchAll(re)) {
      if (!m[0] || ++n > 6 || into.length >= max) break;
      const line = text.slice(0, m.index).split("\n").length;
      into.push(`${f}:${line}: …${text.slice(Math.max(0, m.index! - 90), m.index! + Math.min(m[0].length, 400) + 130).replace(/\s+/g, " ")}…`);
    }
  }
  return [...own, ...lib].slice(0, max);
}

const SECRETS = String.raw`-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bAIza[\w-]{35}\b|\bxox[abprs]-[\w-]{10,}|\b[srp]k_(?:live|test)_\w{16,}|\bshp(?:at|ca|pa|ss)_[0-9a-f]{32}|\bgh[pousr]_\w{30,}|\beyJ[\w-]{10,}\.eyJ[\w-]{10,}|[\w-]+\.firebaseio\.com|[\w.-]+\.(?:appspot|firebasestorage)\.(?:com|app)|(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|passw(?:or)?d)["']?\s*(?:[:=]|</key>\s*<string>|">)\s*["']?[\w./+=-]{12,}`;

/** The first look at an app: what it is, and the doors other programs can knock on. */
export function appOverview(runId: number, a: ScopeApp): string {
  const info = appInfo(runId, a);
  const root = path.join(appDir(runId, a), "files");
  const read = (p: string): string => (fs.existsSync(path.join(root, p)) ? fs.readFileSync(path.join(root, p), "utf8") : "");
  const lines = [`${appHost(a)}, version ${info?.version ?? "?"}, from ${info?.from ?? "?"}`, ...(info?.signer ? [`Signer: ${info.signer}`] : []), ...(info?.notes ?? [])];
  if (a.platform === "android") {
    const m = read("resources/AndroidManifest.xml");
    lines.push("", "## Manifest: application", /<application[^>]*>/s.exec(m)?.[0].replace(/\s+/g, " ").slice(0, 900) ?? "?", "", "## Exported, or with an intent filter");
    for (const c of m.matchAll(/<(activity|activity-alias|service|receiver|provider)\b([^>]*?)(?:\/>|>([\s\S]*?)<\/\1>)/g)) {
      const [, kind, attrs, body = ""] = c;
      if (!/android:exported="true"/.test(attrs) && !/<intent-filter/.test(body)) continue;
      const data = [...body.matchAll(/<data\b([^>]*)\/>/g)].map((d) => [...d[1].matchAll(/android:(scheme|host|path\w*|port|mimeType)="([^"]*)"/g)].map((x) => `${x[1]}=${x[2] || "(EMPTY)"}`).join(" "));
      lines.push(`- ${kind} ${/android:name="([^"]+)"/.exec(attrs)?.[1]} exported=${/android:exported="(\w+)"/.exec(attrs)?.[1] ?? "?"}${/android:permission="([^"]+)"/.exec(attrs) ? ` permission=${/android:permission="([^"]+)"/.exec(attrs)![1]}` : ""}${/BROWSABLE/.test(body) ? " BROWSABLE" : ""}${data.length ? ` | ${data.slice(0, 25).join("; ")}` : ""}`);
    }
    const nsc = files(path.join(root, "resources", "res"), /network_security_config\.xml$/)[0];
    if (nsc) lines.push("", "## Network security", fs.readFileSync(nsc, "utf8").replace(/\s+/g, " ").slice(0, 900));
  }
  if (a.platform === "ios") {
    const plist = files(path.join(root, "Payload"), /^[^/]+\.app\/Info\.plist$/)[0];
    if (plist) lines.push("", `## ${path.relative(root, plist)}`, fs.readFileSync(plist, "utf8").replace(/^[\s\S]*?<dict>/, "<dict>").replace(/\n\s*/g, " ").slice(0, 9000));
    const ent = read("entitlements.txt");
    if (ent) lines.push("", "## Entitlements", ent.replace(/\n\s*/g, " ").slice(0, 2500));
  }
  const top = fs.existsSync(root) ? fs.readdirSync(root) : [];
  lines.push("", `## Folders: ${top.join(", ")}`);
  return lines.join("\n").slice(0, 16_000);
}

export const appSecrets = (runId: number, a: ScopeApp): string[] => grepApp(runId, a, SECRETS, "", 70);

export function listApp(runId: number, a: ScopeApp, rel = ""): string[] {
  const p = appFile(runId, a, rel || ".");
  return fs.readdirSync(p, { withFileTypes: true }).map((e) => (e.isDirectory() ? `${e.name}/` : `${e.name}  ${fs.statSync(path.join(p, e.name)).size}`)).slice(0, 400);
}

export function readApp(runId: number, a: ScopeApp, rel: string, offset = 0, size = 14_000): string {
  const text = fs.readFileSync(appFile(runId, a, rel), "utf8");
  return `${text.slice(offset, offset + size)}${text.length > offset + size ? `\n[${text.length} characters in all; go on with offset ${offset + size}]` : ""}`;
}

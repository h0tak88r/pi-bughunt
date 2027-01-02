import { execFile, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { appDir, appInfo, appTool, type ScopeApp } from "./apps.ts";
import { stateDir, type ScopeConfig } from "./scope.ts";
import { researchHeader, settings } from "./settings.ts";

/**
 * Test devices for the app agents. An Android app runs on a throwaway copy of one of the operator's emulators
 * (-read-only: the copy forgets everything, the original never changes), with its traffic going through mitmproxy, so that
 * it is checked and saved like any other request. An emulator that runs already belongs to somebody else's work and is
 * never touched. A phone on the cable is used only for an app that is installed on it. For iPhone apps there is vphone.
 * One agent uses a device at a time, and only the app in scope is opened.
 */
export interface Out {
  ok: boolean;
  text: string;
}

function run(cmd: string, args: string[], seconds = 60): Promise<Out> {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: seconds * 1000, maxBuffer: 64 * 1024 * 1024 }, (e, out, err) => resolve({ ok: !e, text: `${out}${err}`.trim() }));
  });
}
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

const sdkTool = (rel: string): string | undefined => [process.env.ANDROID_HOME, path.join(process.env.HOME ?? "", "Library", "Android", "sdk"), path.join(process.env.HOME ?? "", "Android", "Sdk")].filter((d): d is string => Boolean(d)).map((d) => path.join(d, rel)).find((p) => fs.existsSync(p));
const emulatorBin = (): string | undefined => sdkTool("emulator/emulator") ?? appTool("emulator");
const vphoneBin = (): string | undefined => appTool("vphone-launchpad-cli") ?? [path.join(process.env.HOME ?? "", ".local", "bin", "vphone-launchpad-cli")].find((p) => fs.existsSync(p));

export interface Avd {
  name: string;
  /** Its image lets us be root, which the proxy's certificate needs. */
  root: boolean;
  api: number;
}

export function listAvds(home = process.env.HOME ?? ""): Avd[] {
  const dir = path.join(home, ".android", "avd");
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) => f.endsWith(".avd")).flatMap((f) => {
    try {
      const image = /^image\.sysdir\.1\s*=\s*(.+)$/m.exec(fs.readFileSync(path.join(dir, f, "config.ini"), "utf8"))?.[1] ?? "";
      return [{ name: f.slice(0, -4), root: !/playstore/.test(image), api: Number(/android-(\d+)/.exec(image)?.[1] ?? 0) }];
    } catch {
      return [];
    }
  });
}

/** Emulators that run now belong to other work. Lock files stay behind after a crash, so the processes are asked. */
function runningAvds(): string[] {
  try {
    return [...execFileSync("ps", ["-axo", "command"], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 }).matchAll(/(?:qemu-system|\/emulator)\S*\s.*?(?:-avd\s+|@)([\w.-]+)/g)].map((m) => m[1]);
  } catch {
    return [];
  }
}

/** The emulator to copy: the operator's choice (devices.avd), else the newest one that can be root. */
export function pickAvd(list = listAvds().filter((a) => !runningAvds().includes(a.name))): Avd | undefined {
  const own = settings().devices?.avd;
  return list.find((a) => a.name === own) ?? list.filter((a) => a.root && a.api >= 29).sort((a, b) => b.api - a.api || a.name.localeCompare(b.name))[0];
}

async function adbDevices(): Promise<Array<{ serial: string; model: string }>> {
  const adb = appTool("adb");
  if (!adb) return [];
  return (await run(adb, ["devices", "-l"], 15)).text.split("\n").map((l) => /^(\S+)\s+device\b.*?model:(\S+)/.exec(l)).filter((m): m is RegExpExecArray => Boolean(m)).map((m) => ({ serial: m[1], model: m[2] }));
}

export async function listDevices(): Promise<string[]> {
  const out: string[] = [];
  for (const d of await adbDevices()) out.push(`${d.serial}  ${d.model}  ${d.serial.startsWith("emulator-") ? (sessions.has(d.serial) || [...sessions.values()].some((s) => s.serial === d.serial) ? "ours" : "runs for other work, not touched") : "phone on the cable"}`);
  const avd = pickAvd();
  out.push(avd ? `Android emulator: a throwaway copy of ${avd.name} (API ${avd.api}${avd.root ? ", root" : ", no root, so its traffic is not seen"}) starts when needed` : "no Android emulator to copy");
  const phones = appTool("idevice_id") ? (await run(appTool("idevice_id")!, ["-l"], 10)).text.split("\n").filter((l) => /^[\w-]{20,}$/.test(l)) : [];
  for (const p of phones) out.push(`${p}  iPhone on the cable`);
  const v = vphoneBin();
  out.push(v ? `virtual iPhones (vphone): ${settings().devices?.vphone || "name one with the setting devices.vphone"}` : "no virtual iPhone (vphone is not installed)");
  return out;
}

interface Session {
  check: string;
  app: ScopeApp;
  serial: string;
  kind: "copy" | "phone" | "vphone";
  stop: Array<() => void>;
  note: string;
}
const g = globalThis as typeof globalThis & { __PI_BUGHUNT_DEVICES__?: Map<string, Session> };
const sessions: Map<string, Session> = (g.__PI_BUGHUNT_DEVICES__ ??= new Map());

/** One heavy device at a time on this machine, over all hunts. */
function lock(name: string): () => void {
  const file = path.join(stateDir(), "devices", `${name.replace(/[^\w.-]/g, "_")}.lock`);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  try {
    const pid = Number(fs.readFileSync(file, "utf8"));
    if (pid && pid !== process.pid) {
      try {
        process.kill(pid, 0);
      } catch {
        fs.rmSync(file, { force: true });
      }
    } else if (![...sessions.values()].some((s) => s.kind === "copy")) fs.rmSync(file, { force: true });
  } catch {
    /* free */
  }
  try {
    fs.writeFileSync(file, String(process.pid), { flag: "wx" });
  } catch {
    throw new Error("another check uses the test device now; go on with reading the app and try again in some minutes");
  }
  return () => fs.rmSync(file, { force: true });
}

const freePort = (): Promise<number> =>
  new Promise((ok, no) => {
    const s = net.createServer().once("error", no).listen(0, "127.0.0.1", () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => ok(p));
    });
  });

/** A word for the device's own shell. */
export const quote = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`;

async function startProxy(scope: ScopeConfig, check: string, evidenceDir: string): Promise<{ port: number; cert: string; stop: () => void }> {
  const mitm = appTool("mitmdump");
  if (!mitm) throw new Error("mitmproxy is not installed (brew install mitmproxy)");
  const conf = path.join(stateDir(), "devices", "mitm");
  fs.mkdirSync(conf, { recursive: true, mode: 0o700 });
  fs.mkdirSync(evidenceDir, { recursive: true });
  const cfg = path.join(conf, `${check.replace(/[^\w.-]/g, "_")}.json`);
  fs.writeFileSync(cfg, JSON.stringify({ check, evidence_dir: evidenceDir, in_scope: scope.in_scope, out_of_scope: scope.out_of_scope ?? [], header: researchHeader() }), { mode: 0o600 });
  const port = await freePort();
  const addon = path.join(path.dirname(new URL(import.meta.url).pathname), "device-proxy.py");
  const p = spawn(mitm, ["-q", "--listen-host", "127.0.0.1", "-p", String(port), "--set", `confdir=${conf}`, "-s", addon], { stdio: "ignore", env: { ...process.env, PI_BUGHUNT_DEVICE: cfg } });
  const cert = path.join(conf, "mitmproxy-ca-cert.pem");
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    if (p.exitCode !== null) throw new Error("the proxy did not start");
    if (fs.existsSync(cert) && (await new Promise<boolean>((r) => net.connect(port, "127.0.0.1").once("connect", function (this: net.Socket) { this.destroy(); r(true); }).once("error", () => r(false))))) return { port, cert, stop: () => p.kill("SIGTERM") };
  }
  p.kill("SIGTERM");
  throw new Error("the proxy did not answer");
}

/** The proxy's certificate among those the system trusts, also inside Android 14's own module. The copy forgets it. */
async function trust(adb: string, serial: string, cert: string): Promise<void> {
  const hash = (await run("openssl", ["x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", cert], 10)).text.split("\n")[0].trim();
  await run(adb, ["-s", serial, "root"], 20);
  await sleep(1500);
  await run(adb, ["-s", serial, "wait-for-device"], 30);
  await run(adb, ["-s", serial, "push", cert, `/data/local/tmp/${hash}.0`], 20);
  const sh = `D=/system/etc/security/cacerts; A=/apex/com.android.conscrypt/cacerts; T=/data/local/tmp/cas; rm -rf $T; mkdir -p $T; if [ -d $A ]; then cp $A/* $T/; else cp $D/* $T/; fi; mount -t tmpfs tmpfs $D && cp $T/* $D/ && cp /data/local/tmp/${hash}.0 $D/; chown root:root $D/*; chmod 644 $D/*; chcon u:object_r:system_file:s0 $D/*; if [ -d $A ]; then for p in 1 $(pidof zygote64) $(pidof zygote); do nsenter --mount=/proc/$p/ns/mnt -- mount --bind $D $A; done; fi; ls $D/${hash}.0`;
  const r = await run(adb, ["-s", serial, "shell", sh], 40);
  if (!r.text.includes(`${hash}.0`)) throw new Error(`the proxy's certificate could not be added: ${r.text.slice(0, 200)}`);
}

async function startCopy(app: ScopeApp, scope: ScopeConfig, check: string, evidenceDir: string): Promise<Session> {
  const [adb, emu, avd] = [appTool("adb"), emulatorBin(), pickAvd()];
  if (!adb || !emu || !avd) throw new Error("there is no Android emulator on this machine: make one in Android Studio, with an image of Google APIs (not Google Play)");
  if (!avd.root) throw new Error(`the emulator ${avd.name} cannot be root, so its traffic cannot be checked; choose one with the setting devices.avd`);
  const free = lock("android");
  const stop: Array<() => void> = [free];
  try {
    const proxy = await startProxy(scope, check, evidenceDir);
    stop.push(proxy.stop);
    const used = new Set((await adbDevices()).map((d) => d.serial));
    let port = 5580;
    while (used.has(`emulator-${port}`) && port < 5680) port += 2;
    const serial = `emulator-${port}`;
    const p = spawn(emu, ["-avd", avd.name, "-read-only", "-port", String(port), "-no-window", "-no-audio", "-no-boot-anim", "-no-snapshot", "-http-proxy", `http://127.0.0.1:${proxy.port}`], { stdio: "ignore" });
    stop.push(() => p.kill("SIGTERM"));
    const until = Date.now() + 240_000;
    for (;;) {
      if (p.exitCode !== null) throw new Error("the emulator ended while it started");
      if (Date.now() > until) throw new Error("the emulator did not start within 4 minutes");
      await sleep(3000);
      if ((await run(adb, ["-s", serial, "shell", "getprop", "sys.boot_completed"], 10)).text.trim() === "1") break;
    }
    await trust(adb, serial, proxy.cert);
    return { check, app, serial, kind: "copy", stop, note: `a throwaway copy of ${avd.name}, Android API ${avd.api}; the app's requests to hosts in scope are checked and saved (see traffic)` };
  } catch (e) {
    for (const s of stop.reverse()) s();
    throw e;
  }
}

async function onPhone(app: ScopeApp): Promise<string | undefined> {
  const adb = appTool("adb");
  if (!adb) return undefined;
  for (const d of (await adbDevices()).filter((x) => !x.serial.startsWith("emulator-"))) if (/^package:/m.test((await run(adb, ["-s", d.serial, "shell", "pm", "path", app.id], 15)).text)) return d.serial;
  return undefined;
}

export async function startDevice(app: ScopeApp, scope: ScopeConfig, check: string, evidenceDir: string, where: "auto" | "emulator" | "phone" = "auto"): Promise<string> {
  const have = sessions.get(check);
  if (have) return `ready: ${have.serial}, ${have.note}`;
  if (app.platform === "android") {
    let s: Session | undefined;
    if (where !== "phone" && (appInfo(scope.run_id!, app) || where === "emulator")) s = await startCopy(app, scope, check, evidenceDir);
    else {
      const serial = await onPhone(app);
      if (!serial) throw new Error("the app is on no phone at the cable; use the emulator");
      s = { check, app, serial, kind: "phone", stop: [lock(serial)], note: "the operator's own phone: open and look only. Its traffic is not recorded" };
    }
    sessions.set(check, s);
    return `ready: ${s.serial}, ${s.note}`;
  }
  if (app.platform === "ios") {
    const v = vphoneBin();
    const name = settings().devices?.vphone;
    if (!v || !name) throw new Error(`there is no virtual iPhone for us: ${v ? "name one with the setting devices.vphone" : "vphone is not installed"}`);
    const free = lock(`vphone-${name}`);
    const r = await run(v, ["vm", "start", name, "--headless", "--wait"], 300);
    if (!r.ok && !/already|running/i.test(r.text)) {
      free();
      throw new Error(`the virtual iPhone ${name} did not start: ${r.text.slice(-200)}`);
    }
    const s: Session = { check, app, serial: name, kind: "vphone", stop: [free, ...(/already|running/i.test(r.text) ? [] : [() => void run(v, ["vm", "stop", name], 90)])], note: "a virtual iPhone with root. Its traffic is not recorded" };
    sessions.set(check, s);
    return `ready: ${name}, ${s.note}`;
  }
  throw new Error("desktop programs are only read, never run");
}

export const deviceOf = (check: string): Session | undefined => sessions.get(check);

/** The package of the app in scope and nothing else. */
async function bundleId(app: ScopeApp, runId: number): Promise<string> {
  if (app.platform === "android") return app.id;
  const root = path.join(appDir(runId, app), "files", "Payload");
  const plist = fs.existsSync(root) ? fs.readdirSync(root).filter((f) => f.endsWith(".app")).map((f) => path.join(root, f, "Info.plist"))[0] : undefined;
  return (plist && /<key>CFBundleIdentifier<\/key>\s*<string>([^<]+)</.exec(fs.readFileSync(plist, "utf8"))?.[1]) || app.id;
}

export async function installApp(s: Session, runId: number): Promise<string> {
  const down = path.join(appDir(runId, s.app), "download");
  const id = await bundleId(s.app, runId);
  if (s.kind === "phone") return "the app is on the phone already; nothing is installed there";
  if (s.kind === "copy") {
    const all = fs.readdirSync(down, { recursive: true }).map(String).filter((f) => f.endsWith(".apk")).map((f) => path.join(down, f));
    if (!all.length) throw new Error("there is no APK of this app");
    // Parts for other processors do not fit; languages and densities may come along.
    const fit = all.length > 1 ? all.filter((f) => !/(?:armeabi|x86)/.test(path.basename(f))) : all;
    const r = await run(appTool("adb")!, ["-s", s.serial, ...(fit.length > 1 ? ["install-multiple", "-g"] : ["install", "-g"]), ...fit], 240);
    return r.ok && /Success/.test(r.text) ? `${id} is installed` : `not installed: ${r.text.slice(-300)}`;
  }
  const info = appInfo(runId, s.app);
  if (info?.notes.some((n) => /encrypted/.test(n))) throw new Error("this IPA is encrypted by the App Store and runs only on the Apple account's own iPhone. It needs a decrypted copy from the operator");
  const ipa = fs.readdirSync(down).find((f) => /\.ipa$/i.test(f));
  if (!ipa) throw new Error("there is no IPA of this app");
  const v = vphoneBin()!;
  await run(v, ["guest", "push", s.serial, path.join(down, ipa), "/tmp/app.ipa"], 300);
  const r = await run(v, ["guest", "rpc", s.serial, "apps.install", '{"path":"/tmp/app.ipa"}'], 240);
  return r.ok ? `${id} is installed` : `not installed: ${r.text.slice(-300)}`;
}

/** Open the app, or a link in it. The link goes to this app only, never to another one on the device. */
export async function openApp(s: Session, runId: number, link = "", part = ""): Promise<string> {
  const id = await bundleId(s.app, runId);
  if (s.kind === "vphone") {
    if (link) throw new Error("links cannot be opened on the virtual iPhone yet; open the app and use tap");
    const v = vphoneBin()!;
    await run(v, ["guest", "unlock", s.serial], 30);
    return (await run(v, ["guest", "rpc", s.serial, "apps.launch", JSON.stringify({ bundle_id: id })], 60)).text.slice(0, 600);
  }
  const adb = appTool("adb")!;
  if (part && !/^[\w.$]+$/.test(part)) throw new Error("component is a class name of the app, such as .MainActivity");
  const cmd = link || part ? `am start -W ${part ? `-n ${quote(`${id}/${part}`)}` : `-p ${quote(id)}`}${link ? ` -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d ${quote(link)}` : ""}` : `monkey -p ${quote(id)} -c android.intent.category.LAUNCHER 1`;
  const r = await run(adb, ["-s", s.serial, "shell", cmd], 60);
  await sleep(4000);
  return r.text.slice(0, 900);
}

export async function screenOf(s: Session, file: string): Promise<string> {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (s.kind === "vphone") {
    const r = await run(vphoneBin()!, ["guest", "send", s.serial, '{"t":"screenshot"}'], 40);
    const b = /"image"\s*:\s*"([A-Za-z0-9+/=\\]+)"/.exec(r.text)?.[1];
    if (!b) throw new Error("no picture came back");
    fs.writeFileSync(file, Buffer.from(b.replace(/\\/g, ""), "base64"));
    return "the picture is saved; its text cannot be read here";
  }
  const adb = appTool("adb")!;
  await run(adb, ["-s", s.serial, "shell", "screencap -p /data/local/tmp/pib.png; uiautomator dump /data/local/tmp/pib.xml"], 40);
  await run(adb, ["-s", s.serial, "pull", "/data/local/tmp/pib.png", file], 30);
  const xml = (await run(adb, ["-s", s.serial, "shell", "cat /data/local/tmp/pib.xml"], 20)).text;
  const top = /mCurrentFocus=.*?\s(\S+\/\S+)\}/.exec((await run(adb, ["-s", s.serial, "shell", "dumpsys window | grep mCurrentFocus"], 15)).text)?.[1];
  return `In front: ${top ?? "?"}\n${[...xml.matchAll(/<node\b([^>]*)>/g)].map((m) => {
    const a = (k: string) => new RegExp(` ${k}="([^"]*)"`).exec(m[1])?.[1] ?? "";
    const b = /\[(\d+),(\d+)\]\[(\d+),(\d+)\]/.exec(a("bounds"));
    const label = a("text") || a("content-desc");
    return b && (label || a("clickable") === "true") ? `${Math.round((+b[1] + +b[3]) / 2)},${Math.round((+b[2] + +b[4]) / 2)}  ${a("class").split(".").pop()}  ${label.slice(0, 120)}${a("clickable") === "true" ? "  [tap]" : ""}` : "";
  }).filter(Boolean).slice(0, 120).join("\n")}`;
}

export async function touch(s: Session, what: { x?: number; y?: number; text?: string; key?: string }): Promise<string> {
  const n = (v: number | undefined) => Math.round(Number(v));
  if (s.kind === "vphone") {
    if (!(n(what.x) >= 0 && n(what.y) >= 0)) throw new Error("only taps work on the virtual iPhone");
    return (await run(vphoneBin()!, ["guest", "send", s.serial, JSON.stringify({ t: "tap", x: n(what.x), y: n(what.y) })], 20)).text.slice(0, 200);
  }
  const keys: Record<string, string> = { back: "4", home: "3", enter: "66" };
  const cmd = what.text !== undefined ? `input text ${quote(what.text.replace(/ /g, "%s"))}` : what.key ? `input keyevent ${keys[what.key] ?? "0"}` : n(what.x) >= 0 && n(what.y) >= 0 ? `input tap ${n(what.x)} ${n(what.y)}` : "";
  if (!cmd) throw new Error("give x and y, text, or key (back, home, enter)");
  const r = await run(appTool("adb")!, ["-s", s.serial, "shell", cmd], 20);
  await sleep(1500);
  return r.text || "done";
}

/** What the app wrote into the log, or a file of its own folder on our copy. */
export async function deviceLog(s: Session, runId: number, filter = ""): Promise<string> {
  if (s.kind === "vphone") throw new Error("the virtual iPhone has no log to read");
  const id = await bundleId(s.app, runId);
  const text = (await run(appTool("adb")!, ["-s", s.serial, "shell", `logcat -d --pid=$(pidof ${quote(id)}) | tail -n 3000`], 30)).text;
  return text.split("\n").filter((l) => !filter || l.toLowerCase().includes(filter.toLowerCase())).slice(-150).join("\n").slice(-14_000);
}

export async function appData(s: Session, runId: number, rel = ""): Promise<string> {
  if (s.kind !== "copy") throw new Error("the app's own files are read on our emulator copy only");
  const id = await bundleId(s.app, runId);
  if (/(?:^|\/)\.\.(?:\/|$)|^\//.test(rel)) throw new Error("give a path below the app's own folder");
  const at = `/data/data/${id}/${rel}`;
  return (await run(appTool("adb")!, ["-s", s.serial, "shell", `P=$(readlink -f ${quote(at)}); case "$P" in /data/data/${id}*|/data/user/0/${id}*) if [ -d "$P" ]; then ls -lR "$P" | head -200; else head -c 14000 "$P"; fi;; *) echo "not in the app's folder";; esac`], 30)).text.slice(0, 14_000);
}

/** At the end of a check: the copy is thrown away, the proxy ends, the phone is free again. */
export function releaseDevice(check: string): void {
  const s = sessions.get(check);
  if (!s) return;
  sessions.delete(check);
  for (const f of s.stop.reverse()) {
    try {
      f();
    } catch {
      /* go on */
    }
  }
}
const once = globalThis as typeof globalThis & { __PI_BUGHUNT_DEVICES_END__?: boolean };
if (!once.__PI_BUGHUNT_DEVICES_END__) {
  once.__PI_BUGHUNT_DEVICES_END__ = true;
  process.once("exit", () => {
    for (const k of [...sessions.keys()]) releaseDevice(k);
  });
}

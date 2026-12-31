// Lets plain Node run this package's TypeScript wherever it is installed (Node refuses to strip types
// below node_modules), and finds Pi's own packages when they are not installed beside it.
import fs from "node:fs";
import module from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fs.realpathSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".."));

/** Folder of @earendil-works/pi-coding-agent. */
export function piDir() {
  const tries = [process.env.PI_BUGHUNT_PI_DIR, path.join(ROOT, "node_modules", "@earendil-works", "pi-coding-agent")];
  for (const d of [path.dirname(process.execPath), ...String(process.env.PATH ?? "").split(path.delimiter)]) {
    try {
      let at = path.dirname(fs.realpathSync(path.join(d, "pi")));
      for (let i = 0; i < 5; i++, at = path.dirname(at)) tries.push(at);
    } catch {
      /* no pi here */
    }
  }
  return tries.filter(Boolean).find((d) => {
    try {
      return JSON.parse(fs.readFileSync(path.join(d, "package.json"), "utf8")).name === "@earendil-works/pi-coding-agent";
    } catch {
      return false;
    }
  });
}

export function install() {
  const pi = piDir();
  const inside = pi ? pathToFileURL(path.join(fs.realpathSync(pi), "package.json")).href : undefined;
  module.registerHooks({
    resolve(specifier, context, next) {
      try {
        return next(specifier, context);
      } catch (e) {
        if (!inside || !/^(@earendil-works\/|typebox)/.test(specifier)) throw e;
        if (specifier === "@earendil-works/pi-coding-agent") {
          const main = JSON.parse(fs.readFileSync(new URL(inside), "utf8"));
          const entry = main.exports?.["."]?.import ?? main.exports?.["."]?.default ?? main.main;
          return { url: new URL(entry, inside).href, shortCircuit: true };
        }
        return next(specifier, { ...context, parentURL: inside });
      }
    },
    load(url, context, next) {
      if (!url.startsWith("file:") || !/\.ts$/.test(url.split("?")[0])) return next(url, context);
      const file = fileURLToPath(url.split("?")[0]);
      if (!file.startsWith(ROOT + path.sep)) return next(url, context);
      return { format: "module", source: module.stripTypeScriptTypes(fs.readFileSync(file, "utf8")), shortCircuit: true };
    },
  });
  return pi;
}

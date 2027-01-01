import { spawn } from "node:child_process";
import os from "node:os";
import { createAgentSession, DefaultResourceLoader, getAgentDir, ModelRuntime, SessionManager, type ToolDefinition } from "@earendil-works/pi-coding-agent";
import type { Usage } from "./ledger.ts";
import { effortFor, expandHome, settings, type Effort } from "./settings.ts";
import { usageOfMessages } from "./worker.ts";

const claudeCommand = (): string => expandHome(process.env.PI_BUGHUNT_CLAUDE || "claude");
const MODEL_MINUTES = Number(process.env.PI_BUGHUNT_MODEL_MINUTES || 10);

/** "provider/model" for workers and validators, or undefined for Pi's own default model. */
export function workerModel(): string | undefined {
  return process.env.PI_BUGHUNT_MODEL || settings().models?.worker || undefined;
}

/** Models for the planner or dreamer, tried in order; "" is Pi's own default model. */
export function modelsFor(role: "planner" | "dreamer"): string[] {
  const env = process.env[`PI_BUGHUNT_${role.toUpperCase()}_MODEL`];
  const list = settings().models?.[role] ?? [];
  const all = [...(env ? [env] : []), ...list];
  return all.length ? all : [workerModel() ?? ""];
}

type Model = NonNullable<ReturnType<ModelRuntime["getModel"]>>;

/** Find "provider/model"; a model name may hold slashes itself. */
export function findModel(runtime: ModelRuntime, name: string): Model {
  const cut = name.indexOf("/");
  const model = cut > 0 ? runtime.getModel(name.slice(0, cut), name.slice(cut + 1)) : undefined;
  if (!model) throw new Error(`Pi has no model "${name}" (write it as provider/model; pi --list-models shows them)`);
  return model as Model;
}

/** Minimal JSON-schema check of an answer: types, required, enum, items, maxItems/minItems. */
export function misfit(value: unknown, schema: Record<string, unknown>, at = "answer"): string | null {
  const type = schema.type as string | undefined;
  const kind = ({ object: Object, array: Array, string: String, boolean: Boolean, integer: Number, number: Number } as Record<string, unknown>)[type ?? ""];
  if (type === "integer" && (!kind || typeof value !== "number" || !Number.isInteger(value))) return `${at} is not an integer`;
  if (kind && type !== "integer" && typeof value !== (type === "object" ? "object" : type) && !(Array.isArray(value) && type === "array")) return `${at} is not of type ${type}`;
  if (type === "object" && (typeof value !== "object" || value === null || Array.isArray(value))) return `${at} is not of type object`;
  if (type === "array" && !Array.isArray(value)) return `${at} is not of type array`;
  if (Array.isArray(schema.enum) && !(schema.enum as unknown[]).includes(value)) return `${at} is not one of ${JSON.stringify(schema.enum)}`;
  if (Array.isArray(value)) {
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) return `${at} has more than ${schema.maxItems} items`;
    if (typeof schema.minItems === "number" && value.length < schema.minItems) return `${at} has fewer than ${schema.minItems} items`;
    const items = (schema.items ?? {}) as Record<string, unknown>;
    for (let i = 0; i < value.length; i++) {
      const bad = misfit(value[i], items, `${at}[${i}]`);
      if (bad) return bad;
    }
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    for (const k of (schema.required as string[] | undefined) ?? []) {
      if (!(k in obj)) return `${at} has no ${k}`;
    }
    if (schema.additionalProperties === false && schema.properties) {
      const allowed = new Set(Object.keys(schema.properties as Record<string, unknown>));
      for (const k of Object.keys(obj)) if (!allowed.has(k)) return `${at} has unexpected field ${k}`;
    }
    for (const [k, sub] of Object.entries((schema.properties as Record<string, Record<string, unknown>> | undefined) ?? {})) {
      if (!(k in obj)) continue;
      const bad = misfit(obj[k], sub, `${at}.${k}`);
      if (bad) return bad;
    }
  }
  return null;
}

function runClaude(model: string, effort: Effort, system: string, text: string, schema: Record<string, unknown>): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const args = [
      "-p",
      "--model",
      model,
      "--effort",
      // Claude Code starts at low.
      effort === "off" || effort === "minimal" ? "low" : effort,
      "--system-prompt",
      system,
      "--output-format",
      "json",
      "--json-schema",
      JSON.stringify(schema),
      "--tools",
      "Read,Glob,Grep",
      "--strict-mcp-config",
      "--setting-sources",
      "",
      "--no-session-persistence",
    ];
    const child = spawn(claudeCommand(), args, { cwd: os.homedir(), stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      try {
        child.kill("SIGKILL");
      } catch {
        /* ignore */
      }
      reject(new Error(`claude model ${model} timed out after ${MODEL_MINUTES} min`));
    }, MODEL_MINUTES * 60_000);
    child.stdout.on("data", (d) => {
      stdout += String(d);
    });
    child.stderr.on("data", (d) => {
      stderr += String(d);
    });
    child.on("error", (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      let reply: Record<string, unknown> = {};
      try {
        reply = JSON.parse(stdout.trim()) as Record<string, unknown>;
      } catch {
        const lines = stdout.trim().split(/\r?\n/).filter(Boolean);
        try {
          reply = JSON.parse(lines[lines.length - 1] ?? "{}") as Record<string, unknown>;
        } catch {
          reply = {};
        }
      }
      if (code || reply.is_error || !reply.structured_output || typeof reply.structured_output !== "object") {
        const why = String(reply.result || stderr || `exit ${code}`).trim().slice(-400);
        reject(new Error((reply.stop_reason === "refusal" ? "refused: " : "") + why));
        return;
      }
      resolve(reply);
    });
    child.stdin.end(text);
  });
}

/** Ask a Pi model; it answers through one tool, so the answer has the right shape. */
async function runPi(name: string, effort: Effort, system: string, text: string, schema: Record<string, unknown>): Promise<{ model: string; answer: Record<string, unknown>; usage: Usage }> {
  const modelRuntime = await ModelRuntime.create();
  const cwd = os.tmpdir();
  const loader = new DefaultResourceLoader({ cwd, agentDir: getAgentDir(), noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true, systemPrompt: `${system}\n\nGive your answer by calling the tool answer once.` });
  await loader.reload();
  let got: Record<string, unknown> | undefined;
  let bad = "";
  const answer = {
    name: "answer",
    label: "Answer",
    description: "Your complete answer. Call it once, as your last action.",
    parameters: schema,
    async execute(_id: string, params: unknown) {
      const why = misfit(params, schema);
      bad = why ?? "";
      if (why) return { isError: true, content: [{ type: "text" as const, text: `${why}; call answer again` }], details: {} };
      got = params as Record<string, unknown>;
      return { content: [{ type: "text" as const, text: "Saved." }], details: {}, terminate: true };
    },
  } as unknown as ToolDefinition;
  const { session } = await createAgentSession({ cwd, ...(name ? { model: findModel(modelRuntime, name) } : {}), modelRuntime, resourceLoader: loader, sessionManager: SessionManager.inMemory(cwd), tools: ["answer"], customTools: [answer], thinkingLevel: effort });
  const used = session.model ? `${session.model.provider}/${session.model.id}` : name || "Pi default";
  let late = false;
  const timer = setTimeout(() => {
    late = true;
    void session.abort().catch(() => {});
  }, MODEL_MINUTES * 60_000);
  try {
    await session.prompt(text);
    if (!got && !late) await session.prompt("Call the tool answer now with your complete answer.");
    if (!got) {
      const last = [...session.messages].reverse().find((m) => m.role === "assistant") as { errorMessage?: string } | undefined;
      throw new Error(late ? `timed out after ${MODEL_MINUTES} min` : last?.errorMessage || bad || "it gave no answer");
    }
    return { model: used, answer: got, usage: usageOfMessages(session.messages) };
  } finally {
    clearTimeout(timer);
    session.dispose();
  }
}

export interface AskOptions {
  role: "planner" | "dreamer";
  /** What the call used, for the run's account. */
  used?: (u: Usage & { model: string }) => void;
  system: string;
  text: string;
  schema: Record<string, unknown>;
  log?: (line: string) => void;
}

/** First model of the role that returns a valid answer. */
const TRANSIENT = /timed? ?out|timeout|429|5\d\d|overload|rate.?limit|busy|temporar|network|socket|fetch failed|ECONN|EAI_AGAIN|terminated|no answer|empty/i;

export async function askModel(opts: AskOptions): Promise<{ model: string; answer: Record<string, unknown> }> {
  const list = modelsFor(opts.role);
  let effort = effortFor(opts.role);
  let lastWhy = "";
  // A model that is slow or busy for once gets a second turn, after all others; it thinks less then.
  const models = [...list, ...list];
  for (let i = 0; i < models.length; i++) {
    const name = models[i];
    if (i === list.length) {
      if (!TRANSIENT.test(lastWhy)) break;
      if (/timed out/i.test(lastWhy)) effort = ({ max: "high", xhigh: "high", high: "medium", medium: "low" } as Record<string, typeof effort>)[String(effort)] ?? effort;
      opts.log?.(`${opts.role}: asking once more, effort ${effort}`);
      await new Promise((r) => setTimeout(r, Number(process.env.PI_BUGHUNT_MODEL_PAUSE_MS ?? 20_000)));
    }
    try {
      let out: { model: string; answer: Record<string, unknown>; usage: Usage };
      if (name.startsWith("claude:")) {
        const reply = await runClaude(name.slice(7), effort, opts.system, opts.text, opts.schema);
        const got = reply.structured_output as Record<string, unknown>;
        const u = (reply.usage ?? {}) as Record<string, number>;
        const usage: Usage = { tokens_in: (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0), tokens_cached: u.cache_read_input_tokens ?? 0, tokens_out: u.output_tokens ?? 0, cost: Number(reply.total_cost_usd ?? 0) };
        const bad = misfit(got, opts.schema);
        if (bad) throw new Error(`invalid answer: ${bad}`);
        out = { model: name.slice(7), answer: got, usage };
      } else out = await runPi(name, effort, opts.system, opts.text, opts.schema);
      opts.used?.({ model: out.model, ...out.usage });
      opts.log?.(`${opts.role}: answered by ${out.model}, effort ${effort}`);
      return out;
    } catch (e) {
      lastWhy = e instanceof Error ? e.message : String(e);
      opts.log?.(`${opts.role}: ${name || "Pi's default model"} failed: ${lastWhy.slice(0, 200)}${i + 1 < list.length ? "; trying the next" : ""}`);
    }
  }
  throw new Error(`no model answered as ${opts.role}; the last one said: ${lastWhy}`);
}

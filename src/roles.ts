import type { CellRow } from "./ledger.ts";
import { appOf } from "./apps.ts";
import { settings } from "./settings.ts";
import { skillDir, skillNames } from "./skills.ts";

/**
 * The specialists of the team. Each has its own skills and its own way of looking at a target; the MCP servers and
 * the rules are the same for all. The planner names one per check; without a name the check's class decides.
 */
export interface Role {
  id: string;
  name: string;
  /** Classes this specialist takes when the planner names nobody. */
  classes: string[];
  /** The first one that exists is in the prompt when the class has no skill of its own here; the rest can be searched and opened. */
  skills: string[];
  /** One line for the planner. */
  takes: string;
  /** How this specialist works, for its prompt. */
  how: string;
}

/** Skills every specialist may open. */
export const SHARED_SKILLS = ["gotchas", "security-arsenal", "web2-vuln-classes", "evidence-hygiene"];

export const ROLES: Role[] = [
  {
    id: "android",
    name: "Android Hunter",
    classes: [],
    skills: ["hunt-android", "test-mobile", "hunt-firebase-misconfig", "hunt-firebase"],
    takes: "Android apps (hosts that start with android:): exported parts, deep links, web views and their bridges, keys in the code, what the app's API trusts",
    how: "You read the unpacked app with the app tool: first the manifest (exported activities, services, receivers and providers, deep links, network security), then the code behind each entry. Follow input from an intent or a link to where it is used. Then try the best ones with the device tool: start, install, open the link, look at the screen and at the requests the app sends. A hit in the code is a lead until something shows it works.",
  },
  {
    id: "ios",
    name: "iOS Hunter",
    classes: [],
    skills: ["hunt-ios", "vphone-guest-control", "interceptor-ios", "test-mobile", "hunt-firebase-misconfig", "hunt-firebase"],
    takes: "iPhone and iPad apps (hosts that start with ios:): URL schemes, universal links, web views, keys in Info.plist and bundled scripts, what the app's API trusts",
    how: "You read the unpacked app with the app tool: Info.plist (URL schemes, queried schemes, transport security, keys), entitlements, bundled scripts and settings files. The program code of an App Store download is encrypted, so its strings may be missing: say so and do not guess. A virtual iPhone is there for apps that are not encrypted (device tool). A hit in a file is a lead until something shows that it works.",
  },
  {
    id: "desktop",
    name: "Desktop Hunter",
    classes: ["desktop-app"],
    skills: ["hunt-thick-client", "performing-thick-client-application-penetration-test", "interceptor-macos", "hunt-rce"],
    takes: "desktop programs (hosts that start with desktop:): URL handlers, Electron bridges, updaters, local services, keys in the program",
    how: "You read the unpacked program with the app tool and never run it. For Electron: main process, preload, contextIsolation, custom protocols, openExternal, the updater's address and signature check. Look for input from a web page or a file that reaches a command, a path or a privileged call.",
  },
  {
    id: "client-injection",
    name: "Client-Side and Injections Hunter",
    classes: ["xss", "sqli", "ssti", "web-cache"],
    skills: ["hunt-client-side", "hunt-sqli", "hunt-ssti", "hunt-web-cache", "hunt-cache-poison", "test-xss", "test-web-cache", "hunt-csrf"],
    takes: "XSS, DOM sinks, postMessage, prototype pollution, SQL and NoSQL injection, template injection, web cache",
    how: "You follow input to where it is used. Find out first in which context a value lands (HTML, attribute, script, query, template), then send the one payload that fits it, next to a control without it.",
  },
  {
    id: "authorization",
    name: "Authorization Hunter",
    classes: ["idor", "bfla"],
    skills: ["hunt-idor", "test-idor", "hunt-graphql", "test-mass-assignment", "hunt-api-misconfig"],
    takes: "access to another account's or role's data and actions: IDOR, BOLA, BFLA, tenants, mass assignment",
    how: "You ask of each route: who owns this object, and who checks it? Compare our two accounts and a guest on the same object, then the sibling routes and the other methods of it. A value of one account in an answer to the other is the proof.",
  },
  {
    id: "authentication",
    name: "Authentication Hunter",
    classes: ["auth-bypass", "ato", "oauth", "jwt", "saml"],
    skills: ["hunt-auth-bypass", "hunt-ato", "hunt-oauth", "hunt-saml", "hunt-mfa-bypass", "hunt-auth", "hunt-jwt-aud-ato", "test-jwt", "test-oauth"],
    takes: "sign-in, sessions, tokens, password reset, MFA, OAuth, SAML, account takeover",
    how: "You map the sign-in as steps and tokens: who issues what, who checks it, and what ties it to one user. Test one tie at a time with our own accounts only. Never guess codes or passwords.",
  },
  {
    id: "business-logic",
    name: "Business Logic Hunter",
    classes: ["business-logic", "race-condition"],
    skills: ["hunt-business-logic", "test-business-logic", "hunt-race-condition"],
    takes: "prices, discounts, bundles, limits, steps out of order, races",
    how: "You write down the rule the business wants, then look for the place where only the page enforces it. Stop at the last preview before money moves: an order or a payment is never placed.",
  },
  {
    id: "server-cloud",
    name: "Server and Cloud Hunter",
    classes: ["ssrf", "file-upload", "http-smuggling", "cloud-misconfig"],
    skills: ["hunt-ssrf", "hunt-rce", "hunt-file-upload", "hunt-cloud-misconfig", "hunt-http-smuggling", "hunt-xxe", "hunt-firebase-misconfig", "hunt-subdomain", "test-ssrf", "test-xxe"],
    takes: "SSRF, uploads, command execution, XXE, request smuggling, open buckets and databases, leaked configuration",
    how: "You look for what the server does with our input: fetches, parses, stores, runs. A callback alone proves nothing; show what it opens.",
  },
  {
    id: "api",
    name: "API Hunter",
    classes: ["graphql", "mobile-app"],
    skills: ["hunt-graphql", "hunt-api-misconfig", "test-graphql", "test-api", "test-cors", "hunt-idor"],
    takes: "GraphQL, REST routes found in scripts or apps, versions, hidden parameters, CORS",
    how: "You start from the routes the application itself calls and how it calls them, then try what it never sends: other methods, older versions, extra fields, fields of another role.",
  },
  {
    id: "ai",
    name: "AI Hunter",
    classes: ["llm-ai"],
    skills: ["hunt-llm-ai", "hunt-mcp", "hunt-client-side", "hunt-oauth", "hunt-idor"],
    takes: "chatbots, assistants and agents of the target (data of others, tools they can call, output that runs in a page), and its MCP servers: sign-in, who may call which tool, whose data a tool gives",
    how: "You find out what the assistant can read and do, and for whom. What it says is no proof: show data or an action that our user must not have. Write to a bot only, never to a person. For an MCP server read the skill hunt-mcp first: it is an API behind JSON-RPC, so test who may call each tool and with whose objects, and make sure the server is the target's own and not its platform's.",
  },
  {
    id: "escalator",
    name: "Escalator",
    classes: ["escalation"],
    skills: ["web2-vuln-classes", "hunt-ato", "security-arsenal", "bug-bounty-checklist"],
    takes: "a proven bug that shows less than it can do, or a strong sign that another agent could not finish: chains across features, roles and hosts. It has every skill. Give it only such checks, never a first look",
    how: "You take a bug that is proven, or nearly, and find out how far it really goes. Write down what it gives an attacker now (a read, a write, a script in a page, a request from the server) and what would be worth most here (another account, staff rights, money, secrets, all customers). Then look for the shortest chain between the two in what the team already knows: traffic, findings, notes, the application's scripts and apps. Test one link at a time, each with its own control. Open the skill of every class you touch. Ask the specialist who works on the next link, with the team tool. Stop when the chain is proven or when its next link is refused, and say which link it was.",
  },
];

export const ROLE_BY_ID = new Map(ROLES.map((r) => [r.id, r]));

/** The role as the operator changed it (setting agents.<id>.skills). */
export function roleSkills(role: Role): string[] {
  const own = settings().agents?.[role.id]?.skills;
  // The escalator crosses all classes, so it has all skills.
  if (role.id === "escalator" && !own) return [...new Set([...role.skills, ...skillNames()])].filter((s) => skillDir(s));
  return [...new Set([...(Array.isArray(own) ? own : own ? String(own).split(",").map((x) => x.trim()) : role.skills), ...SHARED_SKILLS])].filter((s) => skillDir(s));
}

/** Who takes this check: an app has its own specialist, then the planner's choice, then the class. */
export function roleOf(cell: Pick<CellRow, "host" | "cls"> & { role?: string | null }): Role | undefined {
  if (cell.role === "escalator" || cell.cls === "escalation") return ROLE_BY_ID.get("escalator");
  const app = appOf(cell.host);
  if (app && ROLE_BY_ID.has(app.platform)) return ROLE_BY_ID.get(app.platform);
  const chosen = cell.role ? ROLE_BY_ID.get(cell.role) : undefined;
  // An app specialist has nothing to read on a web host.
  if (chosen && !["android", "ios", "desktop"].includes(chosen.id)) return chosen;
  return ROLES.find((r) => r.classes.includes(cell.cls));
}

/** The skill for the prompt: that of the class when this specialist has it, else its own first one. */
export function mainSkill(role: Role | undefined, ofClass: string | undefined): string | undefined {
  if (!role) return ofClass;
  const mine = roleSkills(role);
  if (role.id === "escalator") return mine[0] ?? ofClass;
  return ofClass && mine.includes(ofClass) ? ofClass : mine.find((s) => !SHARED_SKILLS.includes(s)) ?? ofClass;
}

/** For the planner. */
export const rolesText = (): string => ROLES.map((r) => `- ${r.id} (${r.name}): ${r.takes}`).join("\n");

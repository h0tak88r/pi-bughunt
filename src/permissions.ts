import { ownMailboxes, skipPermissions } from "./settings.ts";

/**
 * Questions that the planner puts to the operator, and the ones that need no operator.
 *
 * With permissions.skip on (off by default; an operator turns it on so that a hunt runs on its own)
 * a question that only asks leave is answered at once: yes within fixed limits, or no when it asks
 * for something that only a person may decide. Nobody waits either way. A question for a thing that
 * only the operator has (an account, a token, a fact) still goes to them: those are never guessed.
 */
export const PERMISSION_ANSWER =
  "Yes, approved automatically (permissions.skip is on), within these limits: only hosts in the run's scope, and the program's rules win over this answer; on our own accounts and objects wherever that proves the bug; of anybody else at most one record, status and headers first, nothing kept beyond the proof, nothing changed or deleted; 5 to 10 requests. No order, payment or message to a real person. Do not ask again for the same thing.";

export const PERMISSION_DENIED =
  "No, answered automatically (permissions.skip is on): orders, payments, messages to real people, deleting or changing what is not ours, and hosts outside the scope need the operator's own yes, and a hunt that runs alone does not get it. Plan a check that proves the bug without it, or leave this one out. Do not ask again for the same thing.";

export const WORK_ANSWER =
  "Nobody has to do this by hand, answered automatically: workers and the validator do it. They open pages in a real Chrome (also the operator's own), run scripts in them, take screenshots and compare with a page without the payload; the draft report adds the pictures and a film. The program's manual check is the operator reading that draft and its files before anything is sent. What an earlier answer of the operator gave (a key, a space, an account) is theirs: do not ask again whose it is. If the proof is still missing, plan a check that gets it.";

export const LOOK_ANSWER =
  "Nobody has to confirm this, answered automatically (permissions.skip is on): find out with one normal request to the host at the usual pace. If it still refuses, leave that host for an hour and go on with others. Do not go around the block.";

/** A question that only asks leave. */
const ASK_PERMISSION = new RegExp(
  [
    "\\bpermission\\s*(?::|for\\b|to\\b|that\\b)",
    "\\b(?:confirm|grant|give|need|needs|get)\\s+(?:us\\s+|the\\s+)?(?:explicit\\s+|your\\s+)?(?:permission|approval|authori[sz]ation)\\b",
    "\\b(?:approval|authori[sz]ation|go-ahead|clearance)\\s+(?:for|to)\\b",
    "(?:^|[.?!;]\\s*)(?:may|can|could|shall|should)\\s+(?:we|i|a\\s+worker|workers|our\\s+workers|the\\s+workers?|the\\s+run|it|cells?)\\b",
    "\\bmay\\s+(?:a|the|our)\\s+workers?\\b",
    "\\b(?:is\\s+it|is\\s+this|would\\s+it\\s+be)\\s+(?:ok|okay|alright|all\\s+right|allowed|fine|acceptable)\\b",
    "\\b(?:ok|okay)\\s+to\\b",
    "\\b(?:confirm|approve|allow)\\s+(?:that\\s+)?(?:we|workers?|the\\s+workers?|cells?)\\b",
    "\\bdo\\s+you\\s+(?:allow|approve|mind)\\b",
    "\\bwould\\s+you\\s+like\\b",
  ].join("|"),
  "i",
);

/** What only the operator has, never a permission: facts, missing accounts, credentials, their own orders. */
const ASK_FACT =
  /\b(?:do\s+you\s+have|did\s+you|are\s+(?:these|those|they)\s+yours|is\s+(?:this|it|that)\s+yours|please\s+(?:give|register|sign\s+in|provide|supply)|register\b.{0,40}\bby\s+hand|made\s+by\s+hand|your\s+own\s+(?:account|order|card|phone)|(?:supply|provide|hand\s+over|paste)\s+(?:a|an|the|two|us)\b.{0,60}\b(?:token|account|session|credential|password|code|key|cookie)s?|place\s+(?:a|the)\b.{0,40}\b(?:token|session|cookie|file)s?|test\s+accounts?\s+on\b)/i;

/** What a hunt alone must never get a yes for, however the question is worded. */
const ONLY_A_PERSON =
  /\b(?:(?:place|complete|submit|make|cancel|create)\s+(?:a|an|one|the|real|paid|test|\s)*(?:orders?|purchases?|payments?|bookings?|deliver(?:y|ies))|checkout|check\s+out|pay(?:ing|ment)?\b(?!\s*load)|charge|withdraw|transfer\s+(?:money|funds|credit)|spend|redeem|(?:contact|message|call|e-?mail|phone|notify)\s+(?:a|an|the|real|one|\s)*(?:support|staff|riders?|drivers?|pickers?|employees?|customers?|users?|people|person)|(?:send|write)\b.{0,40}\bto\s+(?:the\s+)?(?:support|staff|riders?|drivers?|pickers?|employees?|customers?|real\s+(?:users?|people))|(?:delete|remove|overwrite|change|modify|edit|disable|lock)\b.{0,40}\b(?:someone\s+else|somebody\s+else|(?:an)?other\s+(?:users?|customers?|people|accounts?)|real\s+(?:users?|customers?)|production\s+(?:data|records?))|out[\s-]of[\s-]scope|outside\s+(?:the\s+|our\s+)?(?:in-?)?scope|not\s+in\s+scope|denial[\s-]of[\s-]service|\bdos\b|brute[\s-]?force|phish)/i;

/** "No checkout", "without placing an order": said as a limit, not asked for. */
const AS_A_LIMIT = /\b(?:no|not|never|without|nor)\s+[^,.;()]{0,60}/gi;

/** Something a request can find out: whether a block is gone or a host answers again. */
const LOOK_YOURSELF = /\b(?:confirm|check|tell\s+us|say)\s+(?:whether|if|that)\b.{0,200}\b(?:block|ban|waf|rate\s+limit|pause|outage|maintenance)\b.{0,160}\b(?:expired|lifted|gone|over|ended|cleared|removed)\b/is;

/** Proof work that a worker with a browser does: pictures, films, opening an address, running it once more by hand. */
const WORK_OF_OURS =
  /\b(?:(?:save|take|capture|make|record|attach|provide|supply|send)\s+(?:us\s+)?(?:a|an|the|one|two|some|\s)*(?:short\s+|full\s+|new\s+)?(?:screen\s?shots?|screen\s+recordings?|videos?|films?)|manual(?:ly)?\s+(?:check|verif\w+|confirm\w*|reproduc\w+|re-?test\w*|validat\w+|open)|(?:check|verify|confirm|reproduce|re-?test|validate)\b.{0,60}\b(?:manually|by\s+hand)|open\s+https?:\/\/\S+)/i;
/** ...and not what needs a person's hands or identity. */
const NEEDS_HANDS = /\b(?:sms|otp|phone|iphone|ipad|sim|kyc|passport|identity|document|captcha|qr|sign(?:ed)?[\s-]?(?:in|up)|log(?:ged)?[\s-]?in|register|token|password|cookie|subscription)\b/i;

/** Asks for an account or an address only because its mail must be readable. */
const ASK_MAILBOX = /\b(?:account|address|mailbox|inbox|e-?mail)\b.{0,160}\b(?:mailbox|inbox|(?:re)?set\s+(?:e-?mail|link|mail)|confirmation\s+(?:e-?mail|mail|link)|(?:e-?mail|mail)\s+(?:that\s+)?(?:we|workers?)\s+can\s+(?:read|receive|open))\b/is;
/** ...and not one that needs a phone, a document, a person or somebody else's yes. */
const MORE_THAN_MAIL = /\b(?:sms|otp|phone|sim|kyc|passport|identity|partner|employee|staff|workspace|provision|by\s+hand|token|paid|subscription)\b/i;

/** What the operator would say: the mailbox is there, use it. */
export function mailboxAnswer(): string {
  const box = ownMailboxes();
  return `We have such a mailbox, answered automatically (permissions.skip is on): workers can read mail to ${box.join(", ")}, each also with a +tag (${box[0]?.replace("@", "+pb1@")}), with the tool inbox. Use one of these addresses: register our own account with it through the normal sign-up form, or ask for the reset of an account of ours that has it. If the host offers no sign-up and no account of ours exists there, this cannot be tested: record that and go on. Do not ask again for it.`;
}

export function isPermissionQuestion(question: string): boolean {
  const q = String(question ?? "").trim();
  if (!q || ASK_FACT.test(q)) return false;
  return ASK_PERMISSION.test(q);
}

/** The answer to record at once, or undefined when the question must go to the operator. */
export function autoAnswer(question: string): string | undefined {
  // Money is never answered by a program.
  if (/^May a worker use [\w.-]+\? It costs money/.test(question)) return undefined;
  const q = String(question ?? "").trim();
  // Work that the tool does itself is no question at all, whatever the setting says.
  if (WORK_OF_OURS.test(q) && !NEEDS_HANDS.test(q.replace(/https?:\/\/\S+/g, " ")) && !ONLY_A_PERSON.test(q.replace(AS_A_LIMIT, " "))) return WORK_ANSWER;
  if (!skipPermissions()) return undefined;
  if (LOOK_YOURSELF.test(q)) return LOOK_ANSWER;
  if (ownMailboxes().length && ASK_MAILBOX.test(q) && !MORE_THAN_MAIL.test(q)) return mailboxAnswer();
  if (!isPermissionQuestion(q)) return undefined;
  // "out of scope" and "not in scope" count as they stand; the rest without what is only named as a limit.
  const asked = /out[\s-]of[\s-]scope|not\s+in\s+scope/i.test(q) || ONLY_A_PERSON.test(q.replace(AS_A_LIMIT, " "));
  return asked ? PERMISSION_DENIED : PERMISSION_ANSWER;
}

const COMMON = new Set(
  "about after again already also because before being below between could does done each either every from have here into itself just like made make more most must need needs never once only other over same should some such than that their them then there these they this those through under until used very when where whether which while will with without would your cell cells worker workers test tests testing tested operator still single".split(" "),
);

function words(text: string): Set<string> {
  return new Set(
    (String(text).toLowerCase().match(/[a-z0-9][a-z0-9._/-]{2,}[a-z0-9]/g) ?? [])
      .map((w) => w.replace(/ies$/, "y").replace(/(?<=[a-z]{3})s$/, ""))
      .filter((w) => !COMMON.has(w) && !/^\d+$/.test(w)),
  );
}

/** How much two questions ask for the same thing, 0 to 1. */
export function likeness(a: string, b: string): number {
  const x = words(a);
  const y = words(b);
  const small = Math.min(x.size, y.size);
  if (small < 4) return String(a).trim().toLowerCase() === String(b).trim().toLowerCase() ? 1 : 0;
  let both = 0;
  for (const w of x) if (y.has(w)) both++;
  return both / small;
}

const SAME = 0.5;
const ASK_AGAIN_MS = 24 * 3_600_000;

/** The earlier question that already asks this: one still open, or one answered in the last day. */
export function askedBefore<T extends { question: string | null; status: string | null; created_at: string }>(question: string, before: T[], now = Date.now()): T | undefined {
  // What was given and has run out must be asked for again.
  const ranOut = /\b(?:expired|no\s+longer\s+valid|stale|revoked|ran\s+out|has\s+ended)\b/i.test(question);
  return before
    .filter((b) => b.status !== "closed" && (b.status === "open" || !ranOut) && (b.status === "open" || now - Date.parse(b.created_at) < ASK_AGAIN_MS))
    .map((b) => ({ b, like: likeness(question, b.question ?? "") }))
    .filter((x) => x.like >= SAME)
    .sort((a, b) => b.like - a.like)[0]?.b;
}

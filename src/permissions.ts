import { skipPermissions } from "./settings.ts";

/**
 * Permission questions: the planner asks the operator "may workers do X on our own accounts?".
 *
 * With permissions.skip on (off by default; an operator turns it on so that a hunt runs on its own)
 * a permission question is answered yes at once and the operator sees no question. Every other
 * question still goes to the operator: a missing credential, an account that must be made by hand,
 * a fact only the operator knows. Those are never guessed.
 */
export const PERMISSION_ANSWER =
  "Yes — approved automatically: the run auto-approves permission questions (permissions.skip is on). Do it on our own accounts only, 5 to 10 requests per check, no checkout, order, payment, deletion of data we do not own, or anything outside the in-scope hosts.";

/** A question that only asks permission. */
const ASK_PERMISSION = new RegExp(
  [
    "\\bpermission\\s*:",
    "(?:^|[.?!]\\s*)(?:may|can|could|shall|should)\\s+(?:we|i|a\\s+worker|workers|our\\s+workers|the\\s+workers?|the\\s+run|it)\\b",
    "\\bmay\\s+(?:a|the|our)\\s+workers?\\b",
    "\\b(?:is\\s+it|is\\s+this)\\s+(?:ok|okay|alright|allowed|fine)\\b",
    "\\bdo\\s+you\\s+(?:allow|approve|mind)\\b",
    "\\bwould\\s+you\\s+like\\b",
  ].join("|"),
  "i",
);

/** What the operator is asked for, never for a permission: facts, missing accounts, credentials, their own orders. */
const ASK_FACT = /\b(?:do\s+you\s+have|did\s+you|are\s+(?:these|those|they)\s+yours|is\s+(?:this|it|that)\s+yours|please\s+(?:give|register|sign\s+in)|register\b.{0,40}\bby\s+hand|your\s+own\s+(?:account|order|card|phone))\b/i;

export function isPermissionQuestion(question: string): boolean {
  const q = String(question ?? "").trim();
  if (!q) return false;
  if (ASK_FACT.test(q)) return false;
  return ASK_PERMISSION.test(q);
}

/** The answer to record at once, or undefined when the question must go to the operator. */
export function autoAnswer(question: string): string | undefined {
  if (!skipPermissions()) return undefined;
  return isPermissionQuestion(question) ? PERMISSION_ANSWER : undefined;
}

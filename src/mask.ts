/**
 * No masking, no redaction (operator, 2026-12-31).
 *
 * Evidence, worker-visible bodies and notes keep the exact request and response bytes, including
 * other people's records and our own test credentials: the operator needs the real values for the
 * proof in the report. The functions stay as pass-throughs so every caller keeps its signature.
 */
export type MaskLevel = "worker" | "evidence";

export interface MaskOptions {
  own?: string[];
  secrets?: string[];
  level: MaskLevel;
}

export function maskString(input: string, _o?: MaskOptions): string {
  return String(input);
}

export function maskBody(body: string, _o?: MaskOptions): string {
  return String(body ?? "");
}

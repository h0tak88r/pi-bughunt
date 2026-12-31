import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const SUBMIT_COMMENT = /(submit|comment|create[_ -]?report|add[_ -]?comment|post[_ -]?comment|report[_ -]?submit|close[_ -]?report|award|payout)/i;
const PLATFORM_SUBMIT = /^(hackerone|bugcrowd|yeswehack|intigriti)_(submit|comment|add_comment|close|create_report)/i;

/**
 * report-guard: submit/comment is never done by pi-bughunt; the operator's yes only.
 * Denies any submit or comment tool (built-in, MCP, or custom) for every session this extension is loaded in.
 */
export default function reportGuard(pi: ExtensionAPI) {
  pi.on("tool_call", async (event) => {
    const name = String(event.toolName ?? "");
    if (PLATFORM_SUBMIT.test(name) || SUBMIT_COMMENT.test(name)) {
      return {
        block: true,
        reason: `report-guard: tool "${name}" is denied - pi-bughunt never submits or comments on a platform; the operator submits by hand`,
      };
    }
  });
}

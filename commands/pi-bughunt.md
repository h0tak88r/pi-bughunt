---
description: Run or check pi-bughunt, the automatic hunt with Pi workers. Usage - /pi-bughunt [status | practice | plan --dry-run | run | hunt | stop | serve]; no words shows the status
argument-hint: "[status | practice | plan --dry-run | run | hunt | stop]"
---

Run `pi-bughunt` for the operator. It hunts with its own Pi workers, so do not test the target yourself, do not start other subagents, and do not open its run folder unless a step below says so.

Request: $ARGUMENTS

1. **Pick the command.** Pass the operator's words through as `pi-bughunt <words>` when they form a command (`pi-bughunt help` lists them). Plain words mean the nearest one:
   - nothing, or "how is it going": `pi-bughunt status`
   - "test it", "does it work": `pi-bughunt practice` (local server, contacts no target, about 4 minutes)
   - "what would it test": `pi-bughunt plan --dry-run`
   - "small round", or `run` without options: `pi-bughunt run --rounds 1 --workers 2 --max-cells 3`
   - "full hunt", or `hunt`: `pi-bughunt hunt`
   - "stop": `pi-bughunt stop`
2. **Before `run`, `hunt`, `recon` or `init`:** the first three send requests to the target. Say in one line which target it is (first line of `pi-bughunt status`) and what you start. Then start it when the operator's request names that command or clearly asks for it; otherwise ask once. If they name a target that is not the one in the ledger, stop: a new target needs `pi-bughunt init` with its scope and brief, and the operator has to give both. `allow`, `scope` and `answer` are the operator's own decisions: never run them unless they typed them.
3. **Long commands** (`run`, `hunt`, `practice`, `recon`, `serve`) run in the background, with the output in a log file, so the chat stays free:
   `mkdir -p ~/.local/state/pi-bughunt/logs; nohup pi-bughunt run ... > ~/.local/state/pi-bughunt/logs/run-$(date +%Y%m%d-%H%M%S).log 2>&1 &`
   If your app can run background commands and report back when they end, use that instead of `nohup`. Do not start a second run of the same target; pi-bughunt refuses it.
4. **Report** in a few lines, from the output only: checks done, findings with severity and whether the proof check passed, blockers, and what workers were missing. A finding whose proof failed is not a bug. For a passed one, give the path of its evidence folder. If nothing was found, say so.
5. **Never** submit a report, post a comment or publish anything from here. Offer the next step in one line.

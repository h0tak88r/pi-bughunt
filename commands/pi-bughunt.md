---
description: Run or check pi-bughunt, the automatic hunt with Pi workers. Usage - /pi-bughunt [status | runs | questions | practice | plan --dry-run | run | hunt | stop | rm | serve] [--hunt NUMBER or NAME]; no words lists your hunts
argument-hint: "[status | runs | questions | practice | plan --dry-run | run | hunt | stop | rm] [--hunt NAME]"
---

Run `pi-bughunt` for the operator. It hunts with its own Pi workers, so do not test the target yourself, do not start other subagents, and do not open its run folder unless a step below says so.

Request: $ARGUMENTS

1. **Which hunt.** There can be several, each with its own config, ledger and rules. `pi-bughunt runs` ends with the list of all of them, numbered as on the terminal's home screen. Put `--hunt NAME` (or `--hunt NUMBER`) on every command that is about one hunt; it brings that program's header and limits with it. Prefer the name: numbers move up when a hunt is removed. Without `--hunt` a command works on the newest run of the default config, so never leave it out when the operator named a program or when more than one hunt exists.
2. **Pick the command.** Pass the operator's words through as `pi-bughunt <words>` when they form a command (`pi-bughunt help` lists them). Plain words mean the nearest one:
   - nothing, "what is running", "list": `pi-bughunt runs`
   - "how is NAME going": `pi-bughunt status --hunt NAME`
   - "what is it asking", "questions", "blockers": step 7
   - "test it", "does it work": `pi-bughunt practice` (local server, contacts no target, about 4 minutes)
   - "what would it test": `pi-bughunt plan --dry-run --hunt NAME`
   - "small round", or `run` without options: `pi-bughunt run --rounds 1 --workers 2 --max-cells 3 --hunt NAME`
   - "full hunt", or `hunt`: `pi-bughunt hunt --hunt NAME`
   - "stop": `pi-bughunt stop --hunt NAME`. Checks that already run finish first; until then the hunt is "stopping".
   - "remove", "delete": `pi-bughunt rm --hunt NAME`, only after the operator said yes to this one hunt. It deletes its results and evidence for good. It is refused while the hunt works; an idle one also needs `--force`.
3. **Before `run`, `hunt`, `recon` or `init`:** the first three send requests to the target. Say in one line which target it is and what you start. Then start it when the operator's request names that command or clearly asks for it; otherwise ask once. If they name a target that is in no list, stop: a new target needs `pi-bughunt init` with its scope and brief, and the operator has to give both. `allow`, `scope` and `answer` are the operator's own decisions: never run them unless they typed them.
4. **Long commands** (`run`, `hunt`, `practice`, `recon`, `serve`) get `--background`: `pi-bughunt hunt --hunt NAME --background`. It prints the process and its log file, and it goes on when this app closes. Do not use `nohup ... &` for them: some apps end everything they started when they close. Do not start a second run of the same target; pi-bughunt refuses it.
5. **Report** in a few lines, from the output only: checks done, findings with severity and whether the proof check passed, blockers, and what workers were missing. A finding whose proof failed is not a bug. For a passed one, give the path of its evidence folder. If nothing was found, say so.
6. **Never** submit a report, post a comment or publish anything from here. Offer the next step in one line.
7. **Questions from the planner.** `pi-bughunt questions` prints every open question of every hunt in full, each with the command that answers it. Put each one in this chat as its own bullet: the hunt, the id and the full text. Only the operator answers them: never call `pi-bughunt answer` unless they typed the answer. Always answer with `--hunt`, because question numbers repeat between hunts.

In the terminal (`pi-bughunt`) the operator has the same: the home screen lists the hunts, `/hunt-board 2` opens hunt 2 and switches to it, `/hunt-rm 2` removes it after asking, `/hunt-questions` and `/hunt-answer NUMBER the answer` are for the hunt on screen.

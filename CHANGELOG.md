# Changelog

## [Unreleased]

- Recon agent: after the plain recon a model (`models.recon`, else the worker's) searches AutoAR, runs recon tools and opens pages to fill gaps, tries a few read-only ideas of its own, then chooses the pages worth a check and marks junk. Scope and "a tool really showed it" are checked in code. `recon --no-agent` leaves it out.
- README: a diagram of the team.
- `mcp` tool: the MCP servers already configured in opencode and Claude Code, with their tools called as they are. `captcha` tool: 2captcha (GeeTest v4/v3, Turnstile, reCAPTCHA, hCaptcha) with a detector and token injection, plus a 2captcha stdio MCP server. `browser` takes `chrome: operator` to drive the operator's own Chrome through Interceptor, scope-checked on every page.
- `pi-bughunt runs` and `pi-bughunt rm`: list runs with their size, and remove a run's rows, run folder and evidence (`--run N`, `--stopped`, `--all`, `--force` for an active one).
- The operator's Chrome opens its tabs in a background window of its own (the group is moved there once, and the window id is remembered so later runs reuse it); `browser.background_window: false` keeps them in your window.
- Profiles: `pi-bughunt profile save|use|list|rm` saves sets of models and effort (`worker`, `planner`, `dreamer`, `effort`); `--profile NAME` or `PI_BUGHUNT_PROFILE` picks one for a single command.
- Sign-up can use the bare domain of a wildcard scope (`example.com` for `*.example.com`), where most sites keep the form. Only sign-up checks reach it, and never when the program excludes it.
- The hidden browser works on real targets: its block of everything outside the scope also cut Interceptor off, so only local practice targets had a browser.
- A stopped run whose last checks still finish is shown as "stopping" in the terminal, not as "hunting", and cannot be started again until they end.
- A hunt that used an MCP server ends its process when it is finished. The servers used to keep it alive.
- The home screen of `pi-bughunt` lists every hunt with its number, and `/hunt-rm 2` removes one after asking. `pi-bughunt rm` refuses while a process still works on the run.
- `/hunt-board 2` opens hunt 2 and switches the chat to it, `/hunt-board` alone lists all your hunts, also those of other configs in the same folder. `/hunt-run 2` only switches. Both take a name too. Switching brings its own ledger, header, user agent and browser command (`browser.interceptor`) with it.
- Command line: `--hunt NUMBER|NAME` picks a hunt of any config for every command, `questions` prints every open question of every hunt, and `--background` lets a long command outlive the app that started it. Checks that were cut off go back in the queue at the next start.
- The `/pi-bughunt` command for OpenCode and Claude Code knows all of this.
- The board says when nothing is hunting, and `s` starts the hunt from there.
- `signup.fallback_email`: a second address for sites that refuse the first.
- Recon takes a first look at live hosts that came without any page or route, so that they can be tested.
- `/hunt-new` asks four things: name, scope or scope CSV, policy, test accounts (optional).
- Without accounts a worker can sign up two through the normal form; code checks that each is signed in.
- Effort per agent (`effort.planner` and so on). Planner and dreamer now think at high, the validator and workers with scripts at medium.
- README: the chat's own tools do not ask before each request.

## [0.1.0] - 2026-12-31

First public version: planner, workers, validator and dreamer; terminal chat with a live board; sandboxed Python exploit scripts; blind XSS through AutoAR; scope, pace, proof and duplicate rules in code.

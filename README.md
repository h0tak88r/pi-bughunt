# pi-bughunt

A bug bounty hunting team for the [Pi coding agent](https://github.com/earendil-works/pi). You give it a program's scope. A planner picks the checks, workers test them, a validator tries to prove each result wrong, and a dreamer looks for ideas the others missed. The rules that keep you inside the program are in code, not in a prompt.

It never submits a report. You read the evidence and decide.

> Only for systems you may test: a bug bounty program, a disclosure policy that allows it, or your own lab. Read the program's rules before you start. You are responsible for what you run.

## The team

```mermaid
flowchart TD
  you["You<br/>scope, policy, accounts"] --> recon["Recon agent<br/>DeepSeek v4.1 Flash, effort medium"]
  recon --> planner["Planner<br/>Claude Opus 5.6, effort xhigh"]
  planner <--> questions["Questions<br/>you answer"]
  planner --> workers["4 workers<br/>DeepSeek v4.1 Flash, effort low<br/>medium with scripts"]
  workers -->|confirmed| validator["Validator<br/>DeepSeek v4.1 Flash, effort medium"]
  validator --> finding["Finding<br/>you review and submit"]
  workers -->|all answers| dreamer["Dreamer<br/>Claude Mythos 5.2, effort high"]
  dreamer -->|ideas, next round| planner
  classDef agent fill:#EEEDFE,stroke:#534AB7,color:#26215C
  classDef plain fill:#EFEFEF,stroke:#5E5E5E,color:#2C2C2C
  class recon,planner,workers,validator,dreamer agent
  class you,questions,finding plain
```

Purple is an AI agent, gray is you or plain code. The models are an example of a mixed setup: strong models plan and look for ideas, a cheap one does the many checks. You choose your own (see [Settings](#settings)). The validator uses the same model as the workers.

## Install

You need Node 22.19 or newer, [Pi](https://github.com/earendil-works/pi) with a model set up, and Python 3 for exploit scripts.

```bash
npm install -g github:h0tak88r/pi-bughunt
```

```bash
pi-bughunt selftest --offline
```

Inside Pi, for the `/hunt` commands in every session:

```bash
pi install git:github.com/h0tak88r/pi-bughunt
```

## Start

```bash
pi-bughunt
```

This opens the terminal chat. Its home screen lists all your hunts with a number:

```text
    1  example       stopped   0 running, 65 done, 23 waiting
 >  2  example-two   hunting   4 running, 12 done, 9 waiting     1 question for you
```

The chat works on one hunt at a time, marked with `>`. `/hunt-board 2` opens hunt 2 and switches the chat to it.

A program with rules of its own (another header or user agent) can have its own config next to `config.json`, for example `~/.config/pi-bughunt/example.json`, with its own `state_dir`. Without a `state_dir` the file is not listed. Its hunts are in the same list, and its settings hold as soon as you switch to one. `/hunt-new` always makes the run in the config you started with.

| Command | What it does |
| --- | --- |
| `/hunt-new` | asks for the program's name, scope (or the scope CSV), policy and, if you have them, test accounts; then looks for hosts |
| `/hunt` | shows the scope, asks once, starts the team in the background |
| `/hunt-board 2` | opens hunt 2 (without a number: the list of your hunts) with its live list of checks, findings and questions; `enter` opens one, `a` answers, `s` starts or stops |
| `/hunt-stop` | stops after the checks that run now; until they end the hunt is "stopping" |
| `/hunt-questions`, `/hunt-answer 8 yes` | what the planner needs from you, and your answer |
| `/hunt-rm 2` | removes hunt 2 with its results and evidence, after asking you; not while it hunts |
| `/hunt-run 2` | only switches the chat to hunt 2 |

You can also ask in your own words. Starting a hunt or recon asks you first. When you ask the chat to test something, its own tools send requests without asking again, within the scope, pace and caps below.

The same without the chat:

```bash
pi-bughunt init --target example --in-scope '*.example.com' --out-of-scope blog.example.com
```

```bash
pi-bughunt recon
```

```bash
pi-bughunt hunt --workers 4 --background
```

`--background` lets a long command go on when the terminal or app that started it closes, and prints where its output is. Checks that were cut off go back in the queue at the next start.

With more than one hunt, name the one you mean. `--hunt` takes a number or a name and works with every command:

```bash
pi-bughunt runs                        # ends with the list of all hunts
pi-bughunt status --hunt example
pi-bughunt questions                   # every open question of every hunt, in full
pi-bughunt answer 8 "yes" --hunt example
pi-bughunt stop --hunt example
```

Old runs are removed with their rows, run folder and evidence, never while a process works on them:

```bash
pi-bughunt rm --hunt example           # the newest run of that program
pi-bughunt rm --run 3                  # a stopped run; an active one needs --force
pi-bughunt rm --stopped                # every run that is not active
```

Models and effort can be saved as profiles, so one switch changes all agents:

```bash
pi-bughunt profile save deepseek worker=omp/deepseek/deepseek-v4.1-flash \
  planner=omp/deepseek/deepseek-v4.1-flash dreamer=omp/deepseek/deepseek-v4.1-flash
pi-bughunt profile use deepseek         # from now on; `profile use off` clears it
pi-bughunt --profile mix status         # one command with another profile
```

A profile wins only for the keys it sets: worker, planner, dreamer and effort. Everything else (header, AutoAR, the sign-up inbox) stays as it is. The `claude:<model>` entries still call the Claude Code command; `provider/model` entries run in Pi.

`pi-bughunt practice` runs real workers against a small server on your own machine with 4 bugs and 4 fakes. Use it to see whether your model is good enough. `pi-bughunt help` lists every command.

## What the workers can do

| Tool | Notes |
| --- | --- |
| `http` | every request and answer is saved as evidence |
| `browser` | a hidden Chrome per check, with proof that a script really ran (optional, see below); `chrome: operator` uses your own Chrome |
| `captcha` | 2captcha: see a captcha on the page, solve it (GeeTest v4/v3, Turnstile, reCAPTCHA v2/v3, hCaptcha) and put the token back |
| `mcp` | every MCP server you already have (opencode's and Claude Code's): list, tools, call |
| `script` | Python exploit scripts in a sandbox, when the planner allows it |
| `blind_xss` | a payload that reports back later, when you and the planner allow it (needs AutoAR) |
| `inbox`, `codec`, `files`, `skill`, `check_proof` | test mailbox, encodings and tokens, saved files, playbooks, the proof check |

### Exploit scripts

The planner decides per check whether a worker may write scripts and how many requests it gets, never more than you permit (`--scripts off` turns them off) and never more than 50.

A script has no network, cannot start programs and cannot read your files. Its only way out is `hunt.http()`, which goes through the same scope, pace, cap and evidence as every other request:

```python
import hunt
for n in range(8):
    r = hunt.http(f"https://app.example.com/items?sort=if(ascii(substr(version(),{n+1},1))>77,id,name)")
    print(n, r.status, len(r.text))
```

The sandbox is `sandbox-exec` on macOS and `bwrap` (bubblewrap) on Linux. Without one, scripts are off.

## Rules in code

- **Scope:** every request, redirect and page script is checked against the scope. Unknown hosts are refused.
- **Pace:** one request at a time per host, 2 seconds apart, shared by all workers. After two failures in a row the host is left alone for 30 minutes.
- **Other people's data:** at most 3 real ids that are not yours per check, and nothing that is not yours is changed.
- **Accounts:** the model writes `{{A.password}}`; the tool fills it in. Answers of the target are saved as they are, so a password or token that the target sends back is in the evidence. Keep that folder private.
- **Proof:** a finding counts only when the saved requests show it next to a control request. XSS must run in the target's own page.
- **Known bugs:** the same endpoint with the same kind of bug is marked as a duplicate.

These rules lower the risk; they do not replace the program's policy. A test can still have side effects, and a model can still be wrong.

## Your accounts

Two accounts of your own are needed for most access control bugs. Put them in a file and pass it with `--accounts`:

```json
{ "accounts": { "A": { "portal": "https://app.example.com", "login": "a@you.example", "password": "..." }, "B": { "portal": "https://app.example.com", "login": "b@you.example", "password": "..." } } }
```

## Settings

`~/.config/pi-bughunt/config.json`, or `pi-bughunt config set NAME VALUE`. All of them are optional.

| Name | Meaning |
| --- | --- |
| `header.name`, `header.value` | header on every request, so the program knows it is you (default `X-Bug-Bounty: pi-bughunt`) |
| `models.worker` | `provider/model` from Pi; without it Pi's default model |
| `models.recon` | model of the recon agent, `provider/model` from Pi; without it the worker's |
| `models.planner`, `models.dreamer` | tried in order; `claude:<model>` uses the Claude Code command |
| `profile`, `profiles` | the profile in use and the saved ones (`pi-bughunt profile ...`); `PI_BUGHUNT_PROFILE` or `--profile NAME` overrides for one command |
| `effort.recon`, `effort.planner`, `effort.dreamer`, `effort.validator`, `effort.worker`, `effort.script_worker`, `effort.chat` | how hard each agent thinks: `off`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max`. Defaults: planner and dreamer `high`, recon, validator and workers with scripts `medium`, other workers `low`, the chat as in Pi. Some providers ignore it |
| `signup.email`, `signup.mail_command` | when you give no accounts, a worker signs up two (`you+tag@…`) if the policy allows it. `mail_command` starts a Google Workspace MCP server that reads the confirmation mail |
| `skills_dirs` | folders with your own hunting skills; they replace the built-in playbook of the same name |
| `mcp.files`, `mcp.allow`, `mcp.deny` | extra MCP config files (the defaults are `~/.config/opencode/opencode.json` and `~/.claude.json`) and which servers the `mcp` tool may use; `{file:~/path}` values are read at call time |
| `captcha.api_key`, `captcha.api_key_file` | the 2captcha key; without them it is read from `TWOCAPTCHA_API_KEY` or `~/.config/opencode/secrets/TWOCAPTCHA_API_KEY` |
| `browser.interceptor` | another path for the `interceptor` command, for example a wrapper that a program's rules need |
| `browser.chrome`, `browser.operator_context`, `browser.background_window` | `hidden` (default) or `operator` for your own Chrome through Interceptor; the context id to use (default: the first connected one); `false` keeps the tabs in the operator's window instead of moving them to a background one |
| `autoar.url`, `autoar.token_file` | an [AutoAR](https://github.com/h0tak88r/AutoAR) server for recon data, known bugs and blind XSS |
| `recon.ssh`, `recon.ssh_key` | run subfinder, httpx, katana and waybackurls on another machine |
| `discord_webhook` | messages about questions and findings |
| `state_dir` | where the ledger and evidence are kept (default `~/.local/state/pi-bughunt`) |

Recon uses AutoAR when it is set, else subfinder and its friends when they are installed, else one request to each host you name. Then the recon agent looks at the result: it searches AutoAR (read only), runs a recon tool or opens a page where data is thin, tries a few reading requests of its own (at most 40), passes on what was odd, chooses the pages worth a check with the bug classes that fit, and leaves static files out. Code checks the scope of every host it names and throws away any page that no tool showed. `pi-bughunt recon --no-agent` leaves it out.

The `browser` tool needs [Interceptor](https://github.com/Hacker-Valley-Media/Interceptor) and Chrome for Testing, and works on macOS. Without it the other tools still work, but XSS cannot be proven.

With `chrome: operator` (or `browser.chrome` in the settings) the browser tool drives your own Chrome instead, through the Interceptor context you have open. Its tabs stay in their own group, which moves into a background window of its own (`interceptor window new`) so nothing covers your tabs; every page is checked against the scope before a script or a captcha runs on it. Use it for a page the hidden browser cannot get through (a bot check, a captcha that never loads) and for the `captcha` tool when the widget is there. A sign-up worker solves a captcha with the `captcha` tool and tries the operator's Chrome before it gives up.

## From OpenCode or Claude Code

[`commands/pi-bughunt.md`](commands/pi-bughunt.md) is a `/pi-bughunt` command for both. Link it from a checkout of this repository:

```bash
ln -s "$PWD/commands/pi-bughunt.md" ~/.claude/commands/pi-bughunt.md
```

```bash
ln -s "$PWD/commands/pi-bughunt.md" ~/.config/opencode/commands/pi-bughunt.md
```

Then `/pi-bughunt` lists your hunts, `/pi-bughunt status --hunt example` reads one, and `/pi-bughunt questions` shows what waits for you.

## Limits

- Cost and quality depend on your model. Try `practice` first.
- No real race conditions and no request smuggling: requests go out one at a time and well-formed.
- No device for mobile applications.
- Pi packages run with your user's rights. Read the code before you install one, this one too.

## Development

```bash
npm test
```

runs the checks that need no model and contact no target. MIT license.

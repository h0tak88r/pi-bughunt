# pi-bughunt

A bug bounty hunting team for the [Pi coding agent](https://github.com/earendil-works/pi). You give it a program's scope. A planner picks the checks, workers test them, a validator tries to prove each result wrong, and a dreamer looks for ideas the others missed. The rules that keep you inside the program are in code, not in a prompt.

It never submits a report. You read the evidence and decide.

> Only for systems you may test: a bug bounty program, a disclosure policy that allows it, or your own lab. Read the program's rules before you start. You are responsible for what you run.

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

This opens the terminal chat.

| Command | What it does |
| --- | --- |
| `/hunt-new` | asks for the program's name, scope and your test accounts, then looks for hosts |
| `/hunt` | shows the scope, asks once, starts the team in the background |
| `/hunt-board` | live list of checks, findings and questions; `enter` opens one, `a` answers, `s` stops |
| `/hunt-stop` | stops after the checks that run now |
| `/hunt-run 2` | changes to another run |

You can also ask in your own words. Starting a hunt or recon asks you first. When you ask the chat to test something, its own tools send requests without asking again, within the scope, pace and caps below.

The same without the chat:

```bash
pi-bughunt init --target example --in-scope '*.example.com' --out-of-scope blog.example.com
```

```bash
pi-bughunt recon
```

```bash
pi-bughunt hunt --workers 4
```

`pi-bughunt practice` runs real workers against a small server on your own machine with 4 bugs and 4 fakes. Use it to see whether your model is good enough. `pi-bughunt help` lists every command.

## What the workers can do

| Tool | Notes |
| --- | --- |
| `http` | every request and answer is saved as evidence |
| `browser` | a hidden Chrome per check, with proof that a script really ran (optional, see below) |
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
| `models.planner`, `models.dreamer` | tried in order; `claude:<model>` uses the Claude Code command |
| `effort.planner`, `effort.dreamer`, `effort.validator`, `effort.worker`, `effort.script_worker`, `effort.chat` | how hard each agent thinks: `off`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max`. Defaults: planner and dreamer `high`, validator and workers with scripts `medium`, other workers `low`, the chat as in Pi. Some providers ignore it |
| `skills_dirs` | folders with your own hunting skills; they replace the built-in playbook of the same name |
| `autoar.url`, `autoar.token_file` | an [AutoAR](https://github.com/h0tak88r/AutoAR) server for recon data, known bugs and blind XSS |
| `recon.ssh`, `recon.ssh_key` | run subfinder, httpx, katana and waybackurls on another machine |
| `discord_webhook` | messages about questions and findings |
| `state_dir` | where the ledger and evidence are kept (default `~/.local/state/pi-bughunt`) |

Recon uses AutoAR when it is set, else subfinder and its friends when they are installed, else one request to each host you name.

The `browser` tool needs [Interceptor](https://github.com/Hacker-Valley-Media/Interceptor) and Chrome for Testing, and works on macOS. Without it the other tools still work, but XSS cannot be proven.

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

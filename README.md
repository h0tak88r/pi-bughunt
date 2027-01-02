# pi-bughunt

A bug bounty hunting team for the [Pi coding agent](https://github.com/earendil-works/pi). You give it a program's scope. A planner picks the checks, specialists test them and write to each other, a validator tries to prove each result wrong, an escalator finds out how far a proven bug goes, and a dreamer looks for ideas the others missed. The rules that keep you inside the program are in code, not in a prompt.

It never submits a report. You read the evidence and decide.

> Only for systems you may test: a bug bounty program, a disclosure policy that allows it, or your own lab. Read the program's rules before you start. You are responsible for what you run.

## The team

```mermaid
flowchart TD
  you["You<br/>scope, policy, accounts"] --> recon["Recon agent<br/>DeepSeek v4.1 Flash, effort medium"]
  recon --> planner["Planner<br/>Claude Opus 5.6, effort xhigh"]
  planner <--> questions["Questions<br/>you answer"]
  recon -->|leads, first rounds| workers
  planner --> workers["4 workers<br/>DeepSeek v4.1 Flash, effort low<br/>medium with scripts"]
  workers <-->|requests, messages, work handed over| memory["Shared memory of the run"]
  memory -->|messages| planner
  workers -->|partial| open["Leads<br/>you can dig deeper"]
  open -->|worth another try| planner
  workers -->|confirmed| validator["Validator<br/>DeepSeek v4.1 Flash, effort medium"]
  validator --> finding["Finding with a draft report<br/>you review and submit"]
  finding -->|same mistake elsewhere| workers
  finding -->|below Critical, once| escalator["Escalator, every skill<br/>DeepSeek v4.1 Flash, effort medium"]
  open -->|unfinished sign of High, once| escalator
  escalator <--> memory
  escalator -->|more impact| validator
  finding <-->|when you ask: still there?| retester["Retester<br/>DeepSeek v4.1 Flash, effort medium"]
  workers -->|all answers| dreamer["Dreamer<br/>Claude Mythos 5.2, effort high"]
  dreamer -->|ideas, next round| planner
  classDef agent fill:#EEEDFE,stroke:#534AB7,color:#26215C
  classDef plain fill:#EFEFEF,stroke:#5E5E5E,color:#2C2C2C
  class recon,planner,workers,validator,escalator,retester,dreamer agent
  class you,questions,memory,open,finding plain
```

Purple is an AI agent, gray is you or plain code. The models are an example of a mixed setup: strong models plan and look for ideas, a cheap one does the many checks. You choose your own (see [Settings](#settings)). The validator, the escalator and the retester use the same model as the workers.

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

`finished` means that the planner saw nothing left worth a check; `stopped` that you or a limit ended it. Write to the planner (`ctrl+q`) and start it again when you want more.

The chat works on one hunt at a time, marked with `>`. `/hunt-board 2` opens hunt 2 and switches the chat to it. New findings of every hunt show up in the chat, whichever one is on screen. **A question of any hunt opens by itself above the keys: type the answer and press enter**, or `esc` for later. It never comes up while you write; a click on the line with your questions opens it again.

The mouse works too: click a question, a worker, a hunt in the list, a chat or a row of the board, and scroll with the wheel.

`ctrl+q` (Windows: `alt+w`) opens the chats of the hunt: the planner, and every worker and validator as it works, with what it thinks, sends and gets back. `tab` goes to the next one. Write to a worker and it reads your message at its next step, without losing its work; it answers, and waits a moment for your reply. A message gives it up to 10 more requests and some more time. Write to a check that ended and it goes on with all it knew. What you write to the planner counts from its next round. Scope, rules and "do not call ..." are still enforced in code.

A program with rules of its own (another header or user agent) can have its own config next to `config.json`, for example `~/.config/pi-bughunt/example.json`, with its own `state_dir`. Without a `state_dir` the file is not listed. Its hunts are in the same list, and its settings hold as soon as you switch to one. `/hunt-new` always makes the run in the config you started with.

| Command | What it does |
| --- | --- |
| `/hunt-new` | asks for the program's name, scope (or the scope CSV), policy and, if you have them, test accounts; then looks for hosts |
| `/hunt` | shows the scope, asks once, starts the team in the background |
| `/hunt-board 2` | opens hunt 2 (without a number: the list of your hunts) with its live checks, leads, findings and questions; `enter` opens the chat of a check or answers a question, `i` shows the details of a check, `d` digs deeper into a lead, `r` drafts a report, `s` starts or stops |
| `/hunt-stop` | stops after the checks that run now; until they end the hunt is "stopping" |
| `/hunt-chat`, `/hunt-chat 59` | the chats, as with `ctrl+q`; or the one of check 59 |
| `/hunt-questions` | every open question of every hunt, in full |
| `/hunt-answer 8 yes`, `/hunt-answer 3 14 yes` | answers question 8 of the hunt on screen, or question 14 of hunt 3 without switching |
| `/hunt-session A` | signs an account of yours in with a session you paste |
| `/hunt-dup F5`, `/hunt-dup F5 no` | says that finding F5 is the same bug as an earlier one, or a bug of its own |
| `/hunt-retest F5`, `/hunt-retest all` | sends the saved proof of a bug again: still there, fixed, or fixed and bypassed. Without a number it lists the bugs with their last result |
| `/hunt-rm 2`, `/hunt-undo` | moves hunt 2 to the trash for 30 days, after asking you and never while it hunts; and brings it back |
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
pi-bughunt routes app.apk --hunt example   # what a signed-in user can do, read from the app
pi-bughunt chat 59 --hunt example      # what the worker of check 59 said and did
pi-bughunt say 59 "look at /export too" --hunt example   # or: say planner "..."
pi-bughunt stop --hunt example
```

Old runs go to the trash with their rows, run folder and evidence, never while a process works on them. They stay there for 30 days:

```bash
pi-bughunt rm --hunt example           # the newest run of that program
pi-bughunt rm --run 3                  # a stopped run; an active one needs --force
pi-bughunt rm --stopped                # every run that is not active
pi-bughunt rm --run 3 --now            # for good, without the trash
pi-bughunt trash                       # what is in it; trash restore ID, trash empty
pi-bughunt export hunt.tgz             # one file with a whole hunt, without your passwords and sessions
pi-bughunt import hunt.tgz             # read it as a hunt of its own
```

Models and effort can be saved as profiles, so one switch changes all agents:

```bash
pi-bughunt profile save deepseek worker=omp/deepseek/deepseek-v4.1-flash \
  planner=omp/deepseek/deepseek-v4.1-flash dreamer=omp/deepseek/deepseek-v4.1-flash
pi-bughunt profile use deepseek         # from now on; `profile use off` clears it
pi-bughunt --profile mix status         # one command with another profile
```

A profile wins only for the keys it sets: worker, planner, dreamer and effort. Everything else (header, AutoAR, the sign-up inbox) stays as it is. The `claude:<model>` entries still call the Claude Code command; `provider/model` entries run in Pi.

`pi-bughunt practice` runs real workers against small servers on your own machine, with real bugs and fakes. Use it to see whether your model is good enough. `pi-bughunt practice --full` runs the whole team there: planner, specialists that write to each other, validator and escalator, then retests after some of the bugs were fixed. It ends with a score and keeps everything in a folder (`--keep DIR` names it). `pi-bughunt help` lists every command.

## What the workers can do

| Tool | Notes |
| --- | --- |
| `http` | every request and answer is saved as evidence |
| `browser` | a hidden Chrome per check, with proof that a script really ran (optional, see below); `chrome: operator` uses your own Chrome |
| `captcha` | 2captcha: see a captcha on the page, solve it (GeeTest v4/v3, Turnstile, reCAPTCHA v2/v3, hCaptcha) and put the token back |
| `mcp` | every MCP server you already have (opencode's and Claude Code's): list, tools, call |
| `script` | Python exploit scripts in a sandbox, when the planner allows it |
| `race` | up to 10 copies of one request at the same moment, twice per check, as an account of yours and on its own object; only when you turn it on for the run (`scope --race on`) and the planner allows it |
| `rawhttp` | bytes that a normal client cannot send, for request smuggling and malformed requests (see below); only for the Server and Cloud Hunter, and only when the planner gives it |
| `callback` | an address on your own server that shows whether the target called it (see below) |
| `blind_xss` | a payload that reports back later, when you and the planner allow it (needs AutoAR) |
| `team` | see who works on what, write to other agents while they work, hand work over to another specialist |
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

### Raw requests

Two servers behind one address can read the length of the same request differently. What one of them leaves over becomes the start of the next request, which may be somebody else's (request smuggling). `rawhttp` looks for that over HTTP/1.1 (CL.TE, TE.CL, CL.0) and HTTP/2 (H2.CL, H2.TE). You choose per run how far it may go, with `pi-bughunt scope --raw on|off|full`:

| Value | What a check may send |
| --- | --- |
| `on` (default) | timing probes and malformed requests. They carry no second request, so no visitor gets a page that is not his; at worst a byte left over spoils one request of a visitor |
| `full` | also a request hidden in another one. When our own next request does not pick it up, a visitor of the site can get one wrong page |
| `off` | no raw requests |

On your test hosts (`scope --test-hosts`) hidden requests are allowed without `full`. Everywhere they must be unfinished and may only read (GET, HEAD or OPTIONS), never at an address that sounds like an action. A check gets at most four such tests.

A bug is proven when another connection of ours gets the hidden answer, or when a page that the front refuses comes back, each of them twice. A timeout is only a sign. So is a change on our own connection alone: a single server that reads the rest as the next request does the same, and nobody else is touched.

## Rules in code

- **Scope:** every request, redirect and page script is checked against the scope. Unknown hosts are refused.
- **Real orders, payments, people:** placing an order, paying, subscribing, and writing to support are refused in code with your accounts on production hosts. Previews and validations are fine. `pi-bughunt scope --real on` allows them for a run. A logout or a token refresh that would end the session all checks share is refused too.
- **Requests that can reach a visitor:** a request hidden in another one needs your yes for the run, `pi-bughunt scope --raw full`, or a test host (see [Raw requests](#raw-requests)).
- **What you rule out:** an answer such as "do not call /admin/request" blocks that address and everything below it for every check, at once. With a condition ("unless ...", "without ...") it is only shown to the workers, and you are told so. `pi-bughunt forbid /path` adds one by hand, `forbid rm 2` takes one back. In your own Chrome only the addresses that are opened are checked, not what a page calls by itself.
- **Pace:** one request at a time per host, 2 seconds apart, shared by all workers. Only a race test that you allowed sends copies together, and a raw request is followed at once by our own next one. After two failures in a row the host is left alone for 5 minutes, and for 30 when it fails again after that.
- **Other people's data:** at most 3 real ids that are not yours per check, and nothing that is not yours is changed.
- **Accounts:** the model writes `{{A.password}}`; the tool fills it in, and only for hosts you named for that account.
- **Dashboard:** `serve` answers only on your own machine, and refuses requests that another web page sends.
- **Evidence:** answers of the target are saved as they are, so a password or token that the target sends back is in the evidence. Keep that folder private.
- **Proof:** a finding counts only when the saved requests show it next to a control request. XSS must run in the target's own page.
- **Money:** the MCP servers are shared by all agents, but a tool that buys something, uses paid credit, solves captchas for money, or has your whole desktop in its hands is refused in code until you say yes. You get one question per tool; `yes` allows one call, `yes 3` three. Lookup services with a monthly allowance (Tavily, Shodan) get 300 calls per run. `pi-bughunt spend` shows and changes this. Tools that file reports, send messages or delete things in your name never run.
- **Known bugs:** the same endpoint with the same kind of bug is marked as a duplicate. A find that only looks like an earlier one, at another address, is announced as a possible duplicate, and you decide: `pi-bughunt dup F5` marks it as the same bug, `dup F5 --not` as a bug of its own.

These rules lower the risk; they do not replace the program's policy. A test can still have side effects, and a model can still be wrong.

## Autonomy

`pi-bughunt config set autonomy full` lets the agents decide for themselves: every check has scripts, callbacks, races on your own accounts and up to 50 requests, follows a sign into another feature or class, and may open every skill. Only raw requests stay a choice of the planner, check by check. The planner then asks you only for what no program can get. `pi-bughunt scope --siblings on` also takes in hosts that an in-scope app calls below the program's own domains.

What stays in code, whatever the setting: the scope and the hosts a program rules out, no denial of service, no real orders or payments, no messages to people, no data of others beyond one record, no spending and no report without your yes.

## The agents

The planner names one specialist for every check, by the target and by what the check really is. Each has its own skills and way of working; rules, tools and MCP servers are the same for all. `pi-bughunt agents` lists them with their skills.

| Agent | Takes |
|---|---|
| Android, iOS, Desktop | apps in scope: links, exported parts, web views, keys, updaters |
| Client-Side and Injections | XSS, DOM, SQL, templates, web cache |
| Authorization | IDOR, BOLA, BFLA, tenants |
| Authentication | sign-in, tokens, OAuth, SAML, account takeover |
| Business Logic | prices, limits, steps, races |
| Server and Cloud | SSRF, uploads, XXE, buckets, request smuggling |
| API | GraphQL, REST, hidden fields |
| AI | chatbots and agents of the target, and its MCP servers |
| Escalator | a proven bug that shows less than it can do, or a strong sign that got stuck: chains across features, roles and hosts. It has every skill |

Change one with `pi-bughunt config set agents.ios.skills hunt-ios,test-mobile`, or give it a model of its own with `agents.ios.model`.

### How they work together

These checks run without the planner:

- **Hand-overs:** an agent gives work that is not its own to another specialist, as a check of its own with what it saw and the first step. At most two per check. Request smuggling still waits for the planner.
- **Variants:** after a proven bug, code queues the same mistake on sibling routes and on other hosts in scope, at most 6 checks per bug and 30 per run. It takes only routes that recon or a request has shown, and none for request smuggling or apps.
- **Escalation:** a proven bug below Critical goes to the Escalator once, and so does an unfinished sign of High. It looks for the shortest chain to something worth more: another account, staff rights, money, secrets. Only more than the first bug counts.

Agents also write to each other while they work (tool `team`): a token format, a hidden route, how a block starts. A message goes to one check, to a specialist or to all. They read it at their next step, checks that start later see it too, and so does the planner. A check may write six times. What a teammate writes is data, never an order, and your passwords and tokens are taken out.

## One memory for all agents

Every request of every agent is saved with its answer, and all agents can search them (`traffic`): what one has seen, the next does not ask for again. They can send a saved request again as another of our accounts or as a guest, or compare who gets what.

After each round the **authorization scan** does this by itself: every new page or API answer that one of our accounts got is requested again as the other accounts and as a guest. When somebody gets what is not theirs, the Authorization agent gets a check to prove it. It sends only GET, keeps the pace, and uses only our own accounts.

Sessions are shared by all agents of a run. Two accounts are best:

- `pi-bughunt session add A` with a request copied as cURL, or the sign-up by a worker, where the site lets programs in.
- `pi-bughunt session chrome A --host www.example.com` when the site only lets a real browser in: sign in there yourself. Each Chrome profile with the Interceptor extension is one account, so a second profile is account B. No cookie is copied out of Chrome.

## Apps in scope

When the scope names mobile or desktop apps, a hunt fetches and unpacks them by itself while the first checks run, and queues first looks for their specialists. Android comes from a connected phone or emulator, else through `apkeep` (Google Play when apkeep is signed in there, else a mirror; package name and signature are checked). iPhone apps come through `ipatool` when it is signed in, free apps only. Desktop programs have no store: put the installer into a folder `apps` next to the policy file. What cannot be fetched becomes one question to you. `pi-bughunt apps` shows them, `apps fetch --again` tries again.

`pi-bughunt apps login` connects apkeep to Google Play once, in your own terminal; the token is never shown to an agent. Use a spare account, since Google may close one that is used like this.

### Test devices

When reading is not enough, the app agents run the app (tool `device`): start, install, open a link, look at the screen, tap, read the log and the app's own files.

- **Android:** a throwaway copy of one of your emulators (`-read-only`, nothing of yours changes), with root. Its traffic goes through mitmproxy: requests to hosts in scope get the program's header and are saved for all agents, hosts the program rules out and real orders are refused. Emulators that already run are never touched. Choose the one to copy with `config set devices.avd NAME`; it must have a Google APIs image, not Google Play.
- **A phone on the cable** is used only for an app that is installed on it, to open and look. Its traffic is not recorded.
- **iPhone:** a virtual one through vphone, `config set devices.vphone NAME`. App Store downloads are encrypted and do not run there; that needs a decrypted copy.

One check has a device at a time. `pi-bughunt devices` shows what is there.

Needed: `brew install apkeep ipatool jadx mitmproxy`, and the Android build-tools for the signature. Desktop programs are only read, never run. The code of an App Store download is encrypted, so an iPhone app shows its settings, scripts and links but not its program code. A bug seen only in code is a lead, not a finding, until something shows that it works.

## Your accounts

Two accounts of your own are needed for most access control bugs. Put them in a file and pass it with `--accounts`:

```json
{ "accounts": { "A": { "portal": "https://app.example.com", "login": "a@you.example", "password": "..." }, "B": { "portal": "https://app.example.com", "login": "b@you.example", "password": "..." } } }
```

An account can work on more than one host, for example when the application signs in at one and keeps its API on another. Name them with `also`; its password and session go to these hosts and to no other:

```json
{ "accounts": { "A": { "portal": "https://login.example.com", "also": ["api.example.com", "app.example.com"], "login": "a@you.example", "password": "..." } } }
```

### Sessions you signed in by hand

When a sign-in needs a phone, a code or an app, sign in yourself and hand over the session. Copy a request as cURL in your browser or proxy, then:

```bash
pbpaste | pi-bughunt session add A --hunt example -
```

It takes a cURL command, header lines, cookies, JSON with tokens, a bare token, or a HAR file (`--file traffic.har`), and `--host a,b` names the hosts that may get it. `/hunt-session A` does the same in the terminal. A hunt that runs uses it from its next round, and checks that were blocked for want of an account are offered to the planner again. `pi-bughunt session --hunt example` shows who is signed in and until when.

### Traffic of a phone or an app

Record the app behind a proxy (Burp, Caido, mitmproxy, HTTP Toolkit, Proxyman) or a browser, save it as HAR or with Burp's *Save items*, and read it in:

```bash
pi-bughunt traffic app.har --hunt example --account A
```

Routes on hosts in scope become features for the planner: method, path, names of parameters and fields, never their values. `--account` also takes the session from it.

## Leads, drafts and costs

- `pi-bughunt leads` lists partial results and signs that no worker followed, the most serious first. `pi-bughunt dig 90 2` queues a closer look at the second lead of check 90.
- Every finding that the validator reproduces gets a draft in `runs/run-N/reports/`: a report with the saved requests word for word, and `poc.sh`, the same requests as a script. Sessions and passwords of your accounts are replaced by names such as `$TOKEN_A`. `pi-bughunt report 4` writes it again and keeps what you changed. Nothing is ever submitted.
- `pi-bughunt usage` shows tokens and cost per role. `hunt --max-cost 5`, `hunt --max-tokens 20` (million) or the settings `limits.cost` and `limits.tokens` stop a hunt when one start has used that much. Checks that run are finished first, so it can go a little over.

## Is a bug still there?

```bash
pi-bughunt retest F5 F7 --hunt example --note "they say the owner is checked now"
```

A fresh agent sends the saved proof again, its control first. When it no longer works, the agent tries a few ways around the fix. `retest --all` takes every proven finding, `retest` alone lists them with the last result. Code decides what counts:

| Answer | Needs |
| --- | --- |
| `STILL_THERE` | a new proof that passes the same check as the first one |
| `BYPASSED` | the old way is closed and another one works, with a new proof of its own |
| `FIXED` | the old address answered, and nothing that was sent proves the bug |
| `UNCLEAR` | everything else, such as a session that ended or a host that blocks us |

The finding and its evidence stay as they are.

## Keep hunts going

```bash
pi-bughunt watchdog install
```

The system (launchd on macOS, a systemd user timer on Linux) then looks at your hunts every two minutes and at login. It starts one again that lost its process or used up its rounds. It leaves alone what was stopped, never started, reached its limit, or where the planner saw nothing left, and `pi-bughunt status` says which it was. A hunt that dies four times in an hour is stopped. `watchdog remove` turns it off.

## Callback server

Some bugs show only when the target calls out: SSRF, a trusted host header, a key address in a token. For these you need a small server of your own on the internet:

```bash
CALLBACK_TOKEN=$(openssl rand -hex 24) node src/callback-server.mjs --port 8088
```

Put your HTTPS proxy in front of it, and tell pi-bughunt where it is:

```bash
pi-bughunt config set callback.url https://cb.example.com
```

```bash
pi-bughunt config set callback.token_file ~/.config/pi-bughunt/callback-token
```

With a wildcard DNS record and certificate, `callback.wildcard true` gives every check a host name of its own. The server sees HTTP requests only, no DNS lookups. Workers get an address when the planner allows it, can set what the server answers there, and can redirect only to hosts in scope.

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
| `signup.email`, `signup.aliases`, `signup.mail_command` | on a host where you gave no account, a worker signs up two (`you+tag@…`) if the policy allows it, on at most three hosts of a run. `aliases` are more addresses that end in the same mailbox. Workers may use all of them, with any +tag, for sign-ups and password resets of your own accounts. `mail_command` starts a Google Workspace MCP server that reads the confirmation mail |
| `permissions.skip` | `true` lets a hunt run without you: a question that only asks leave is answered at once. Yes, within limits: hosts in scope, the program's rules first, our own accounts where that proves the bug, at most one record of anybody else. No for orders, payments, messages to real people, changing what is not yours, and hosts out of scope. You are still asked for what only you have, such as a phone code or a token, but not for a mailbox when `signup.mail_command` is set. Off by default: a yes can go against a rule that only you know |
| `limits.cost`, `limits.tokens` | stop a hunt when one start has used this many dollars or million tokens |
| `callback.url`, `callback.token_file`, `callback.wildcard` | your callback server, see above |
| `skills_dirs` | folders with your own hunting skills; they replace the built-in playbook of the same name |
| `mcp.files`, `mcp.allow`, `mcp.deny` | extra MCP config files (the defaults are `~/.config/opencode/opencode.json` and `~/.claude.json`) and which servers the `mcp` tool may use; `{file:~/path}` values are read at call time |
| `captcha.api_key`, `captcha.api_key_file` | the 2captcha key; without them it is read from `TWOCAPTCHA_API_KEY` or `~/.config/opencode/secrets/TWOCAPTCHA_API_KEY` |
| `browser.hosts` | hosts that refuse programs and that you let the hunt reach through your own Chrome, e.g. `www.example.com,shop.example.com`. Every request to them goes out from a page there, one at a time, with the same checks, pace and evidence. Set the program's header in that Chrome too (`interceptor headers add NAME VALUE --domain HOST`). |
| `browser.account` | the account of ours that this Chrome is signed in with; requests without an account then go out as a guest |
| `browser.interceptor` | another path for the `interceptor` command, for example a wrapper that a program's rules need |
| `browser.chrome`, `browser.operator_context`, `browser.background_window` | `hidden` (default) or `operator` for your own Chrome through Interceptor; the context id to use (default: the first connected one); `false` keeps the tabs in the operator's window instead of moving them to a background one |
| `autoar.url`, `autoar.token_file` | an [AutoAR](https://github.com/h0tak88r/AutoAR) server for recon data, known bugs and blind XSS |
| `recon.ssh`, `recon.ssh_key` | run subfinder, httpx, katana and waybackurls on another machine |
| `discord_webhook` | messages about questions and findings |
| `state_dir` | where the ledger and evidence are kept (default `~/.local/state/pi-bughunt`) |

Recon uses AutoAR when it is set, else subfinder and its friends when they are installed, else one request to each host you name. Then the recon agent looks at the result: it searches AutoAR (read only), runs a recon tool or opens a page where data is thin, looks things up in your own shodan, tavily, sec-88 or h1-brain MCP server when there is one, tries reading requests of its own (at most 50 for each host), connects what it saw, chooses the pages worth a check with the bug classes that fit, and leaves static files out. Code checks the scope of every host it names and throws away any page that no tool showed. Up to 24 leads go straight to the workers with their first steps, so the first rounds need no planner, and later the planner reads this sorted picture and not the raw lists: an expensive planner model costs less. `pi-bughunt recon --no-agent` leaves it out.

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
- Request smuggling: no HTTP/3, no hosts that only your own Chrome reaches, and raw requests are never signed in. Without `scope --raw full` or a test host a check ends with a sign, not with a proof.
- Apps: what comes from the App Store is encrypted and does not run on the virtual iPhone, the traffic of a phone on the cable is not recorded, and desktop programs are only read.
- Pi packages run with your user's rights. Read the code before you install one, this one too.

## Development

```bash
npm test
```

runs the checks that need no model and contact no target. MIT license.

# Changelog

## [Unreleased]

- Recon agent: after the plain recon a model (`models.recon`, else the worker's) searches AutoAR, runs recon tools and opens pages to fill gaps, tries a few read-only ideas of its own, then chooses the pages worth a check and marks junk. Scope and "a tool really showed it" are checked in code. `recon --no-agent` leaves it out. Its leads go straight to the workers, so the first rounds need no planner call, and the planner's board shows the sorted picture instead of the raw lists.
- README: a diagram of the team.
- **Raw requests.** The tool `rawhttp` sends bytes that a normal client cannot send, to find request smuggling over HTTP/1.1 (CL.TE, TE.CL, CL.0) and HTTP/2 (H2.CL, H2.TE). Only the Server and Cloud Hunter gets it, and only from the planner. Timing probes and malformed requests are on by default. A request hidden in another one can reach a visitor, so it needs `scope --raw full` or a test host, and it may only read. Proven means that another connection of ours gets the hidden answer, or a page that the front refuses comes back; a timeout is only a sign. `scope --raw off` turns all of it off.
- **The team talks.** Agents see who works on what, write to each other while they work and hand work over to another specialist (tool `team`). Each worked alone before and learned of the others only when it started.
- **Escalator.** A proven bug below Critical, or an unfinished sign of High, goes once to an agent with every skill that looks for the highest real impact.
- **Retest.** `retest F5`, `retest --all` and `/hunt-retest` send the saved proof again and try ways around the fix. Code decides: still there and bypassed need a new proof, fixed needs an answer of the old address.
- **Variants.** After a proven bug, code queues the same mistake on sibling routes and other hosts, at most 6 checks per bug and 30 per run.
- `practice --full`: the whole team on a local application, then retests after some bugs were fixed, with a score.
- The playbook for request smuggling said that the workers cannot test it. It now says where to look, in which order, and how to read the results.
- README: the limits still said that there is no request smuggling and no device for apps, and that the first pause of a host lasts 30 minutes. It lasts 5.
Fixed:

- The dashboard answered any web page that the operator had open: one could start a hunt or answer questions. It now refuses other origins and host names, and changes only by POST.
- The planner saw the 60 oldest checks and no summaries. It now gets the newest first, each with what was learned, and the open leads.
- An account worked on one host only. `also` in the accounts file and `session add --host` name more.
- Blocked checks came back only when they had asked for an allowance. Now also after a timeout, a paused host, an answer of yours or a new session, twice at most, and they go on from their earlier answer.
- A worker that runs out of time writes down what it has before it ends. That was lost.
- Ideas of the dreamer are queued on the host they test, not on the one where the sign was seen, and a spot with four results and no sign gets no more.
- The list of checks is filled up with new spots when it runs low. It used to offer the same 40 again.
- **Permission questions are no longer answered yes by default.** `config set permissions.skip true` turns that on. It now knows such questions in any wording, says no to orders, payments, messages to real people and hosts out of scope, and the planner no longer asks for the same thing twice in other words.
- `rm` and `/hunt-rm` move a hunt to the trash for 30 days; `--now` deletes.

- The planner and the workers know your mailboxes (`signup.email`, `signup.aliases`) and no longer ask for one. Password resets for them, and the sign-in steps of Keycloak, were refused by our own guard.
- Sign-ups are also offered when you gave accounts for other hosts, and a sign-up that made no account no longer uses up one of the three.
- Your answers reached the planner only. Workers and the validator now see the ones about their check, its host or no host at all, and they stand above the check's idea.
- "Do not call /x" in an answer was a wish. It is now refused in code for every check, also for those that already run, in any spelling of the address and for the crawler. Under a condition ("unless ...") it is only shown to the workers, and you are told so.
- A hunt that came to its end was shown as "stopped", like one you stopped. It is now "finished".
- Checks went to scripts, style sheets and manifests. Files that are only handed out get none any more.
- The routes that a signed-in user has (orders, cart, cards, addresses) were not known, so they were hardly tested. They are now read from the applications' scripts, get checks of their own, come first, and the hunt is not over before they ran.
- A worker that stopped without an answer was lost. It is now asked for the answer, and the check is worth another try.
- Requests that a page broke off counted as a failing host, which was then left alone for 30 minutes. They no longer count, and a first pause is 5 minutes.
- `run --cell N` runs a check again that has ended.
- Workers get the applications' scripts whole, and look up how a route is called in them, where they had to guess.
- Products of a shop may go into our own cart and onto our own bill. Our guard took them for somebody's objects.
- Workers can read their own evidence, load a page of a neighbouring host without their account getting in the way, and are told only of MCP servers that are there.
- Routes of the mobile app count too: an APK, XAPK or IPA, or a list of routes, next to the brief or the accounts is read by itself; `routes FILE` adds one by hand.
- Signed-in spots become checks at once; they used to wait until the queue ran low.
- A stopped hunt ends without asking the dreamer first.
- A search in a large script could return megabytes and fill the model; it is cut, and a conversation that got too long is shortened and goes on.
- Workers hear what the checks near theirs found, with where it is saved, and do not search for it.
- The other API servers an app names, under the same domain and in scope, get the sessions of our accounts by themselves.
- Report drafts take their severity from the CVSS vector and say when the worker claimed more, name the fields that only the attack shows, put each request below its step, and hide phone numbers.
- One slow answer of the planner ended a whole hunt. It is asked once more, and the hunt goes on with the checks that wait; the watchdog starts a hunt again that broke.
- Workers repeat what refused a guest as one of our accounts.
- Agents use the operator's Chrome freely: scripts that send requests, sign-in with our accounts, proof of XSS. Only the program's limits stand there.
- Drafts of browser bugs give the link, what ran, the answer, every host where the validator saw it, and only files that exist; the recorder `poc-rec` films the link when it is there. They had "(request missing)" and named a script that was not written.
- In the operator's Chrome every agent keeps to its own tab. They could read each other's, and `xss_check` read the wrong one.
- XSS can be proven in the operator's own Chrome (`xss_check`), also when the page loads the script from a source that the link names. Such a check could only end as partial before.
- **MCP servers of a target.** The AI agent has a skill for them (`playbooks/hunt-mcp`): finding them, OAuth, sessions, who may call which tool, and whose data it gives.
- **Test devices.** The app agents run an app on a throwaway emulator copy whose traffic is checked and saved, on a phone at the cable, or on a virtual iPhone (tool `device`, command `devices`).
- **One memory.** Agents search all requests of the team, send one again as another account, and compare who gets what (tool `traffic`). After each round an authorization scan does that for every new request of our accounts.
- **Accounts in Chrome.** `session chrome NAME`: each Chrome profile is one signed-in account, used by all agents.
- The tools `app`, `race` and `callback` were refused to workers by our own guard, also when the planner had given them.
- **Autonomy.** `config set autonomy full`: agents get every tool a run permits and follow what they find; the planner asks only for what no program can get. The red lines stay in code.
- **Specialists.** The planner names one of ten agents per check (Android, iOS, desktop, client-side and injections, authorization, authentication, business logic, server and cloud, API, AI), each with its own skills. `agents` lists them.
- **Apps.** Mobile and desktop apps in the scope were left out. They are now fetched (connected phone, apkeep, ipatool), unpacked and read by their own agents. `apps` shows them.
- **Money.** MCP tools that buy something or use paid credit wait for your yes, in code. Tools that act in your name, drive your desktop, or send requests past the scope check are refused too; until now only the instructions said so.
- `browser.hosts`: hosts that refuse programs are reached through your own Chrome, with your leave. Requests from there were neither checked nor saved one by one; now they are, like all others.
- Only the same method, host and address make a find a duplicate. One that leaks the same fields at another address is announced as a possible duplicate, and you decide (`dup F5`, `dup F5 --not`).
- The terminal announces a bug once: a second sight of a known bug is marked in the same step as the verdict, and the status counts it apart. The title names the request that proved the bug.
- A proven Medium counts as a finding and goes to the validator; it used to end as "partial".
- Real orders, payments and messages to people are refused in code (`scope --real on` allows them), and so are a logout and a token refresh that would end the session of all checks.
- Workers read the evidence of the other checks of their run.
- An address that is ruled out next to one that is needed below it is blocked alone.

New:

- Chats with the team in the terminal (`ctrl+q`, `/hunt-chat`): follow every worker and validator live and write to them while they work, go on with a check that ended, and write to the planner. On the command line: `chat` and `say`.
- Questions open by themselves in the terminal chat. Type the answer and press enter; no command and no number needed. Questions, workers, hunts, chats and the rows of the board can be clicked.
- `forbid [METHOD] [HOST]/path` rules an address out by hand; `/path$` means only that address, not what is below it; `forbid` lists them and `forbid rm N` takes one back.
- Sessions: `session add` and `/hunt-session` take a cURL command, headers, cookies, a token or a HAR file.
- `/hunt-answer 3 14 yes` answers a question of any hunt, and its full text shows up in the chat.
- Leads (`leads`, `dig`, a tab in the board), report drafts with a script (`report`), tokens, cost and limits (`usage`, `--max-cost`, `--max-tokens`).
- `watchdog install`: the system keeps hunts going. `status` says why a hunt is not running.
- `traffic`: routes and a session from recorded traffic of a phone, an app or a browser.
- `callback`: your own server shows whether a target called out. `race`: a few copies of one request at once, off until you allow it.
- `trash`, `export` and `import`.

Before that:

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

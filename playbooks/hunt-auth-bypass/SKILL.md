---
name: hunt-auth-bypass
description: Short built-in playbook for Authentication bypass and token flaws. A skill of the same name in your own skill folder replaces it.
---

# Authentication bypass and token flaws

## Where to look
- Routes that answer without a cookie, page methods and APIs behind a login page, debug and status routes.
- Tokens: JWT, signed links, remember-me cookies, reset tokens.

## What to try
- Repeat a signed-in request without the cookie, then with an empty and a wrong one; compare lengths and content.
- Path forms a proxy and an application read differently: case, trailing slash, double slash, encoded characters, ;x suffix, X-Original-URL, X-Rewrite-URL.
- JWT of our own account: alg none, HS256 signed with the public key, kid and jku pointing elsewhere, changed claims, expired token, token of another audience.
- Step order of login and second factor: open the page after the step that was skipped.

## Proof
Content or an action that needs a login, next to a control route that does ask for it.

## Not a bug
A login page that loads, a framework page without data, an answer such as null, 0 or a version.

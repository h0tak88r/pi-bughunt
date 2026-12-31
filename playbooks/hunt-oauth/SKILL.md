---
name: hunt-oauth
description: Short built-in playbook for OAuth and OpenID Connect. A skill of the same name in your own skill folder replaces it.
---

# OAuth and OpenID Connect

## Where to look
- Authorization request, callback, token exchange, account linking, dynamic client registration.

## What to try
- redirect_uri: other path, added subfolder, user@host, encoded characters, second value, open redirect on an allowed host.
- state missing, fixed or not bound to the session; the same code used twice.
- PKCE left out; response_type changed; prompt=none.
- Login with an email that the provider has not confirmed.

## Proof
A code or token of our account B delivered to an address that account A controls, or a login as B.

## Not a bug
A redirect without a code or token.

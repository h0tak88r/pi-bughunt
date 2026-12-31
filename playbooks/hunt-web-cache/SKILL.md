---
name: hunt-web-cache
description: Short built-in playbook for Web cache deception and poisoning. A skill of the same name in your own skill folder replaces it.
---

# Web cache deception and poisoning

## Where to look
- Answers with Age, X-Cache or CF-Cache-Status; signed-in pages next to static files.

## What to try
- Always add a cache buster of our own, so no real visitor gets a changed page.
- Deception: /account/x.css, /account;x.js, encoded slash; open as A, read back without a session.
- Poisoning: X-Forwarded-Host, X-Forwarded-Scheme and unkeyed parameters that change the answer.

## Proof
A's private value read without a session, or changed content served to a second clean visitor under our cache buster.

## Not a bug
A cached public page, a header that is reflected but never cached.

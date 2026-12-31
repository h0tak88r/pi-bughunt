---
name: hunt-ssrf
description: Short built-in playbook for Server-side request forgery. A skill of the same name in your own skill folder replaces it.
---

# Server-side request forgery

## Where to look
- Import by address, webhooks, link previews, pictures by address, PDF and screenshot makers, feed readers, single sign-on metadata addresses.

## What to try
- Find out what comes back: the body, an error, a size or a picture.
- Ask for a harmless internal address and compare with an address that cannot exist.
- Filters: decimal, hex and IPv6 forms, user@host, a redirect, a name that resolves inward.
- Cloud metadata: one harmless field such as the region first; stop there and report.

## Proof
Content of an internal service in the answer.

## Not a bug
A DNS lookup or a connection alone, a request made by the browser.

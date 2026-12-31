---
name: hunt-client-side
description: Short built-in playbook for XSS and other browser bugs. A skill of the same name in your own skill folder replaces it.
---

# XSS and other browser bugs

## Where to look
- Text that lands in HTML, attributes, scripts or addresses; message listeners; client-side routing and templates; uploaded HTML and SVG.

## What to try
- Send a mark with < > " ' and see how each comes back, and with which content type.
- Pick the payload for the place: tag, attribute, script string, address.
- Listeners: read the origin check in the script, then send a message from an attack page.
- Stored text that staff read later: a blind payload, when the planner allows it.
- Content security policy: is there a script source that can be used, or no policy on another page of the same origin?

## Proof
xss_check says RAN on the target's own origin, and does not run without the payload.

## Not a bug
A payload in JSON or text, script in one's own page only, a missing header.

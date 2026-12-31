---
name: hunt-http-smuggling
description: Short built-in playbook for Request smuggling. A skill of the same name in your own skill folder replaces it.
---

# Request smuggling

## Where to look
- A proxy or load balancer in front of an application server, HTTP/2 in front of HTTP/1.1.

## What to try
- The http tool cannot send broken framing. Collect signs (server names, differences in errors) and put the raw request test in NEED.

## Proof
A second answer that belongs to a hidden request on our own connection.

## Not a bug
A timeout alone.

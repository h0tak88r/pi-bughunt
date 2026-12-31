---
name: hunt-ssti
description: Short built-in playbook for Server-side template injection. A skill of the same name in your own skill folder replaces it.
---

# Server-side template injection

## Where to look
- Mail and document templates, names in messages, report titles, error pages.

## What to try
- ${7*7}, {{7*7}}, <%= 7*7 %>, #{7*7}; then 7*'7' to tell engines apart.
- One harmless property of the engine or its configuration name. No commands on production without the operator's yes.

## Proof
The computed result in the answer, and one engine property.

## Not a bug
A result computed by a template in the browser.

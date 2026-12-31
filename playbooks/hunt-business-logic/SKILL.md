---
name: hunt-business-logic
description: Short built-in playbook for Business logic. A skill of the same name in your own skill folder replaces it.
---

# Business logic

## Where to look
- Roles, invites, plans, trials, coupons, refunds, limits, approvals, anything with steps or states.

## What to try
- Skip a step, repeat a step, go back after the last step, send two states at once.
- Values from the client: price, quantity (0, negative, decimal, very large), currency, plan, role, company id, status.
- Invite with a role above your own; accept an invite as someone else; act after being removed.

## Proof
A state, role or amount on our own objects that the rules forbid, read back from the server.

## Not a bug
Free features within the rules, client-side display changes.
